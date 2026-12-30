"""Slice A unit tests: topology diff, minimal env, CJ-v1, auth/Principal, public whitelist."""
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import unittest

from contractdemo.core import Rejected, digest
from contractdemo.multiseat_auth import (
    CredentialRegistry,
    MultiseatError,
    generate_scoped_token,
    public_event_whitelist,
    read_scoped_token_file,
    scan_for_secrets,
    token_verifier,
)
from contractdemo.multiseat_cj import (
    CJError,
    MAX_CONTENT_BYTES,
    MAX_REQUEST_BYTES,
    build_approval,
    build_sealed_proposal,
    cj_decode,
    cj_encode,
    cj_sha256,
    time_in_half_open_window,
    validate_sealed_proposal,
)
from contractdemo.real_runner import stable_device_topology
from contractdemo.vx_adapter import minimal_env


def _fixture_proposal(**overrides):
    base = dict(
        run_id='run-fixture-01',
        proposal_id='prop-fixture-01',
        proposer_subject='subj-proposer',
        proposer_credential_epoch=1,
        target={
            'logical_target_id': 'CONTRACT',
            'machine_id': 'mch_TESTtarget1',
            'generation': 1,
            'resource_id': 'FILE_CONTRACT',
        },
        before_sha256=digest(b'before\n'),
        content='after\n',
        failure_injection='none',
        rollback_authorized=True,
        proposal_nonce='a' * 64,
        sealed_at='2026-12-27T04:00:00.000000Z',
    )
    base.update(overrides)
    return build_sealed_proposal(**base)


class TopologyDiffTests(unittest.TestCase):
    def test_only_frozen_disk_id_change_accepted(self):
        live = [
            {'kind': 'block', 'name': 'boot', 'disk': 'dsk_TESTlive1'},
            {'kind': 'block', 'name': 'data', 'disk': 'dsk_TESTlive2', 'mountAt': '/data'},
            {'kind': 'net', 'name': 'eth0', 'network': 'net_TEST1', 'egress': True},
        ]
        point = [
            {'kind': 'block', 'name': 'boot', 'disk': 'dsk_TESTfrozen1'},
            {'kind': 'block', 'name': 'data', 'disk': 'dsk_TESTfrozen2', 'mountAt': '/data'},
            {'kind': 'net', 'name': 'eth0', 'network': 'net_TEST1', 'egress': False},
        ]
        self.assertEqual(stable_device_topology(live), stable_device_topology(point))

    def test_topology_mutations_rejected(self):
        live = [
            {'kind': 'block', 'name': 'boot', 'disk': 'dsk_TESTlive1'},
            {'kind': 'block', 'name': 'data', 'disk': 'dsk_TESTlive2', 'mountAt': '/data'},
            {'kind': 'net', 'name': 'eth0', 'network': 'net_TEST1'},
        ]
        cases = [
            # mountAt changed
            [
                {'kind': 'block', 'name': 'boot', 'disk': 'dsk_TESTf1'},
                {'kind': 'block', 'name': 'data', 'disk': 'dsk_TESTf2', 'mountAt': '/other'},
                {'kind': 'net', 'name': 'eth0', 'network': 'net_TEST1'},
            ],
            # network changed
            [
                {'kind': 'block', 'name': 'boot', 'disk': 'dsk_TESTf1'},
                {'kind': 'block', 'name': 'data', 'disk': 'dsk_TESTf2', 'mountAt': '/data'},
                {'kind': 'net', 'name': 'eth0', 'network': 'net_TESTother'},
            ],
            # missing disk
            [
                {'kind': 'block', 'name': 'boot', 'disk': 'dsk_TESTf1'},
                {'kind': 'net', 'name': 'eth0', 'network': 'net_TEST1'},
            ],
            # renamed device
            [
                {'kind': 'block', 'name': 'boot', 'disk': 'dsk_TESTf1'},
                {'kind': 'block', 'name': 'data2', 'disk': 'dsk_TESTf2', 'mountAt': '/data'},
                {'kind': 'net', 'name': 'eth0', 'network': 'net_TEST1'},
            ],
        ]
        for mutated in cases:
            self.assertNotEqual(stable_device_topology(live), stable_device_topology(mutated))
        # unknown kind / duplicate rejected
        with self.assertRaises(Rejected):
            stable_device_topology([{'kind': 'gpu', 'name': 'g0'}])
        with self.assertRaises(Rejected):
            stable_device_topology([
                {'kind': 'block', 'name': 'boot', 'disk': 'dsk_1'},
                {'kind': 'block', 'name': 'boot', 'disk': 'dsk_2'},
            ])


class MinimalEnvTests(unittest.TestCase):
    def test_minimal_env_drops_role_tokens_and_canaries(self):
        canary = 'CANARY_SECRET_' + secrets.token_hex(12)
        src = {
            'PATH': '/usr/bin:/bin',
            'VIRTAX_API': 'https://example.invalid',
            'VIRTAX_API_KEY': 'fake-platform-key-placeholder',
            'PROPOSER_TOKEN': canary,
            'APPROVER_TOKEN': canary,
            'TARGET_TOKEN': canary,
            'UNRELATED_SECRET': canary,
        }
        filtered = minimal_env(src)
        self.assertEqual(filtered['PATH'], '/usr/bin:/bin')
        self.assertEqual(filtered['VIRTAX_API'], 'https://example.invalid')
        self.assertEqual(filtered['VIRTAX_API_KEY'], 'fake-platform-key-placeholder')
        for forbidden in ('PROPOSER_TOKEN', 'APPROVER_TOKEN', 'TARGET_TOKEN', 'UNRELATED_SECRET'):
            self.assertNotIn(forbidden, filtered)
        self.assertNotIn(canary, json.dumps(filtered))

    def test_prepare_guest_subprocess_excludes_canary_env(self):
        canary = 'CANARY_SETUP_ENV_' + secrets.token_hex(12)
        with tempfile.TemporaryDirectory(prefix='FAKE_VX_ONLY-env-') as name:
            root = Path(name)
            vx = root / 'vx'
            env_log = root / 'env.jsonl'
            vx.write_text(
                '#!/usr/bin/env python3\n'
                'import json, os\n'
                f'with open({str(env_log)!r}, "a") as f:\n'
                '    f.write(json.dumps(dict(os.environ)) + "\\n")\n'
                'print("{}")\n'
            )
            vx.chmod(0o700)
            token = root / 'scoped-token'
            token.write_text(generate_scoped_token())
            token.chmod(0o600)
            config = root / 'setup.json'
            config.write_text(json.dumps(dict(
                vx=str(vx),
                machine='mch_TESTonly',
                controller_url='https://93.184.216.34:4443',
                controller_ca=str(root / 'fake-ca.pem'),
                token_file=str(token),
                setup_log=str(root / 'setup-events.jsonl'),
                target='/contract',
                before_content='before',
            )))
            config.chmod(0o600)
            run_env = dict(os.environ)
            run_env['PROPOSER_CANARY_TOKEN'] = canary
            run_env['APPROVER_CANARY_TOKEN'] = canary
            subprocess.run(
                [sys.executable, 'scripts/prepare-real-guest.py', '--config', str(config)],
                env=run_env,
                capture_output=True,
                check=True,
                timeout=15,
            )
            recorded = env_log.read_text()
            self.assertNotIn(canary, recorded)
            self.assertNotIn('PROPOSER_CANARY_TOKEN', recorded)
            self.assertNotIn('APPROVER_CANARY_TOKEN', recorded)


class CJv1Tests(unittest.TestCase):
    def test_C01_key_order_and_whitespace_invariant(self):
        p1, sha1 = _fixture_proposal()
        raw1 = cj_encode(p1)
        reordered = dict(reversed(list(p1.items())))
        reordered['target'] = dict(reversed(list(p1['target'].items())))
        reordered['rollback'] = dict(reversed(list(p1['rollback'].items())))
        pretty = json.dumps(reordered, indent=4, ensure_ascii=False).encode('utf-8')
        decoded = cj_decode(pretty)
        self.assertEqual(cj_encode(decoded), raw1)
        self.assertEqual(cj_sha256(decoded), sha1)
        validate_sealed_proposal(decoded)

    def test_C02_rejects_invalid_types_duplicates_and_utf8(self):
        bad_payloads = [
            b'{"a":1,"a":2}',          # duplicate key
            b'{"a":1.5}',              # float
            b'{"a":NaN}',              # NaN
            b'{"a":Infinity}',         # Infinity
            b'{"a":null}',             # null
            b'{"a":[1,2]}',            # array
            b'{"a":-1}',               # negative int
            b'\xff\xfe',               # invalid UTF-8
            b'{"a":"\\ud800"}',        # lone surrogate
            b'[]',                     # non-object root
        ]
        for payload in bad_payloads:
            with self.assertRaises(CJError, msg=f'should reject {payload!r}'):
                cj_decode(payload)
        p, _ = _fixture_proposal()
        p_extra = dict(p, unexpected='x')
        with self.assertRaises(CJError):
            validate_sealed_proposal(p_extra)

    def test_C03_preserves_exact_newlines_and_unicode(self):
        p_lf, sha_lf = _fixture_proposal(content='caf\u00e9\n')
        p_crlf, sha_crlf = _fixture_proposal(content='caf\u00e9\r\n')
        p_nfd, sha_nfd = _fixture_proposal(content='cafe\u0301\n')
        self.assertNotEqual(sha_lf, sha_crlf)
        self.assertNotEqual(sha_lf, sha_nfd)
        self.assertEqual(p_lf['desired_after_sha256'], hashlib.sha256('caf\u00e9\n'.encode('utf-8')).hexdigest())
        self.assertEqual(p_crlf['desired_after_sha256'], hashlib.sha256('caf\u00e9\r\n'.encode('utf-8')).hexdigest())
        self.assertEqual(p_nfd['desired_after_sha256'], hashlib.sha256('cafe\u0301\n'.encode('utf-8')).hexdigest())

    def test_size_limits_enforced(self):
        with self.assertRaises(CJError):
            _fixture_proposal(content='x' * (MAX_CONTENT_BYTES + 1))
        with self.assertRaises(CJError):
            cj_encode({'k': 'x' * MAX_REQUEST_BYTES})

    def test_approval_rejects_self_approval(self):
        p, sha = _fixture_proposal()
        with self.assertRaises(CJError):
            build_approval(
                sealed_proposal=p,
                proposal_sha256=sha,
                approver_subject=p['proposer_subject'],
                approver_credential_epoch=1,
                decision='approve',
                auto_rollback_authorized=True,
                approval_nonce='b' * 64,
                not_before='2026-12-27T04:00:00.000000Z',
                expires_at='2026-12-27T05:00:00.000000Z',
            )


class AuthRegistryAndWhitelistTests(unittest.TestCase):
    def setUp(self):
        self.tok_p = generate_scoped_token()
        self.tok_a = generate_scoped_token()
        self.tok_t = generate_scoped_token()
        self.nb = '2026-12-27T03:00:00.000000Z'
        self.na = '2026-12-27T05:00:00.000000Z'
        self.reg = CredentialRegistry(
            [
                {
                    'credential_id': 'cred-p-1',
                    'subject': 'subj-proposer',
                    'role': 'proposer',
                    'run_id': 'run-fixture-01',
                    'machine_id': 'mch_TESTp',
                    'allowed_target_ids': ['CONTRACT'],
                    'credential_epoch': 1,
                    'verifier': token_verifier(self.tok_p),
                    'not_before': self.nb,
                    'not_after': self.na,
                    'registry_revision': 1,
                },
                {
                    'credential_id': 'cred-a-1',
                    'subject': 'subj-approver',
                    'role': 'approver',
                    'run_id': 'run-fixture-01',
                    'machine_id': 'mch_TESTa',
                    'allowed_target_ids': ['CONTRACT'],
                    'credential_epoch': 1,
                    'verifier': token_verifier(self.tok_a),
                    'not_before': self.nb,
                    'not_after': self.na,
                    'registry_revision': 1,
                },
                {
                    'credential_id': 'cred-t-1',
                    'subject': 'subj-target',
                    'role': 'target',
                    'run_id': 'run-fixture-01',
                    'machine_id': 'mch_TESTt',
                    'allowed_target_ids': ['CONTRACT'],
                    'credential_epoch': 1,
                    'verifier': token_verifier(self.tok_t),
                    'not_before': self.nb,
                    'not_after': self.na,
                    'registry_revision': 1,
                },
            ],
            revision=1,
        )

    def test_A01_A02_role_and_scope_denial_and_no_secret_in_error(self):
        mid = '2026-12-27T04:00:00.000000Z'
        p = self.reg.authenticate_bearer('Bearer ' + self.tok_p, now_utc=mid, expected_run_id='run-fixture-01')
        self.assertEqual(p.role, 'proposer')
        with self.assertRaises(MultiseatError) as ctx:
            self.reg.require_role(p, {'approver'}, target_id='CONTRACT')
        self.assertEqual((ctx.exception.http_status, ctx.exception.code), (403, 'ROLE_OR_SCOPE'))
        with self.assertRaises(MultiseatError) as ctx:
            self.reg.require_role(p, {'proposer'}, target_id='OTHER')
        self.assertEqual((ctx.exception.http_status, ctx.exception.code), (403, 'ROLE_OR_SCOPE'))

        bad_tok = 'CANARY_BAD_' + secrets.token_urlsafe(32)
        with self.assertRaises(MultiseatError) as ctx:
            self.reg.authenticate_bearer('Bearer ' + bad_tok, now_utc=mid)
        self.assertEqual((ctx.exception.http_status, ctx.exception.code), (401, 'AUTH_INVALID'))
        self.assertNotIn(bad_tok, str(ctx.exception))
        self.assertNotIn(token_verifier(bad_tok), str(ctx.exception))

    def test_half_open_validity_boundaries(self):
        self.assertFalse(time_in_half_open_window('2026-12-27T02:59:59.999999Z', self.nb, self.na))
        self.assertTrue(time_in_half_open_window(self.nb, self.nb, self.na))
        self.assertTrue(time_in_half_open_window('2026-12-27T04:59:59.999999Z', self.nb, self.na))
        self.assertFalse(time_in_half_open_window(self.na, self.nb, self.na))
        with self.assertRaises(MultiseatError) as ctx:
            self.reg.authenticate_bearer('Bearer ' + self.tok_p, now_utc=self.na)
        self.assertEqual((ctx.exception.http_status, ctx.exception.code), (410, 'EXPIRED'))

    def test_token_file_permissions_and_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            tf = root / 'tok'
            tf.write_text(generate_scoped_token())
            tf.chmod(0o644)
            with self.assertRaises(MultiseatError):
                read_scoped_token_file(tf)
            tf.chmod(0o600)
            self.assertGreaterEqual(len(read_scoped_token_file(tf)), 40)
            link = root / 'link'
            link.symlink_to(tf)
            with self.assertRaises(MultiseatError):
                read_scoped_token_file(link)

    def test_S01_public_whitelist_and_canary_scanner(self):
        canary = 'CANARY_SECRET_' + secrets.token_hex(12)
        dirty = {
            'event_id': 'evt-1',
            'role': 'proposer',
            'credential_id': 'cred-p-1',
            'credential_epoch': 1,
            'registry_revision': 1,
            'error_code': 'ROLE_OR_SCOPE',
            'token': canary,
            'authorization': 'Bearer ' + canary,
            'verifier': token_verifier(canary),
            'credential_fingerprint': token_verifier(canary),
            'grant_raw': canary,
            'stdin_raw': canary,
            'registry_dump': {'secret': canary},
        }
        cleaned = public_event_whitelist(dirty)
        cleaned_text = json.dumps(cleaned)
        self.assertEqual(cleaned['credential_id'], 'cred-p-1')
        self.assertNotIn(canary, cleaned_text)
        self.assertEqual(scan_for_secrets(cleaned_text, canaries=(canary,))['total_hits'], 0)

        dirty_scan = scan_for_secrets(json.dumps(dirty), canaries=(canary,))
        self.assertGreater(dirty_scan['total_hits'], 0)
        self.assertNotIn(canary, json.dumps(dirty_scan))


if __name__ == '__main__':
    unittest.main()
