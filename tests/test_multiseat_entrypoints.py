"""Local tests for controller main(), role service entrypoints, and prepare-multiseat.py."""
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from contractdemo.core import digest
from contractdemo.multiseat_auth import (
    generate_credential_id,
    generate_scoped_token,
    scan_for_secrets,
    token_verifier,
)
from contractdemo.multiseat_role_service import (
    RoleService,
    _loopback_request,
    make_role_handler,
)


class MultiseatEntrypointsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cert_tmp = tempfile.TemporaryDirectory(prefix='FAKE_VX_ONLY-ep-tls-')
        root = Path(cls.cert_tmp.name)
        cls.cert, cls.key = root / 'cert.pem', root / 'tls.key'
        subprocess.run(
            ['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
             '-keyout', str(cls.key), '-out', str(cls.cert), '-days', '1',
             '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1'],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )

    @classmethod
    def tearDownClass(cls):
        cls.cert_tmp.cleanup()

    def test_controller_main_and_three_role_services_roundtrip(self):
        with tempfile.TemporaryDirectory(prefix='FAKE_VX_ONLY-ep-run-') as name:
            root = Path(name)
            os.chmod(root, 0o700)
            tok_p = generate_scoped_token()
            tok_a = generate_scoped_token()
            tok_t = generate_scoped_token()
            nb = '2020-01-01T00:00:00.000000Z'
            na = '2035-01-01T00:00:00.000000Z'
            reg_path = root / 'registry.json'
            reg_path.write_text(json.dumps({
                'revision': 1,
                'credentials': [
                    {
                        'credential_id': generate_credential_id(), 'subject': 'subj-p',
                        'role': 'proposer', 'run_id': 'run-ep', 'machine_id': 'mch_TESTp',
                        'allowed_target_ids': ['CONTRACT'], 'credential_epoch': 1,
                        'verifier': token_verifier(tok_p), 'not_before': nb, 'not_after': na,
                        'registry_revision': 1,
                    },
                    {
                        'credential_id': generate_credential_id(), 'subject': 'subj-a',
                        'role': 'approver', 'run_id': 'run-ep', 'machine_id': 'mch_TESTa',
                        'allowed_target_ids': ['CONTRACT'], 'credential_epoch': 1,
                        'verifier': token_verifier(tok_a), 'not_before': nb, 'not_after': na,
                        'registry_revision': 1,
                    },
                    {
                        'credential_id': generate_credential_id(), 'subject': 'subj-t',
                        'role': 'target', 'run_id': 'run-ep', 'machine_id': 'mch_TESTt',
                        'allowed_target_ids': ['CONTRACT'], 'credential_epoch': 1,
                        'verifier': token_verifier(tok_t), 'not_before': nb, 'not_after': na,
                        'registry_revision': 1,
                    },
                ],
            }))
            reg_path.chmod(0o600)

            ctrl_cfg = root / 'controller.json'
            ctrl_cfg.write_text(json.dumps({
                'bind': '127.0.0.1',
                'port': 0,
                'registry_file': str(reg_path),
                'ledger_file': str(root / 'ledger.jsonl'),
                'tls_cert': str(self.cert),
                'tls_key': str(self.key),
                'run_id': 'run-ep',
                'register_target': {
                    'logical_target_id': 'CONTRACT',
                    'machine_id': 'mch_TESTt',
                    'generation': 1,
                },
            }))
            ctrl_cfg.chmod(0o600)

            proc = subprocess.Popen(
                [sys.executable, '-m', 'contractdemo.multiseat_controller', '--config', str(ctrl_cfg)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            servers = []
            try:
                ready = json.loads(proc.stdout.readline())
                self.assertEqual(ready['status'], 'listening')
                ctrl_url = f"https://127.0.0.1:{ready['port']}"
                # Startup log must not leak tokens
                self.assertEqual(scan_for_secrets(json.dumps(ready), canaries=(tok_p, tok_a, tok_t))['total_hits'], 0)

                def start_role(role, token, extra=None):
                    tf = root / f'{role}.tok'
                    tf.write_text(token)
                    tf.chmod(0o600)
                    cfg = {'role': role, 'token_file': str(tf),
                           'controller_url': ctrl_url, 'controller_ca': str(self.cert)}
                    if extra:
                        cfg.update(extra)
                    svc = RoleService(cfg)
                    srv = ThreadingHTTPServer(('127.0.0.1', 0), make_role_handler(svc))
                    th = threading.Thread(target=srv.serve_forever, daemon=True)
                    th.start()
                    servers.append((srv, th))
                    return srv.server_port

                target_file = root / 'contract.txt'
                target_file.write_text('before\n')
                p_port = start_role('proposer', tok_p)
                a_port = start_role('approver', tok_a)
                t_port = start_role('target', tok_t, {
                    'file': str(target_file), 'logical_target_id': 'CONTRACT'
                })

                # Health checks for all three roles
                for port, role in ((p_port, 'proposer'), (a_port, 'approver'), (t_port, 'target')):
                    res = _loopback_request(port, '/health')
                    self.assertEqual((res['status'], res['body']['role']), (200, role))

                # Proposer seals -> Approver reads and approves
                before_sha = digest(b'before\n')
                sealed = _loopback_request(p_port, '/seal', {
                    'proposal_id': 'prop-ep-1',
                    'target': {
                        'logical_target_id': 'CONTRACT',
                        'machine_id': 'mch_TESTt',
                        'generation': 1,
                        'resource_id': 'FILE_CONTRACT',
                    },
                    'before_sha256': before_sha,
                    'content': 'after\n',
                    'failure_injection': 'none',
                    'rollback_authorized': False,
                    'proposal_nonce': secrets.token_hex(32),
                })
                self.assertEqual(sealed['status'], 200)
                p_sha = sealed['body']['proposal_sha256']

                decided = _loopback_request(a_port, '/decide', {
                    'proposal_id': 'prop-ep-1',
                    'proposal_sha256': p_sha,
                    'decision': 'approve',
                    'auto_rollback_authorized': False,
                    'approval_nonce': secrets.token_hex(32),
                    'not_before': nb,
                    'expires_at': na,
                })
                self.assertEqual(decided['status'], 200)

                # Proposer probe to an unreachable port returns structured failure
                probe = _loopback_request(p_port, '/probe', {'host': '127.0.0.1', 'port': 1, 'timeout': 0.5})
                self.assertEqual(probe['status'], 200)
                self.assertFalse(probe['body']['reachable'])

                # Approver cannot call proposer /seal or target /claim
                self.assertEqual(_loopback_request(a_port, '/seal', {})['status'], 403)
                self.assertEqual(_loopback_request(a_port, '/claim', {})['status'], 403)
            finally:
                for srv, th in servers:
                    srv.shutdown(); th.join(timeout=5); srv.server_close()
                proc.terminate()
                proc.wait(timeout=5)

    def _setup_controller_fixture(self, root):
        """Create private registry, tokens, and controller.json for FAKE_VX_ONLY subprocess tests."""
        os.chmod(root, 0o700)
        tok_p = generate_scoped_token()
        tok_a = generate_scoped_token()
        tok_t = generate_scoped_token()
        nb = '2020-01-01T00:00:00.000000Z'
        na = '2035-01-01T00:00:00.000000Z'
        reg_path = root / 'registry.json'
        reg_path.write_text(json.dumps({
            'revision': 1,
            'credentials': [
                {
                    'credential_id': generate_credential_id(), 'subject': 'subj-p',
                    'role': 'proposer', 'run_id': 'run-f33', 'machine_id': 'mch_TESTp',
                    'allowed_target_ids': ['CONTRACT'], 'credential_epoch': 1,
                    'verifier': token_verifier(tok_p), 'not_before': nb, 'not_after': na,
                    'registry_revision': 1,
                },
                {
                    'credential_id': generate_credential_id(), 'subject': 'subj-a',
                    'role': 'approver', 'run_id': 'run-f33', 'machine_id': 'mch_TESTa',
                    'allowed_target_ids': ['CONTRACT'], 'credential_epoch': 1,
                    'verifier': token_verifier(tok_a), 'not_before': nb, 'not_after': na,
                    'registry_revision': 1,
                },
                {
                    'credential_id': generate_credential_id(), 'subject': 'subj-t',
                    'role': 'target', 'run_id': 'run-f33', 'machine_id': 'mch_TESTt',
                    'allowed_target_ids': ['CONTRACT'], 'credential_epoch': 1,
                    'verifier': token_verifier(tok_t), 'not_before': nb, 'not_after': na,
                    'registry_revision': 1,
                },
            ],
        }))
        reg_path.chmod(0o600)
        ledger_path = root / 'ledger.jsonl'
        ctrl_cfg = root / 'controller.json'
        ctrl_cfg.write_text(json.dumps({
            'bind': '127.0.0.1',
            'port': 0,
            'registry_file': str(reg_path),
            'ledger_file': str(ledger_path),
            'tls_cert': str(self.cert),
            'tls_key': str(self.key),
            'run_id': 'run-f33',
            'register_target': {
                'logical_target_id': 'CONTRACT',
                'machine_id': 'mch_TESTt',
                'generation': 1,
            },
        }))
        ctrl_cfg.chmod(0o600)
        return ctrl_cfg, ledger_path, (tok_p, tok_a, tok_t), (nb, na)

    def _prepare_grant_via_ledger(self, ledger_path, nb, na, pid='prop-f33-sub'):
        from contractdemo.multiseat_auth import Principal
        from contractdemo.multiseat_ledger import MultiseatLedger
        ledger = MultiseatLedger(ledger_path)
        ledger.register_target('CONTRACT', 'mch_TESTt', 1)
        pr = Principal(credential_id='c-p', subject='subj-p', role='proposer',
                       run_id='run-f33', machine_id='mch_TESTp',
                       allowed_target_ids=('CONTRACT',), credential_epoch=1, registry_revision=1)
        ap = Principal(credential_id='c-a', subject='subj-a', role='approver',
                       run_id='run-f33', machine_id='mch_TESTa',
                       allowed_target_ids=('CONTRACT',), credential_epoch=1, registry_revision=1)
        before = digest(b'before\n')
        after = digest(b'after\n')
        prop, p_sha, _ = ledger.seal_proposal(pr, {
            'proposal_id': pid,
            'target': {
                'logical_target_id': 'CONTRACT', 'machine_id': 'mch_TESTt',
                'generation': 1, 'resource_id': 'FILE_CONTRACT',
            },
            'before_sha256': before, 'content': 'after\n',
            'failure_injection': 'none', 'rollback_authorized': True,
            'proposal_nonce': secrets.token_hex(32),
        })
        app, a_sha, _ = ledger.decide_proposal(ap, pid, {
            'proposal_sha256': p_sha, 'decision': 'approve',
            'auto_rollback_authorized': True, 'approval_nonce': secrets.token_hex(32),
            'not_before': nb, 'expires_at': na,
        })
        eid, st = ledger.freeze_target(pid, before)
        self.assertEqual(st, 'frozen')
        ledger.record_point_ready(
            eid, point_id='pnt_' + pid, point_of='mch_TESTt',
            manifest_sha256=digest(b'manifest'),
            live_source_disk_ids=['dsk_live1'], frozen_disk_ids=['dsk_frozen1'],
            topology_sha256=digest(b'topo'),
        )
        _, raw_grant, exp = ledger.commit_write_intent_and_issue_grant(eid)
        return ledger, eid, p_sha, a_sha, before, after, raw_grant, exp

    def test_F33_controller_main_restart_preserves_clean_grant_issued_and_single_claim(self):
        with tempfile.TemporaryDirectory(prefix='FAKE_VX_ONLY-f33-ctrl-') as name:
            root = Path(name)
            ctrl_cfg, ledger_path, (tok_p, tok_a, tok_t), (nb, na) = self._setup_controller_fixture(root)

            # Start controller once, prepare clean grant_issued, then stop controller before claim.
            proc1 = subprocess.Popen(
                [sys.executable, '-m', 'contractdemo.multiseat_controller', '--config', str(ctrl_cfg)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                ready1 = json.loads(proc1.stdout.readline())
                self.assertEqual(ready1['status'], 'listening')
            finally:
                proc1.terminate()
                proc1.wait(timeout=5)
                proc1.stdout.close()
                proc1.stderr.close()

            ledger, eid, p_sha, a_sha, before, after, raw_grant, exp = self._prepare_grant_via_ledger(
                ledger_path, nb, na, pid='prop-f33-clean',
            )
            ex_before = ledger.snapshot()['executions'][eid]
            grant_sha_before = ex_before['grant_sha256']
            events_before = [json.loads(line) for line in ledger_path.read_text().splitlines() if line.strip()]
            grant_issued_count_before = len([e for e in events_before if e['kind'] == 'grant_issued'])

            # Restart real controller main() with same config.
            proc2 = subprocess.Popen(
                [sys.executable, '-m', 'contractdemo.multiseat_controller', '--config', str(ctrl_cfg)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            t_srv = None
            try:
                ready2 = json.loads(proc2.stdout.readline())
                self.assertEqual(ready2['status'], 'listening')
                ctrl_url = f"https://127.0.0.1:{ready2['port']}"
                self.assertEqual(scan_for_secrets(json.dumps(ready2), canaries=(tok_p, tok_a, tok_t, raw_grant))['total_hits'], 0)

                events_after = [json.loads(line) for line in ledger_path.read_text().splitlines() if line.strip()]
                self.assertEqual(len([e for e in events_after if e['kind'] == 'grant_issued']), grant_issued_count_before)
                self.assertEqual(len([e for e in events_after if e['kind'] == 'pending_review']), 0)
                ex_after = ledger.snapshot()['executions'][eid]
                self.assertEqual(ex_after['state'], 'grant_issued')
                self.assertEqual(ex_after['grant_sha256'], grant_sha_before)
                self.assertEqual(ex_after['grant_expires_at'], exp)

                tf = root / 'target.tok'
                tf.write_text(tok_t)
                tf.chmod(0o600)
                target_file = root / 'contract.txt'
                target_file.write_text('before\n')
                svc = RoleService({
                    'role': 'target', 'token_file': str(tf),
                    'controller_url': ctrl_url, 'controller_ca': str(self.cert),
                    'file': str(target_file), 'logical_target_id': 'CONTRACT',
                })
                t_srv = ThreadingHTTPServer(('127.0.0.1', 0), make_role_handler(svc))
                t_th = threading.Thread(target=t_srv.serve_forever, daemon=True)
                t_th.start()

                claim_body = {
                    'execution_id': eid,
                    'proposal_sha256': p_sha,
                    'approval_sha256': a_sha,
                    'before_sha256': before,
                    'desired_after_sha256': after,
                    'grant': raw_grant,
                }
                res1 = _loopback_request(t_srv.server_port, '/claim', claim_body)
                self.assertEqual(res1['status'], 200)
                self.assertTrue(res1['body']['claimed'])

                # Second claim/replay must be rejected
                res2 = _loopback_request(t_srv.server_port, '/claim', claim_body)
                self.assertEqual(res2['status'], 409)
                self.assertEqual(res2['body'].get('error'), 'REPLAY')
                self.assertNotIn(raw_grant, ledger_path.read_text())
            finally:
                if t_srv is not None:
                    t_srv.shutdown(); t_th.join(timeout=5); t_srv.server_close()
                proc2.terminate()
                proc2.wait(timeout=5)
                proc2.stdout.close()
                proc2.stderr.close()

    def test_F33_controller_main_restart_sends_conflicting_grant_to_pending_review(self):
        with tempfile.TemporaryDirectory(prefix='FAKE_VX_ONLY-f33-conflict-') as name:
            root = Path(name)
            ctrl_cfg, ledger_path, (_tok_p, _tok_a, tok_t), (nb, na) = self._setup_controller_fixture(root)
            ledger, eid, p_sha, a_sha, before, after, raw_grant, _exp = self._prepare_grant_via_ledger(
                ledger_path, nb, na, pid='prop-f33-conflict',
            )
            ledger.request_abort_unwritten(eid)

            proc = subprocess.Popen(
                [sys.executable, '-m', 'contractdemo.multiseat_controller', '--config', str(ctrl_cfg)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            t_srv = None
            try:
                ready = json.loads(proc.stdout.readline())
                self.assertEqual(ready['status'], 'listening')
                self.assertEqual(ledger.snapshot()['executions'][eid]['state'], 'pending_review')

                tf = root / 'target.tok'
                tf.write_text(tok_t)
                tf.chmod(0o600)
                target_file = root / 'contract.txt'
                target_file.write_text('before\n')
                svc = RoleService({
                    'role': 'target', 'token_file': str(tf),
                    'controller_url': f"https://127.0.0.1:{ready['port']}", 'controller_ca': str(self.cert),
                    'file': str(target_file), 'logical_target_id': 'CONTRACT',
                })
                t_srv = ThreadingHTTPServer(('127.0.0.1', 0), make_role_handler(svc))
                t_th = threading.Thread(target=t_srv.serve_forever, daemon=True)
                t_th.start()

                res = _loopback_request(t_srv.server_port, '/claim', {
                    'execution_id': eid,
                    'proposal_sha256': p_sha,
                    'approval_sha256': a_sha,
                    'before_sha256': before,
                    'desired_after_sha256': after,
                    'grant': raw_grant,
                })
                self.assertEqual(res['status'], 409)
            finally:
                if t_srv is not None:
                    t_srv.shutdown(); t_th.join(timeout=5); t_srv.server_close()
                proc.terminate()
                proc.wait(timeout=5)
                proc.stdout.close()
                proc.stderr.close()

    def test_F33_controller_main_fails_closed_when_recovery_fails(self):
        with tempfile.TemporaryDirectory(prefix='FAKE_VX_ONLY-f33-fail-') as name:
            root = Path(name)
            ctrl_cfg, ledger_path, _toks, _win = self._setup_controller_fixture(root)
            ledger_path.write_text('{corrupt-json-line\n', encoding='utf-8')
            ledger_path.chmod(0o600)

            res = subprocess.run(
                [sys.executable, '-m', 'contractdemo.multiseat_controller', '--config', str(ctrl_cfg)],
                capture_output=True, text=True, timeout=10, check=False,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertEqual(res.stdout.strip(), '')
            self.assertNotIn('listening', res.stdout)

    def test_F33_controller_main_blocks_stale_target_registration_after_rotation(self):
        from contractdemo.multiseat_ledger import MultiseatLedger
        from contractdemo.multiseat_states import LIFECYCLE_TARGET_GENERATION_ROTATION

        with tempfile.TemporaryDirectory(prefix='FAKE_VX_ONLY-f33-rot-guard-') as name:
            root = Path(name)
            ctrl_cfg, ledger_path, _toks, _win = self._setup_controller_fixture(root)

            # Initial start registers CONTRACT -> mch_TESTt / G1.
            proc1 = subprocess.Popen(
                [sys.executable, '-m', 'contractdemo.multiseat_controller', '--config', str(ctrl_cfg)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                ready1 = json.loads(proc1.stdout.readline())
                self.assertEqual(ready1['status'], 'listening')
            finally:
                proc1.terminate()
                proc1.wait(timeout=5)
                proc1.stdout.close()
                proc1.stderr.close()

            # Formal lifecycle rotation to mch_TESTt2 / G2.
            ledger = MultiseatLedger(ledger_path)
            ledger.apply_lifecycle_event(
                LIFECYCLE_TARGET_GENERATION_ROTATION,
                logical_target_id='CONTRACT',
                new_machine_id='mch_TESTt2',
                new_generation=2,
            )
            events_before = [json.loads(line) for line in ledger_path.read_text().splitlines() if line.strip()]
            reg_count_before = len([e for e in events_before if e['kind'] == 'target_registered'])
            self.assertEqual(reg_count_before, 1)

            # Restart with stale G1 config must fail-closed (no listening, active stays G2, no new target_registered).
            stale_res = subprocess.run(
                [sys.executable, '-m', 'contractdemo.multiseat_controller', '--config', str(ctrl_cfg)],
                capture_output=True, text=True, timeout=10, check=False,
            )
            self.assertNotEqual(stale_res.returncode, 0)
            self.assertEqual(stale_res.stdout.strip(), '')
            self.assertNotIn('listening', stale_res.stdout)
            events_after_stale = [json.loads(line) for line in ledger_path.read_text().splitlines() if line.strip()]
            self.assertEqual(len([e for e in events_after_stale if e['kind'] == 'target_registered']), reg_count_before)
            self.assertEqual(
                ledger.snapshot()['active_targets']['CONTRACT'],
                {'machine_id': 'mch_TESTt2', 'generation': 2},
            )

            # Restart with matching G2 config succeeds and is idempotent (does not append target_registered).
            cfg_data = json.loads(ctrl_cfg.read_text(encoding='utf-8'))
            cfg_data['register_target'] = {
                'logical_target_id': 'CONTRACT',
                'machine_id': 'mch_TESTt2',
                'generation': 2,
            }
            ctrl_cfg_g2 = root / 'controller_g2.json'
            ctrl_cfg_g2.write_text(json.dumps(cfg_data), encoding='utf-8')
            ctrl_cfg_g2.chmod(0o600)

            proc2 = subprocess.Popen(
                [sys.executable, '-m', 'contractdemo.multiseat_controller', '--config', str(ctrl_cfg_g2)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                ready2 = json.loads(proc2.stdout.readline())
                self.assertEqual(ready2['status'], 'listening')
                events_after_g2 = [json.loads(line) for line in ledger_path.read_text().splitlines() if line.strip()]
                self.assertEqual(len([e for e in events_after_g2 if e['kind'] == 'target_registered']), reg_count_before)
                self.assertEqual(
                    ledger.snapshot()['active_targets']['CONTRACT'],
                    {'machine_id': 'mch_TESTt2', 'generation': 2},
                )
            finally:
                proc2.terminate()
                proc2.wait(timeout=5)
                proc2.stdout.close()
                proc2.stderr.close()

    def test_F40_http_duplicate_seal_audit_context_and_guards(self):
        import ssl
        import urllib.error
        import urllib.request
        from contractdemo.multiseat_ledger import MultiseatLedger

        with tempfile.TemporaryDirectory(prefix='FAKE_VX_ONLY-f40-http-') as name:
            root = Path(name)
            ctrl_cfg, ledger_path, (tok_p, tok_a, tok_t), _win = self._setup_controller_fixture(root)
            proc = subprocess.Popen(
                [sys.executable, '-m', 'contractdemo.multiseat_controller', '--config', str(ctrl_cfg)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                ready = json.loads(proc.stdout.readline())
                self.assertEqual(ready['status'], 'listening')
                base = f"https://127.0.0.1:{ready['port']}"
                ctx = ssl.create_default_context(cafile=str(self.cert))

                def post_raw(raw_bytes, token=None):
                    headers = {'Content-Type': 'application/json'}
                    if token is not None:
                        headers['Authorization'] = f'Bearer {token}'
                    req = urllib.request.Request(base + '/v1/proposals/seal', data=raw_bytes, headers=headers, method='POST')
                    try:
                        with urllib.request.urlopen(req, context=ctx, timeout=5) as resp:
                            return resp.status, json.loads(resp.read().decode('utf-8'))
                    except urllib.error.HTTPError as err:
                        with err:
                            return err.code, json.loads(err.read().decode('utf-8'))

                before_sha = digest(b'before\n')
                draft = {
                    'proposal_id': 'prop-f40-1',
                    'target': {
                        'logical_target_id': 'CONTRACT',
                        'machine_id': 'mch_TESTt',
                        'generation': 1,
                        'resource_id': 'FILE_CONTRACT',
                    },
                    'before_sha256': before_sha,
                    'content': 'after\n',
                    'failure_injection': 'none',
                    'rollback_authorized': False,
                    'proposal_nonce': secrets.token_hex(32),
                }
                # First seal succeeds
                st1, body1 = post_raw(json.dumps(draft).encode('utf-8'), token=tok_p)
                self.assertEqual(st1, 200)
                orig_sha = body1['proposal_sha256']

                # Duplicate seal with identical payload -> 409 REPLAY, no receipt
                st2, body2 = post_raw(json.dumps(draft).encode('utf-8'), token=tok_p)
                self.assertEqual(st2, 409)
                self.assertEqual(body2, {'error': 'REPLAY'})

                # Duplicate seal with modified content & nonce -> 409 REPLAY, no receipt
                draft_mod = dict(draft, content='changed\n', proposal_nonce=secrets.token_hex(32))
                st3, body3 = post_raw(json.dumps(draft_mod).encode('utf-8'), token=tok_p)
                self.assertEqual(st3, 409)
                self.assertEqual(body3, {'error': 'REPLAY'})

                # Auth failure guard (bad token, valid JSON with proposal_id) -> 401, no proposal_id leaked from unauth body
                bad_tok = generate_scoped_token()
                st_auth, body_auth = post_raw(json.dumps(draft).encode('utf-8'), token=bad_tok)
                self.assertEqual(st_auth, 401)
                self.assertEqual(body_auth, {'error': 'AUTH_INVALID'})

                # Malformed body guard (invalid JSON after valid auth) -> rejected cleanly with no undefined-variable crash
                st_bad, body_bad = post_raw(b'{not-json', token=tok_p)
                self.assertEqual(st_bad, 409)
                self.assertEqual(body_bad, {'error': 'STATE_CONFLICT'})

                # Inspect ledger events and snapshot
                ledger = MultiseatLedger(ledger_path)
                snap = ledger.snapshot()
                self.assertEqual(len(snap['proposals']), 1)
                self.assertEqual(snap['proposals']['prop-f40-1']['proposal_sha256'], orig_sha)
                self.assertEqual(snap['proposals']['prop-f40-1']['proposal_state'], 'awaiting_approval')
                self.assertIsNone(snap['proposals']['prop-f40-1']['approval'])
                self.assertEqual(len(snap['executions']), 0)

                raw_ledger = ledger_path.read_text(encoding='utf-8')
                events = [json.loads(line) for line in raw_ledger.splitlines() if line.strip()]
                self.assertEqual(len([e for e in events if e['kind'] == 'proposal_sealed']), 1)
                self.assertEqual(len([e for e in events if e['kind'] == 'approval_decided']), 0)
                self.assertEqual(len([e for e in events if e['kind'] == 'target_frozen']), 0)
                self.assertEqual(len([e for e in events if e['kind'] == 'write_attempted']), 0)

                rej_events = [e for e in events if e['kind'] == 'audit_rejected']
                replay_rejs = [e for e in rej_events if e['data'].get('error_code') == 'REPLAY']
                self.assertEqual(len(replay_rejs), 2)
                for ev in replay_rejs:
                    self.assertNotIn('proposal_id', ev)
                    d = ev['data']
                    self.assertEqual(d.get('proposal_id'), 'prop-f40-1')
                    self.assertEqual(d.get('error_code'), 'REPLAY')
                    self.assertEqual(d.get('stage'), 'POST /v1/proposals/seal')
                    self.assertEqual(d.get('role'), 'proposer')
                    self.assertEqual(d.get('subject'), 'subj-p')

                auth_rejs = [e for e in rej_events if e['data'].get('error_code') == 'AUTH_INVALID']
                self.assertEqual(len(auth_rejs), 1)
                self.assertNotIn('proposal_id', auth_rejs[0]['data'])

                self.assertEqual(
                    scan_for_secrets(raw_ledger, canaries=(tok_p, tok_a, tok_t, bad_tok))['total_hits'],
                    0,
                )
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                proc.stdout.close()
                proc.stderr.close()

    def test_seal_malformed_requests_fail_closed_with_audit_and_no_state_change(self):
        import ssl
        import urllib.error
        import urllib.request
        from contractdemo.multiseat_ledger import MultiseatLedger

        body_canary = 'CANARY_BAD_SEAL_BODY_' + secrets.token_hex(8)
        with tempfile.TemporaryDirectory(prefix='FAKE_VX_ONLY-seal-bad-') as name:
            root = Path(name)
            ctrl_cfg, ledger_path, (tok_p, tok_a, tok_t), _win = self._setup_controller_fixture(root)
            proc = subprocess.Popen(
                [sys.executable, '-m', 'contractdemo.multiseat_controller', '--config', str(ctrl_cfg)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                ready_line = proc.stdout.readline()
                ready = json.loads(ready_line)
                self.assertEqual(ready['status'], 'listening')
                base = f"https://127.0.0.1:{ready['port']}"
                ctx = ssl.create_default_context(cafile=str(self.cert))

                def valid():
                    return {
                        'proposal_id': 'p-bad-' + secrets.token_hex(4),
                        'target': {
                            'logical_target_id': 'CONTRACT',
                            'machine_id': 'mch_TESTt',
                            'generation': 1,
                            'resource_id': 'FILE_CONTRACT',
                        },
                        'before_sha256': digest(b'before\n'),
                        'content': body_canary,
                        'failure_injection': 'none',
                        'rollback_authorized': False,
                        'proposal_nonce': secrets.token_hex(32),
                    }

                cases = [
                    ('empty_obj', {}),
                    ('missing_target', {k: v for k, v in valid().items() if k != 'target'}),
                    ('target_wrong_type_str', dict(valid(), target='CONTRACT')),
                    ('target_wrong_type_list', dict(valid(), target=[])),
                    ('missing_logical_target_id', {
                        **valid(),
                        'target': {'machine_id': 'mch_TESTt', 'generation': 1, 'resource_id': 'FILE_CONTRACT'},
                    }),
                    ('gen_str', {
                        **valid(),
                        'target': {'logical_target_id': 'CONTRACT', 'machine_id': 'mch_TESTt', 'generation': '1', 'resource_id': 'FILE_CONTRACT'},
                    }),
                    ('gen_bool', {
                        **valid(),
                        'target': {'logical_target_id': 'CONTRACT', 'machine_id': 'mch_TESTt', 'generation': True, 'resource_id': 'FILE_CONTRACT'},
                    }),
                    ('missing_proposal_id', {k: v for k, v in valid().items() if k != 'proposal_id'}),
                    ('proposal_id_int', dict(valid(), proposal_id=123)),
                    ('missing_before_sha256', {k: v for k, v in valid().items() if k != 'before_sha256'}),
                    ('before_sha256_int', dict(valid(), before_sha256=123)),
                    ('missing_proposal_nonce', {k: v for k, v in valid().items() if k != 'proposal_nonce'}),
                    ('proposal_nonce_int', dict(valid(), proposal_nonce=123)),
                    ('missing_content', {k: v for k, v in valid().items() if k != 'content'}),
                    ('content_int', dict(valid(), content=123)),
                ]

                auth_header = f'Bearer {tok_p}'
                responses_text = []
                for case_name, payload in cases:
                    req = urllib.request.Request(
                        base + '/v1/proposals/seal',
                        data=json.dumps(payload).encode('utf-8'),
                        headers={'Content-Type': 'application/json', 'Authorization': auth_header},
                        method='POST',
                    )
                    try:
                        with urllib.request.urlopen(req, context=ctx, timeout=5) as resp:
                            self.fail(f'{case_name} unexpectedly succeeded with {resp.status}')
                    except urllib.error.HTTPError as err:
                        with err:
                            raw_resp = err.read().decode('utf-8')
                            responses_text.append(raw_resp)
                            self.assertEqual(err.code, 409, case_name)
                            self.assertEqual(json.loads(raw_resp), {'error': 'STATE_CONFLICT'}, case_name)

                ledger = MultiseatLedger(ledger_path)
                snap = ledger.snapshot()
                self.assertEqual(len(snap['proposals']), 0)
                self.assertEqual(len(snap['executions']), 0)

                raw_ledger = ledger_path.read_text(encoding='utf-8')
                events = [json.loads(line) for line in raw_ledger.splitlines() if line.strip()]
                for kind in ('proposal_sealed', 'approval_decided', 'target_frozen', 'write_attempted'):
                    self.assertEqual(len([e for e in events if e['kind'] == kind]), 0, kind)

                from contractdemo.multiseat_auth import PUBLIC_EVENT_WHITELIST
                rejs = [e for e in events if e['kind'] == 'audit_rejected']
                self.assertEqual(len(rejs), len(cases))
                for ev in rejs:
                    d = ev['data']
                    self.assertTrue(set(d.keys()) <= PUBLIC_EVENT_WHITELIST, f'unexpected audit keys: {d.keys()}')
                    self.assertEqual(d.get('error_code'), 'STATE_CONFLICT')
                    self.assertEqual(d.get('stage'), 'POST /v1/proposals/seal')
                    self.assertEqual(d.get('role'), 'proposer')
                    self.assertEqual(d.get('subject'), 'subj-p')

                canaries = (tok_p, tok_a, tok_t, auth_header, body_canary)
                self.assertEqual(scan_for_secrets(raw_ledger, canaries=canaries)['total_hits'], 0)
                self.assertEqual(scan_for_secrets('\n'.join(responses_text), canaries=canaries)['total_hits'], 0)
            finally:
                proc.terminate()
                proc.wait(timeout=5)
                rest_stdout = proc.stdout.read()
                stderr_text = proc.stderr.read()
                proc.stdout.close()
                proc.stderr.close()

            full_stdout = ready_line + rest_stdout
            canaries = (tok_p, tok_a, tok_t, auth_header, body_canary)
            stdout_scan = scan_for_secrets(full_stdout, canaries=canaries)
            stderr_scan = scan_for_secrets(stderr_text, canaries=canaries)
            self.assertEqual(stdout_scan['total_hits'], 0, f'stdout scan hits: {stdout_scan}')
            self.assertEqual(stdout_scan['canary_hits'], 0)
            self.assertEqual(stderr_scan['total_hits'], 0, f'stderr scan hits: {stderr_scan}')
            self.assertEqual(stderr_scan['canary_hits'], 0)

    def test_prepare_multiseat_script_isolates_tokens_and_env(self):
        canary = 'CANARY_MS_DEPLOY_' + secrets.token_hex(12)
        with tempfile.TemporaryDirectory(prefix='FAKE_VX_ONLY-ms-deploy-') as name:
            root = Path(name)
            vx = root / 'vx'
            argv_log = root / 'argv.jsonl'
            env_log = root / 'env.jsonl'
            vx.write_text(
                '#!/usr/bin/env python3\n'
                'import json, os, sys\n'
                f'with open({str(argv_log)!r}, "a") as f: f.write(json.dumps(sys.argv[1:])+"\\n")\n'
                f'with open({str(env_log)!r}, "a") as f: f.write(json.dumps(dict(os.environ))+"\\n")\n'
                'print("{}")\n'
            )
            vx.chmod(0o700)
            ca = root / 'ca.pem'
            ca.write_text('FAKE-CA-CERT\n')
            tokens = {}
            for role in ('proposer', 'approver', 'target'):
                tf = root / f'{role}.tok'
                val = generate_scoped_token()
                tf.write_text(val)
                tf.chmod(0o600)
                tokens[role] = (tf, val)

            cfg = root / 'deploy.json'
            cfg.write_text(json.dumps({
                'vx': str(vx),
                'controller_url': 'https://93.184.216.34:8443',
                'controller_ca': str(ca),
                'setup_log': str(root / 'setup-events.jsonl'),
                'roles': {
                    'proposer': {'machine': 'mch_TESTp', 'token_file': str(tokens['proposer'][0]), 'port': 8081},
                    'approver': {'machine': 'mch_TESTa', 'token_file': str(tokens['approver'][0]), 'port': 8082},
                    'target': {
                        'machine': 'mch_TESTt',
                        'token_file': str(tokens['target'][0]),
                        'port': 8080,
                        'logical_target_id': 'CONTRACT',
                        'before_content': 'before\n',
                    },
                },
            }))
            cfg.chmod(0o600)

            env = dict(os.environ)
            env['UNRELATED_CANARY_SECRET'] = canary
            res = subprocess.run(
                [sys.executable, 'scripts/prepare-multiseat.py', '--config', str(cfg)],
                env=env, capture_output=True, text=True, check=True, timeout=30,
            )
            out = json.loads(res.stdout)
            self.assertTrue(out['setup_commands_completed'])
            self.assertNotIn(canary, env_log.read_text())

            # Verify no token plaintext appears in setup log or argv
            log_text = (root / 'setup-events.jsonl').read_text()
            argv_text = argv_log.read_text()
            canaries = (canary,) + tuple(v for _, v in tokens.values())
            self.assertEqual(scan_for_secrets(log_text, canaries=canaries)['canary_hits'], 0)
            self.assertEqual(scan_for_secrets(argv_text, canaries=canaries)['canary_hits'], 0)

            # Verify each machine ONLY receives its own token file and never registry/ledger/tls.key
            calls = [json.loads(line) for line in argv_text.splitlines()]
            for role, mch in (('proposer', 'mch_TESTp'), ('approver', 'mch_TESTa'), ('target', 'mch_TESTt')):
                role_writes = [c for c in calls if c[:3] == ['machine', 'fs', 'write'] and c[3] == mch]
                tok_writes = [c for c in role_writes if c[4] == '/run/multiseat/token']
                self.assertEqual(len(tok_writes), 1)
                self.assertIn(f'{role}.tok', tok_writes[0][6])
                for c in role_writes:
                    self.assertNotIn('registry', c[4])
                    self.assertNotIn('ledger', c[4])
                    self.assertNotIn('tls.key', c[4])


if __name__ == '__main__':
    unittest.main()
