"""Targeted regression tests for review findings E1, E2, E3 (2026-12-27)."""
import json
from pathlib import Path
import secrets
import ssl
import subprocess
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, build_opener, HTTPSHandler

from contractdemo.core import digest
from contractdemo.multiseat_auth import (
    CredentialRegistry,
    MultiseatError,
    Principal,
    generate_scoped_token,
    token_verifier,
)
from contractdemo.multiseat_controller import MultiseatController, multiseat_tls_server
from contractdemo.multiseat_ledger import MultiseatLedger
from contractdemo.multiseat_states import (
    EXEC_ABORTED_UNWRITTEN,
    EXEC_PENDING_REVIEW,
    LIFECYCLE_CREDENTIAL_REVOKED_COMPROMISE,
    LIFECYCLE_TARGET_GENERATION_ROTATION,
    PERMIT_ABORT_UNFREEZE,
    PROPOSAL_APPROVED,
    PROPOSAL_REVOKED,
)
from contractdemo.real_protocol import NoRedirect


def _http_json(url, method='GET', body=None, token=None, ca=None):
    data = None if body is None else json.dumps(body, sort_keys=True, separators=(',', ':')).encode('utf-8')
    headers = {'Content-Type': 'application/json', 'Connection': 'close'}
    if token:
        headers['Authorization'] = 'Bearer ' + token
    req = Request(url, data=data, headers=headers, method=method)
    ctx = ssl.create_default_context(cafile=str(ca))
    opener = build_opener(NoRedirect(), HTTPSHandler(context=ctx))
    try:
        with opener.open(req, timeout=8) as resp:
            return resp.status, json.loads(resp.read().decode('utf-8'))
    except HTTPError as err:
        raw = err.read().decode('utf-8')
        err.close()
        return err.code, json.loads(raw)


class ReviewFixesE1E2E3Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cert_tmp = tempfile.TemporaryDirectory(prefix='FAKE_VX_ONLY-e2-tls-')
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

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='FAKE_VX_ONLY-review-fixes-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.t0 = '2026-12-27T04:00:00.000000Z'
        self.nb = '2026-12-27T03:59:00.000000Z'
        self.na = '2026-12-27T05:00:00.000000Z'
        self.before = digest(b'before\n')
        self.after = digest(b'after\n')
        self.ledger = MultiseatLedger(self.root / 'ledger.jsonl')
        self.ledger.set_clock_override(self.t0)
        self.ledger.register_target('CONTRACT', 'mch_T1', 1)
        self.p = Principal('cid_p', 'subj-p', 'proposer', 'run-1', 'mch_P', ('CONTRACT',), 1, 1)
        self.a = Principal('cid_a', 'subj-a', 'approver', 'run-1', 'mch_A', ('CONTRACT',), 1, 1)
        self.t = Principal('cid_t', 'subj-t', 'target', 'run-1', 'mch_T1', ('CONTRACT',), 1, 1)

    def _seal_approve(self, pid):
        prop, p_sha, _ = self.ledger.seal_proposal(
            self.p,
            {
                'proposal_id': pid,
                'target': {
                    'logical_target_id': 'CONTRACT',
                    'machine_id': 'mch_T1',
                    'generation': 1,
                    'resource_id': 'FILE_CONTRACT',
                },
                'before_sha256': self.before,
                'content': 'after\n',
                'failure_injection': 'none',
                'rollback_authorized': False,
                'proposal_nonce': secrets.token_hex(32),
            },
        )
        self.ledger.decide_proposal(
            self.a,
            pid,
            {
                'proposal_sha256': p_sha,
                'decision': 'approve',
                'auto_rollback_authorized': False,
                'approval_nonce': secrets.token_hex(32),
                'not_before': self.nb,
                'expires_at': self.na,
            },
        )
        return p_sha

    def _issue_abort_permit(self, pid):
        self._seal_approve(pid)
        eid, _ = self.ledger.freeze_target(pid, self.before)
        self.ledger.request_abort_unwritten(eid)
        pm_id, _ = self.ledger.issue_permit(
            eid, permit_kind=PERMIT_ABORT_UNFREEZE, machine_id='mch_T1',
            generation=1, expected_sha256=self.before,
            independent_readback_sha256=self.before,
        )
        req = {
            'permit_id': pm_id, 'kind': PERMIT_ABORT_UNFREEZE,
            'machine_id': 'mch_T1', 'generation': 1,
            'before_sha256': self.before, 'actual_sha256': self.before, 'frozen': False,
        }
        return eid, pm_id, req

    def test_E1_ack_permit_rejects_wrong_principal_and_leaves_permit_unconsumed(self):
        eid, pm_id, req = self._issue_abort_permit('p-e1')
        wrong_principals = [
            ('wrong_machine', Principal('cid_w1', 'subj-w', 'target', 'run-1', 'mch_OTHER', ('CONTRACT',), 1, 1), 403),
            ('wrong_run', Principal('cid_w2', 'subj-t', 'target', 'run-OTHER', 'mch_T1', ('CONTRACT',), 1, 1), 403),
            ('wrong_scope', Principal('cid_w3', 'subj-t', 'target', 'run-1', 'mch_T1', ('OTHER',), 1, 1), 403),
            ('stale_registry', Principal('cid_t', 'subj-t', 'target', 'run-1', 'mch_T1', ('CONTRACT',), 1, 99), 409),
        ]
        for label, bad_p, expected_status in wrong_principals:
            with self.assertRaises(MultiseatError, msg=label) as ctx:
                self.ledger.ack_permit(bad_p, req, second_readback_sha256=self.before)
            self.assertEqual(ctx.exception.http_status, expected_status, label)
            # Permit MUST remain unconsumed and target NOT unfrozen
            snap = self.ledger.snapshot()
            self.assertFalse(snap['permits'][pm_id]['consumed'], label)
            self.assertFalse(snap['executions'][eid]['target_unfrozen'], label)

        # Valid target succeeds after rejections
        self.assertEqual(
            self.ledger.ack_permit(self.t, req, second_readback_sha256=self.before),
            EXEC_ABORTED_UNWRITTEN,
        )

    def test_E1_ack_permit_rejects_revoked_epoch_and_stale_generation(self):
        eid, pm_id, req = self._issue_abort_permit('p-e1-rev')
        self.ledger.apply_lifecycle_event(
            LIFECYCLE_CREDENTIAL_REVOKED_COMPROMISE,
            subject='subj-t', affected_epoch=1, reason='canary-revoked',
            revoked_credential_ids=['cid_t'],
        )
        t_new_rev = Principal('cid_t', 'subj-t', 'target', 'run-1', 'mch_T1', ('CONTRACT',), 1, 2)
        with self.assertRaises(MultiseatError) as ctx:
            self.ledger.ack_permit(t_new_rev, req, second_readback_sha256=self.before)
        self.assertEqual(ctx.exception.http_status, 401)
        self.assertFalse(self.ledger.snapshot()['permits'][pm_id]['consumed'])

        # Rotate target generation to 2 -> old generation permit rejected
        self.ledger.apply_lifecycle_event(
            LIFECYCLE_TARGET_GENERATION_ROTATION,
            logical_target_id='CONTRACT', new_machine_id='mch_T1', new_generation=2,
            revoked_credential_ids=['cid_t'],
        )
        t_g2 = Principal('cid_t2', 'subj-t', 'target', 'run-1', 'mch_T1', ('CONTRACT',), 2, 3)
        with self.assertRaises(MultiseatError) as ctx:
            self.ledger.ack_permit(t_g2, req, second_readback_sha256=self.before)
        self.assertEqual(ctx.exception.code, 'GENERATION_STALE')
        self.assertFalse(self.ledger.snapshot()['permits'][pm_id]['consumed'])

    def test_E2_http_ack_ignores_body_readback_when_observer_missing_or_non_independent(self):
        tok_t = generate_scoped_token()
        reg = CredentialRegistry(
            [{
                'credential_id': 'cid_t', 'subject': 'subj-t', 'role': 'target',
                'run_id': 'run-1', 'machine_id': 'mch_T1', 'allowed_target_ids': ['CONTRACT'],
                'credential_epoch': 1, 'verifier': token_verifier(tok_t),
                'not_before': self.nb, 'not_after': self.na, 'registry_revision': 1,
            }],
            revision=1,
        )
        for mode, provider in (
            ('missing_observer', None),
            ('non_independent', lambda pid, mid, gen: {'sha256': self.before, 'independent': False}),
            ('mismatch', lambda pid, mid, gen: {'sha256': self.after, 'independent': True}),
        ):
            sub_ledger = MultiseatLedger(self.root / f'e2-{mode}.jsonl')
            sub_ledger.set_clock_override(self.t0)
            sub_ledger.register_target('CONTRACT', 'mch_T1', 1)
            p_sha = sub_ledger.seal_proposal(self.p, {
                'proposal_id': 'p-e2-' + mode,
                'target': {'logical_target_id': 'CONTRACT', 'machine_id': 'mch_T1',
                           'generation': 1, 'resource_id': 'FILE_CONTRACT'},
                'before_sha256': self.before, 'content': 'after\n',
                'failure_injection': 'none', 'rollback_authorized': False,
                'proposal_nonce': secrets.token_hex(32),
            })[1]
            sub_ledger.decide_proposal(self.a, 'p-e2-' + mode, {
                'proposal_sha256': p_sha, 'decision': 'approve', 'auto_rollback_authorized': False,
                'approval_nonce': secrets.token_hex(32), 'not_before': self.nb, 'expires_at': self.na,
            })
            eid, _ = sub_ledger.freeze_target('p-e2-' + mode, self.before)
            sub_ledger.request_abort_unwritten(eid)
            pm_id, _ = sub_ledger.issue_permit(
                eid, permit_kind=PERMIT_ABORT_UNFREEZE, machine_id='mch_T1',
                generation=1, expected_sha256=self.before, independent_readback_sha256=self.before,
            )
            ctrl = MultiseatController(reg, sub_ledger, expected_run_id='run-1',
                                       post_ack_readback_provider=provider)
            srv = multiseat_tls_server(ctrl, '127.0.0.1', 0, str(self.cert), str(self.key))
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                base = f'https://127.0.0.1:{srv.server_port}'
                st, body = _http_json(
                    base + '/v1/restores/ack', method='POST',
                    body={
                        'permit_id': pm_id, 'kind': PERMIT_ABORT_UNFREEZE,
                        'machine_id': 'mch_T1', 'generation': 1,
                        'before_sha256': self.before, 'actual_sha256': self.before,
                        'frozen': False,
                        # Attacker/client tries to spoof independent readback in request body:
                        'second_readback_sha256': self.before,
                    },
                    token=tok_t, ca=self.cert,
                )
                self.assertEqual(st, 200, mode)
                self.assertEqual(body['state'], EXEC_PENDING_REVIEW, mode)
                self.assertFalse(sub_ledger.snapshot()['permits'][pm_id]['consumed'], mode)
            finally:
                srv.shutdown(); th.join(timeout=10); srv.server_close()

    def test_E3_compromise_revocation_all_four_stages(self):
        # Stage 1: unfrozen unconsumed
        self._seal_approve('p-s1')
        # Stage 2: frozen unconsumed
        self.ledger.register_target('T2', 'mch_T2', 1)
        p2 = self.p
        self.ledger.seal_proposal(
            Principal('cid_p', 'subj-p', 'proposer', 'run-1', 'mch_P', ('CONTRACT', 'T2'), 1, 1),
            {'proposal_id': 'p-s2', 'target': {'logical_target_id': 'T2', 'machine_id': 'mch_T2',
             'generation': 1, 'resource_id': 'FILE'}, 'before_sha256': self.before, 'content': 'after\n',
             'proposal_nonce': secrets.token_hex(32)},
        )
        p2_sha = self.ledger.snapshot()['proposals']['p-s2']['proposal_sha256']
        self.ledger.decide_proposal(
            Principal('cid_a', 'subj-a', 'approver', 'run-1', 'mch_A', ('CONTRACT', 'T2'), 1, 1),
            'p-s2', {'proposal_sha256': p2_sha, 'decision': 'approve', 'auto_rollback_authorized': False,
                     'approval_nonce': secrets.token_hex(32), 'not_before': self.nb, 'expires_at': self.na},
        )
        eid2, _ = self.ledger.freeze_target('p-s2', self.before)
        # Stage 3: point_ready unconsumed
        self.ledger.register_target('T3', 'mch_T3', 1)
        self.ledger.seal_proposal(
            Principal('cid_p', 'subj-p', 'proposer', 'run-1', 'mch_P', ('T3',), 1, 1),
            {'proposal_id': 'p-s3', 'target': {'logical_target_id': 'T3', 'machine_id': 'mch_T3',
             'generation': 1, 'resource_id': 'FILE'}, 'before_sha256': self.before, 'content': 'after\n',
             'proposal_nonce': secrets.token_hex(32)},
        )
        p3_sha = self.ledger.snapshot()['proposals']['p-s3']['proposal_sha256']
        self.ledger.decide_proposal(
            Principal('cid_a', 'subj-a', 'approver', 'run-1', 'mch_A', ('T3',), 1, 1),
            'p-s3', {'proposal_sha256': p3_sha, 'decision': 'approve', 'auto_rollback_authorized': False,
                     'approval_nonce': secrets.token_hex(32), 'not_before': self.nb, 'expires_at': self.na},
        )
        eid3, _ = self.ledger.freeze_target('p-s3', self.before)
        self.ledger.record_point_ready(
            eid3, point_id='pnt_TESTs3', point_of='mch_T3',
            manifest_sha256=digest(b'm'), live_source_disk_ids=['dsk_l'],
            frozen_disk_ids=['dsk_f'], topology_sha256=digest(b't'),
        )
        # Stage 4: consumed (write_intent + grant_issued)
        self.ledger.register_target('T4', 'mch_T4', 1)
        self.ledger.seal_proposal(
            Principal('cid_p', 'subj-p', 'proposer', 'run-1', 'mch_P', ('T4',), 1, 1),
            {'proposal_id': 'p-s4', 'target': {'logical_target_id': 'T4', 'machine_id': 'mch_T4',
             'generation': 1, 'resource_id': 'FILE'}, 'before_sha256': self.before, 'content': 'after\n',
             'proposal_nonce': secrets.token_hex(32)},
        )
        p4_sha = self.ledger.snapshot()['proposals']['p-s4']['proposal_sha256']
        self.ledger.decide_proposal(
            Principal('cid_a', 'subj-a', 'approver', 'run-1', 'mch_A', ('T4',), 1, 1),
            'p-s4', {'proposal_sha256': p4_sha, 'decision': 'approve', 'auto_rollback_authorized': False,
                     'approval_nonce': secrets.token_hex(32), 'not_before': self.nb, 'expires_at': self.na},
        )
        eid4, _ = self.ledger.freeze_target('p-s4', self.before)
        self.ledger.record_point_ready(
            eid4, point_id='pnt_TESTs4', point_of='mch_T4',
            manifest_sha256=digest(b'm'), live_source_disk_ids=['dsk_l'],
            frozen_disk_ids=['dsk_f'], topology_sha256=digest(b't'),
        )
        self.ledger.commit_write_intent_and_issue_grant(eid4)

        # Trigger compromise revocation on approver epoch 1
        self.ledger.apply_lifecycle_event(
            LIFECYCLE_CREDENTIAL_REVOKED_COMPROMISE,
            subject='subj-a', affected_epoch=1, reason='canary-leak',
            revoked_credential_ids=['cid_a'],
        )
        snap = self.ledger.snapshot()
        # Stages 1, 2, 3 (all unconsumed) MUST be revoked!
        self.assertEqual(snap['proposals']['p-s1']['proposal_state'], PROPOSAL_REVOKED)
        self.assertEqual(snap['proposals']['p-s2']['proposal_state'], PROPOSAL_REVOKED)
        self.assertEqual(snap['executions'][eid2]['state'], EXEC_PENDING_REVIEW)
        self.assertEqual(snap['proposals']['p-s3']['proposal_state'], PROPOSAL_REVOKED)
        self.assertEqual(snap['executions'][eid3]['state'], EXEC_PENDING_REVIEW)
        # Stage 4 (consumed) keeps historical proposal_state=approved and execution pending_review
        self.assertEqual(snap['proposals']['p-s4']['proposal_state'], PROPOSAL_APPROVED)
        self.assertEqual(snap['executions'][eid4]['state'], EXEC_PENDING_REVIEW)

    def test_E3_revoke_vs_consume_concurrency_single_winner(self):
        self._seal_approve('p-race-e3')
        eid, _ = self.ledger.freeze_target('p-race-e3', self.before)
        self.ledger.record_point_ready(
            eid, point_id='pnt_TESTrace3', point_of='mch_T1',
            manifest_sha256=digest(b'm'), live_source_disk_ids=['dsk_l'],
            frozen_disk_ids=['dsk_f'], topology_sha256=digest(b't'),
        )
        barrier = threading.Barrier(2)
        outcomes = {}

        def do_consume():
            barrier.wait()
            try:
                self.ledger.commit_write_intent_and_issue_grant(eid)
                outcomes['consume'] = 'ok'
            except MultiseatError as err:
                outcomes['consume'] = err.code

        def do_revoke():
            barrier.wait()
            self.ledger.apply_lifecycle_event(
                LIFECYCLE_CREDENTIAL_REVOKED_COMPROMISE,
                subject='subj-a', affected_epoch=1, reason='race-revoke',
                revoked_credential_ids=['cid_a'],
            )
            outcomes['revoke'] = 'ok'

        t1 = threading.Thread(target=do_consume)
        t2 = threading.Thread(target=do_revoke)
        t1.start(); t2.start(); t1.join(); t2.join()
        snap = self.ledger.snapshot()
        # Either revoke won (proposal revoked, consume refused) OR consume won (consumed, exec pending_review)
        if outcomes['consume'] == 'ok':
            self.assertIsNotNone(snap['proposals']['p-race-e3']['approval_consumed_at'])
            self.assertEqual(snap['executions'][eid]['state'], EXEC_PENDING_REVIEW)
        else:
            self.assertEqual(snap['proposals']['p-race-e3']['proposal_state'], PROPOSAL_REVOKED)
            self.assertIsNone(snap['proposals']['p-race-e3']['approval_consumed_at'])


if __name__ == '__main__':
    unittest.main()
