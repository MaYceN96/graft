"""Slice C tests: end-to-end TLS HTTP controller, concurrency race, audit fail-closed, secret scan."""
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
    generate_scoped_token,
    public_event_whitelist,
    scan_for_secrets,
    token_verifier,
)
from contractdemo.multiseat_controller import MultiseatController, multiseat_tls_server
from contractdemo.multiseat_ledger import MultiseatLedger
from contractdemo.multiseat_states import (
    EXEC_ABORTED_UNWRITTEN,
    EXEC_WRITES_RESTORED,
    PERMIT_VERIFIED_RESTORE,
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


class MultiseatTLSControllerE2ETests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cert_tmp = tempfile.TemporaryDirectory(prefix='FAKE_VX_ONLY-ms-tls-')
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
        self.tmp = tempfile.TemporaryDirectory(prefix='FAKE_VX_ONLY-ms-e2e-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.t0 = '2026-12-27T04:00:00.000000Z'
        self.nb = '2026-12-27T03:59:00.000000Z'
        self.na = '2026-12-27T05:00:00.000000Z'
        self.tok_p = generate_scoped_token()
        self.tok_a = generate_scoped_token()
        self.tok_t = generate_scoped_token()
        self.tok_o = generate_scoped_token()
        self.tok_other_scope = generate_scoped_token()
        self.registry = CredentialRegistry(
            [
                {
                    'credential_id': 'cred-p1', 'subject': 'subj-p', 'role': 'proposer',
                    'run_id': 'run-e2e', 'machine_id': 'mch_TESTp', 'allowed_target_ids': ['CONTRACT'],
                    'credential_epoch': 1, 'verifier': token_verifier(self.tok_p),
                    'not_before': self.nb, 'not_after': self.na, 'registry_revision': 1,
                },
                {
                    'credential_id': 'cred-a1', 'subject': 'subj-a', 'role': 'approver',
                    'run_id': 'run-e2e', 'machine_id': 'mch_TESTa', 'allowed_target_ids': ['CONTRACT'],
                    'credential_epoch': 1, 'verifier': token_verifier(self.tok_a),
                    'not_before': self.nb, 'not_after': self.na, 'registry_revision': 1,
                },
                {
                    'credential_id': 'cred-t1', 'subject': 'subj-t', 'role': 'target',
                    'run_id': 'run-e2e', 'machine_id': 'mch_TESTt', 'allowed_target_ids': ['CONTRACT'],
                    'credential_epoch': 1, 'verifier': token_verifier(self.tok_t),
                    'not_before': self.nb, 'not_after': self.na, 'registry_revision': 1,
                },
                {
                    'credential_id': 'cred-o1', 'subject': 'subj-o', 'role': 'operator',
                    'run_id': 'run-e2e', 'machine_id': 'mch_TESTop', 'allowed_target_ids': ['CONTRACT'],
                    'credential_epoch': 1, 'verifier': token_verifier(self.tok_o),
                    'not_before': self.nb, 'not_after': self.na, 'registry_revision': 1,
                },
                {
                    'credential_id': 'cred-x1', 'subject': 'subj-x', 'role': 'approver',
                    'run_id': 'run-e2e', 'machine_id': 'mch_TESTx', 'allowed_target_ids': ['OTHER'],
                    'credential_epoch': 1, 'verifier': token_verifier(self.tok_other_scope),
                    'not_before': self.nb, 'not_after': self.na, 'registry_revision': 1,
                },
            ],
            revision=1,
        )
        self.ledger = MultiseatLedger(self.root / 'external.jsonl')
        self.ledger.set_clock_override(self.t0)
        self.ledger.register_target('CONTRACT', 'mch_TESTt', 1)
        self.controller = MultiseatController(
            self.registry,
            self.ledger,
            expected_run_id='run-e2e',
            post_ack_readback_provider=lambda pid, mid, gen: {'sha256': self.after, 'independent': True},
        )
        self.server = multiseat_tls_server(self.controller, '127.0.0.1', 0, str(self.cert), str(self.key))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._close_server)
        self.base = f'https://127.0.0.1:{self.server.server_port}'
        self.before = digest(b'before\n')
        self.after = digest(b'after\n')

    def _close_server(self):
        self.server.shutdown()
        self.thread.join(timeout=10)
        self.server.server_close()

    def test_end_to_end_tls_multiseat_flow_and_secret_scan(self):
        # 1. Health requires valid token
        st, body = _http_json(self.base + '/v1/health', ca=self.cert)
        self.assertEqual((st, body['error']), (401, 'AUTH_INVALID'))
        st, body = _http_json(self.base + '/v1/health', token=self.tok_p, ca=self.cert)
        self.assertEqual(st, 200)
        self.assertEqual(body['role'], 'proposer')

        # 2. Proposer seals proposal (spoofed fields in body ignored/rejected)
        st, sealed = _http_json(
            self.base + '/v1/proposals/seal', method='POST',
            body={
                'proposal_id': 'prop-e2e-1',
                'target': {
                    'logical_target_id': 'CONTRACT',
                    'machine_id': 'mch_TESTt',
                    'generation': 1,
                    'resource_id': 'FILE_CONTRACT',
                },
                'before_sha256': self.before,
                'content': 'after\n',
                'failure_injection': 'none',
                'rollback_authorized': True,
                'proposal_nonce': secrets.token_hex(32),
            },
            token=self.tok_p, ca=self.cert,
        )
        self.assertEqual(st, 200)
        p_sha = sealed['proposal_sha256']

        # 3. Cross-role and cross-scope rejections (A01, A08)
        st, err = _http_json(
            self.base + '/v1/proposals/prop-e2e-1/decisions', method='POST',
            body={
                'proposal_sha256': p_sha,
                'decision': 'approve',
                'auto_rollback_authorized': True,
                'approval_nonce': secrets.token_hex(32),
                'not_before': self.nb,
                'expires_at': self.na,
            },
            token=self.tok_p, ca=self.cert,
        )
        self.assertEqual((st, err['error']), (403, 'ROLE_OR_SCOPE'))
        st, err = _http_json(
            self.base + '/v1/proposals/prop-e2e-1', token=self.tok_other_scope, ca=self.cert
        )
        self.assertEqual((st, err['error']), (403, 'ROLE_OR_SCOPE'))

        # 4. Approver approves
        st, app_resp = _http_json(
            self.base + '/v1/proposals/prop-e2e-1/decisions', method='POST',
            body={
                'proposal_sha256': p_sha,
                'decision': 'approve',
                'auto_rollback_authorized': True,
                'approval_nonce': secrets.token_hex(32),
                'not_before': self.nb,
                'expires_at': self.na,
            },
            token=self.tok_a, ca=self.cert,
        )
        self.assertEqual(st, 200)
        a_sha = app_resp['approval_sha256']

        # 5. Operator starts execution (freeze) -> point_ready -> write_intent + grant_issued
        op = self.controller.authenticate('Bearer ' + self.tok_o)
        eid, fst = self.controller.start_execution(op, 'prop-e2e-1', p_sha, a_sha, self.before)
        self.assertEqual(fst, 'frozen')
        self.ledger.record_point_ready(
            eid, point_id='pnt_TESTe2e1', point_of='mch_TESTt',
            manifest_sha256=digest(b'manifest'),
            live_source_disk_ids=['dsk_live1'], frozen_disk_ids=['dsk_frozen1'],
            topology_sha256=digest(b'topo'),
        )
        _, raw_grant, _ = self.ledger.commit_write_intent_and_issue_grant(eid)

        # 6. Approver cannot claim; target claims once over TLS
        claim_body = {
            'execution_id': eid,
            'proposal_sha256': p_sha,
            'approval_sha256': a_sha,
            'before_sha256': self.before,
            'desired_after_sha256': self.after,
            'grant': raw_grant,
        }
        st, err = _http_json(self.base + '/v1/claims', method='POST', body=claim_body,
                             token=self.tok_a, ca=self.cert)
        self.assertEqual((st, err['error']), (403, 'ROLE_OR_SCOPE'))
        st, claimed = _http_json(self.base + '/v1/claims', method='POST', body=claim_body,
                                 token=self.tok_t, ca=self.cert)
        self.assertEqual(st, 200)
        self.assertTrue(claimed['claimed'])
        # Replay claim rejected with 409 REPLAY
        st, err = _http_json(self.base + '/v1/claims', method='POST', body=claim_body,
                             token=self.tok_t, ca=self.cert)
        self.assertEqual((st, err['error']), (409, 'REPLAY'))

        # 7. Target writes, independent B/C readback matches, permit issued, target ACKs over TLS
        self.ledger.record_written_unverified(eid, self.after)
        self.ledger.verify_or_rollback(eid, readback_b_sha256=self.after, readback_c_sha256=self.after)
        pm_id, _ = self.ledger.issue_permit(
            eid, permit_kind=PERMIT_VERIFIED_RESTORE, machine_id='mch_TESTt',
            generation=1, expected_sha256=self.after,
        )
        st, restore_view = _http_json(self.base + '/v1/targets/self/restore',
                                      token=self.tok_t, ca=self.cert)
        self.assertEqual((st, restore_view['permit_id']), (200, pm_id))
        st, ack = _http_json(
            self.base + '/v1/restores/ack', method='POST',
            body={
                'permit_id': pm_id,
                'kind': PERMIT_VERIFIED_RESTORE,
                'machine_id': 'mch_TESTt',
                'generation': 1,
                'before_sha256': self.before,
                'actual_sha256': self.after,
                'frozen': False,
                'second_readback_sha256': self.after,
            },
            token=self.tok_t, ca=self.cert,
        )
        self.assertEqual((st, ack['state']), (200, EXEC_WRITES_RESTORED))

        # 8. Scan persisted ledger & sanitized audit events for ANY secret leakage
        ledger_text = self.ledger.path.read_text()
        canaries = (self.tok_p, self.tok_a, self.tok_t, self.tok_o, self.tok_other_scope, raw_grant)
        scan = scan_for_secrets(ledger_text, canaries=canaries)
        self.assertEqual(scan['canary_hits'], 0)
        self.assertEqual(scan['bearer_header_hits'], 0)
        self.assertEqual(scan['credential_field_hits'], 0)

    def test_concurrent_claim_vs_abort_race_single_winner(self):
        # Set up approved, frozen, point_ready, grant_issued execution
        st, sealed = _http_json(
            self.base + '/v1/proposals/seal', method='POST',
            body={
                'proposal_id': 'prop-race',
                'target': {
                    'logical_target_id': 'CONTRACT',
                    'machine_id': 'mch_TESTt',
                    'generation': 1,
                    'resource_id': 'FILE_CONTRACT',
                },
                'before_sha256': self.before,
                'content': 'after\n',
                'failure_injection': 'none',
                'rollback_authorized': True,
                'proposal_nonce': secrets.token_hex(32),
            },
            token=self.tok_p, ca=self.cert,
        )
        p_sha = sealed['proposal_sha256']
        st, app_resp = _http_json(
            self.base + '/v1/proposals/prop-race/decisions', method='POST',
            body={
                'proposal_sha256': p_sha,
                'decision': 'approve',
                'auto_rollback_authorized': True,
                'approval_nonce': secrets.token_hex(32),
                'not_before': self.nb,
                'expires_at': self.na,
            },
            token=self.tok_a, ca=self.cert,
        )
        a_sha = app_resp['approval_sha256']
        op = self.controller.authenticate('Bearer ' + self.tok_o)
        eid, _ = self.controller.start_execution(op, 'prop-race', p_sha, a_sha, self.before)
        self.ledger.record_point_ready(
            eid, point_id='pnt_TESTrace', point_of='mch_TESTt',
            manifest_sha256=digest(b'manifest'),
            live_source_disk_ids=['dsk_live1'], frozen_disk_ids=['dsk_frozen1'],
            topology_sha256=digest(b'topo'),
        )
        _, raw_grant, _ = self.ledger.commit_write_intent_and_issue_grant(eid)

        barrier = threading.Barrier(2)
        outcomes = {}

        def do_claim():
            barrier.wait()
            try:
                p = self.controller.authenticate('Bearer ' + self.tok_t)
                self.ledger.claim_grant(p, {
                    'execution_id': eid,
                    'proposal_sha256': p_sha,
                    'approval_sha256': a_sha,
                    'before_sha256': self.before,
                    'desired_after_sha256': self.after,
                    'grant': raw_grant,
                })
                outcomes['claim'] = 'ok'
            except MultiseatError as err:
                outcomes['claim'] = err.code

        def do_abort():
            barrier.wait()
            try:
                self.ledger.request_abort_unwritten(eid)
                outcomes['abort'] = 'ok'
            except MultiseatError as err:
                outcomes['abort'] = err.code

        t1 = threading.Thread(target=do_claim)
        t2 = threading.Thread(target=do_abort)
        t1.start(); t2.start(); t1.join(); t2.join()
        # Exactly one winner!
        self.assertEqual(sum(1 for v in outcomes.values() if v == 'ok'), 1)
        self.assertEqual(sum(1 for v in outcomes.values() if v == 'STATE_CONFLICT'), 1)

    def test_audit_write_failure_fails_closed(self):
        self.ledger.fail_audit_write = True
        st, body = _http_json(
            self.base + '/v1/proposals/seal', method='POST',
            body={
                'proposal_id': 'prop-fail-closed',
                'target': {
                    'logical_target_id': 'CONTRACT',
                    'machine_id': 'mch_TESTt',
                    'generation': 1,
                    'resource_id': 'FILE_CONTRACT',
                },
                'before_sha256': self.before,
                'content': 'after\n',
                'proposal_nonce': secrets.token_hex(32),
            },
            token=self.tok_p, ca=self.cert,
        )
        self.assertEqual((st, body['error']), (503, 'OUTCOME_UNDETERMINED'))


if __name__ == '__main__':
    unittest.main()
