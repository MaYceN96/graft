import datetime as dt
import json
import multiprocessing
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from urllib.error import HTTPError

from contractdemo.core import Workflow, Rejected, digest, canonical
from contractdemo.guest import Guest, server as guest_server
from contractdemo.controller import server as controller_server
from contractdemo.httpio import call

BEFORE = digest(b'old')
AFTER = digest(b'new')
EXPIRY = '2099-01-01T00:00:00+00:00'

def approval_worker(path, q):
    try:
        Workflow(path).authorize('p')
        q.put('ok')
    except Rejected:
        q.put('rejected')

class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'ledger.jsonl'
        self.w = Workflow(self.path)

    def proposed(self, pid='p', target='FAKE-contract'):
        return self.w.propose(pid, target, 'new', BEFORE)

    def ready(self):
        self.proposed()
        self.w.approve('p', 'FAKE-NONCE', EXPIRY, 'FAKE-REVIEWER', True)
        self.w.freeze('p', BEFORE, True)
        return self.w.point('p', 'FAKE-P0', True, ['FAKE-boot'], 'none', 'FAKE-v1')

    def applied(self):
        self.ready()
        r = self.w.authorize('p')
        self.w.claim('p', r['grant'], r['target'], r['content'], BEFORE)
        return self.w.applied('p', AFTER)

    def rolled_back(self):
        self.applied()
        self.w.validate('p', digest(b'wrong'), False)
        return self.w.rollback('p', 'FAKE-P0', 'FAKE-M2', BEFORE, True, True, ['FAKE-copy'])

    def test_hash_binding_is_exact_utf8_canonical_json(self):
        r = self.proposed()
        self.assertEqual(r['proposal_sha256'], digest(canonical({'target': 'FAKE-contract',
                           'content': 'new', 'expected_before_sha256': BEFORE})))
        self.assertNotEqual(r['proposal_sha256'], AFTER)

    def test_approval_nonce_replay_rejected(self):
        self.proposed()
        self.w.approve('p', 'FAKE-N', EXPIRY, 'FAKE-APPROVER')
        self.proposed('p2')
        with self.assertRaises(Rejected):
            self.w.approve('p2', 'FAKE-N', EXPIRY, 'FAKE-APPROVER')

    def test_expired_or_naive_approval_rejected(self):
        self.proposed()
        for expiry in ('2000-01-01T00:00:00+00:00', '2099-01-01T00:00:00', 'bad'):
            with self.assertRaises(Rejected):
                self.w.approve('p', 'FAKE-N', expiry, 'FAKE-A')

    def test_before_hash_mismatch_does_not_consume(self):
        self.proposed()
        self.w.approve('p', 'FAKE-N', EXPIRY, 'FAKE-A')
        with self.assertRaises(Rejected): self.w.freeze('p', AFTER, True)
        r = self.w.ledger.get('p')
        self.assertEqual(r['state'], 'approved')
        self.assertIsNone(r['approval_consumed_at'])

    def test_not_frozen_cannot_record_point(self):
        self.proposed()
        with self.assertRaises(Rejected):
            self.w.point('p', 'FAKE-P0', True, ['FAKE-boot'], 'none', 'v1')

    def test_only_one_current_point_and_old_never_reactivated(self):
        self.ready()
        self.w.point('p', 'FAKE-P1', True, ['FAKE-boot'], 'none', 'v1')
        r = self.w.ledger.get('p')
        self.assertEqual(r['point_id'], 'FAKE-P1')
        self.assertEqual(r['invalidated_points'], ['FAKE-P0'])
        with self.assertRaises(Rejected):
            self.w.point('p', 'FAKE-P0', True, ['FAKE-boot'], 'none', 'v1')

    def test_consumption_durable_before_authorization(self):
        self.ready()
        self.w.authorize('p')
        rows = [json.loads(x) for x in self.path.read_text().splitlines()]
        attempted = next(r for r in rows if r['state'] == 'write_attempted')
        authorized = rows[-1]
        self.assertIsNotNone(attempted['approval_consumed_at'])
        self.assertIsNone(attempted['grant'])
        self.assertEqual(authorized['state'], 'write_authorized')
        with self.assertRaises(Rejected): self.w.authorize('p')

    def test_one_time_grant_and_payload_binding(self):
        self.ready(); r = self.w.authorize('p')
        with self.assertRaises(Rejected):
            self.w.claim('p', r['grant'], r['target'], 'evil', BEFORE)
        self.w.claim('p', r['grant'], r['target'], 'new', BEFORE)
        with self.assertRaises(Rejected):
            self.w.claim('p', r['grant'], r['target'], 'new', BEFORE)

    def test_approval_authorization_concurrent_processes(self):
        self.ready(); q = multiprocessing.Queue()
        workers = [multiprocessing.Process(target=approval_worker, args=(self.path, q)) for _ in range(2)]
        for p in workers: p.start()
        for p in workers:
            p.join(5); self.assertFalse(p.is_alive()); self.assertEqual(p.exitcode, 0)
        self.assertEqual(sorted([q.get(timeout=2), q.get(timeout=2)]), ['ok', 'rejected'])
        q.close(); q.join_thread()

    def test_pending_never_automatically_exits_on_restart(self):
        self.ready(); self.w.authorize('p')
        self.w.recover()
        self.assertEqual(self.w.ledger.get('p')['state'], 'pending_review')
        self.w.recover()
        self.assertEqual(self.w.ledger.get('p')['state'], 'pending_review')
        with self.assertRaises(Rejected): self.w.restore('p', True, True, True)
        with self.assertRaises(Rejected): self.w.authorize('p')

    def test_pending_exit_requires_external_judgement(self):
        self.ready(); self.w.authorize('p'); self.w.uncertain('p', 'FAKE timeout')
        with self.assertRaises(Rejected): self.w.judge('p', '', [], 'verified')
        with self.assertRaises(Rejected): self.w.judge('p', 'FAKE-A', ['FAKE evidence'], 'writes_restored')
        self.w.judge('p', 'FAKE-A', ['FAKE independent verification'], 'rollback_started')
        self.assertEqual(self.w.ledger.get('p')['judgement']['actor'], 'FAKE-A')

    def test_undetermined_is_not_automatic_rollback(self):
        self.applied()
        self.w.validate('p', None, False, 'undetermined')
        self.assertEqual(self.w.ledger.get('p')['state'], 'pending_review')

    def test_deterministic_failure_requires_rollback_approval(self):
        self.proposed(); self.w.approve('p', 'FAKE-N', EXPIRY, 'FAKE-A', False)
        self.w.freeze('p', BEFORE, True)
        self.w.point('p', 'FAKE-P0', True, ['FAKE-boot'], 'none', 'v1')
        r = self.w.authorize('p'); self.w.claim('p', r['grant'], r['target'], 'new', BEFORE)
        self.w.applied('p', AFTER); self.w.validate('p', AFTER, False)
        self.assertEqual(self.w.ledger.get('p')['state'], 'pending_review')

    def test_file_hash_alone_does_not_verify_behavior(self):
        self.applied(); self.w.validate('p', AFTER, False)
        self.assertEqual(self.w.ledger.get('p')['state'], 'rollback_started')

    def test_rollback_old_point_rejected(self):
        self.ready(); self.w.point('p', 'FAKE-P1', True, ['FAKE-boot'], 'none', 'v1')
        r = self.w.authorize('p'); self.w.claim('p', r['grant'], r['target'], 'new', BEFORE)
        self.w.applied('p', AFTER); self.w.validate('p', AFTER, False)
        with self.assertRaises(Rejected):
            self.w.rollback('p', 'FAKE-P0', 'FAKE-M2', BEFORE, True, True, ['FAKE-copy'])

    def test_verified_restore_needs_readiness(self):
        self.applied(); self.w.validate('p', AFTER, True)
        with self.assertRaises(Rejected): self.w.restore('p')
        self.w.restore('p', dry_run=True, ledger_ok=True)
        self.assertEqual(self.w.ledger.get('p')['outcome'], 'verified')

    def test_rollback_restore_requires_old_machine_stopped(self):
        self.rolled_back()
        with self.assertRaises(Rejected): self.w.restore('p', False, True, True)
        self.w.restore('p', True, True, True)
        self.assertEqual(self.w.ledger.get('p')['outcome'], 'rolled_back')

    def test_rolled_back_cannot_replay_approval(self):
        self.rolled_back()
        with self.assertRaises(Rejected): self.w.authorize('p')
        with self.assertRaises(Rejected): self.w.point('p', 'FAKE-P2', True, ['boot'], 'none', 'v1')

    def test_restore_illegal_from_intermediate_state(self):
        self.ready()
        with self.assertRaises(Rejected): self.w.restore('p', True, True, True)

    def test_partial_tail_refuses_instead_of_truncates(self):
        self.proposed()
        with open(self.path, 'ab') as f: f.write(b'{"partial":')
        size = self.path.stat().st_size
        with self.assertRaises(Rejected): self.w.ledger.get('p')
        self.assertEqual(self.path.stat().st_size, size)

    def test_two_proposals_can_propose_but_only_one_reserves_target(self):
        self.ready(); self.proposed('p2')
        self.w.approve('p2', 'FAKE-N2', EXPIRY, 'FAKE-A')
        with self.assertRaises(Rejected): self.w.freeze('p2', BEFORE, True)

class HTTPTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.w = Workflow(self.root / 'external' / 'ledger.jsonl')
        self.file = self.root / 'guest' / 'contract.txt'
        self.file.parent.mkdir(); self.file.write_text('old')
        self.ctrl = self.start(controller_server(self.w))
        self.guest = Guest(self.file, 'FAKE-contract', self.ctrl)
        self.url = self.start(guest_server(self.guest))

    def start(self, server):
        thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
        def cleanup():
            server.shutdown(); server.server_close(); thread.join(3)
        self.addCleanup(cleanup)
        return 'http://127.0.0.1:' + str(server.server_address[1])

    def cli(self, *args, success=True):
        p = subprocess.run([sys.executable, '-m', 'contractdemo.cli', '--ledger',
                            str(self.w.ledger.path), *args], capture_output=True, text=True, timeout=8)
        self.assertEqual(p.returncode == 0, success, p.stdout + p.stderr)
        return json.loads(p.stdout if success else p.stderr)

    def prepare(self):
        self.cli('propose', 'p', '--target', 'FAKE-contract', '--content', 'new', '--before', BEFORE)
        self.cli('approve', 'p', '--nonce', 'FAKE-N', '--expiry', EXPIRY, '--actor', 'FAKE-A', '--auto-rollback')
        self.cli('freeze', 'p', '--guest', self.url)
        self.cli('point', 'p', '--id', 'FAKE-P0', '--disks', 'FAKE-boot', '--egress', 'none',
                 '--baseline', 'FAKE-v1', '--fake-ready')
        return self.cli('authorize', 'p')

    def test_actual_http_and_cli_write_verify_restore(self):
        self.prepare()
        self.assertEqual(self.cli('apply', 'p', '--guest', self.url)['state'], 'applied')
        self.assertEqual(self.file.read_text(), 'new')
        self.assertEqual(self.cli('verify', 'p', '--guest', self.url)['state'], 'verified')
        self.assertFalse(self.cli('restore', 'p', '--guest', self.url)['frozen'])
        self.cli('apply', 'p', '--guest', self.url, success=False)
        self.assertEqual(self.file.read_text(), 'new')

    def test_http_grant_replay_cannot_write_again(self):
        r = self.prepare()
        body = dict(pid='p', grant=r['grant'], target=r['target'], content='new', before=BEFORE)
        self.assertEqual(call(self.url, '/apply', body)['sha256'], AFTER)
        with self.assertRaises(HTTPError): call(self.url, '/apply', body)
        self.assertEqual(self.file.read_text(), 'new')

    def test_guest_target_mismatch_leaves_original_file(self):
        r = self.prepare()
        with self.assertRaises(HTTPError):
            call(self.url, '/apply', dict(pid='p', grant=r['grant'], target='FAKE-other',
                                        content='new', before=BEFORE))
        self.assertEqual(self.file.read_text(), 'old')
        self.assertFalse(self.w.ledger.get('p')['grant_used'])

    def test_restart_invalidates_inflight_grant_and_does_not_write(self):
        r = self.prepare(); self.w.recover()
        with self.assertRaises(HTTPError):
            call(self.url, '/apply', dict(pid='p', grant=r['grant'], target=r['target'],
                                        content='new', before=BEFORE))
        self.assertEqual(self.file.read_text(), 'old')
        self.assertEqual(self.w.ledger.get('p')['state'], 'pending_review')


class RestoreCrashTests(unittest.TestCase):
    setUp = WorkflowTests.setUp
    proposed = WorkflowTests.proposed
    ready = WorkflowTests.ready
    applied = WorkflowTests.applied
    def test_prepared_restore_is_not_writes_restored(self):
        self.applied(); self.w.validate('p', AFTER, True)
        self.w.prepare_restore('p', dry_run=True, ledger_ok=True)
        self.assertEqual(self.w.ledger.get('p')['state'], 'verified')
        self.assertIsNone(self.w.ledger.get('p')['writes_restored_at'])
        self.w.recover()
        self.assertEqual(self.w.ledger.get('p')['state'], 'pending_review')

if __name__ == '__main__':
    unittest.main()
