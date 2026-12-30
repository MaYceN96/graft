"""Slice B unit tests: transactional ledger, abort barrier, lifecycle enums, recovery binding."""
import datetime as dt
import json
from pathlib import Path
import secrets
import tempfile
import threading
import unittest

from contractdemo.core import digest
from contractdemo.multiseat_auth import MultiseatError, Principal, generate_credential_id, generate_scoped_token, token_verifier
from contractdemo.multiseat_ledger import MultiseatLedger
from contractdemo.multiseat_states import (
    EXEC_ABORTED_UNWRITTEN,
    EXEC_PENDING_REVIEW,
    EXEC_ROLLED_BACK,
    EXEC_ROLLBACK_STARTED,
    EXEC_VERIFIED,
    EXEC_WRITES_RESTORED,
    EXEC_WRITE_ATTEMPTED,
    LIFECYCLE_CREDENTIAL_REVOKED_COMPROMISE,
    LIFECYCLE_CREDENTIAL_ROTATION_NORMAL,
    LIFECYCLE_TARGET_GENERATION_ROTATION,
    PERMIT_ABORT_UNFREEZE,
    PERMIT_ROLLBACK_RESTORE,
    PERMIT_VERIFIED_RESTORE,
    PROPOSAL_REVOKED,
)


def _p(role, subject, machine_id, epoch=1, targets=('CONTRACT',)):
    return Principal(
        credential_id=f'cred-{role}-{epoch}',
        subject=subject,
        role=role,
        run_id='run-fixture-01',
        machine_id=machine_id,
        allowed_target_ids=targets,
        credential_epoch=epoch,
        registry_revision=1,
    )


class MultiseatLedgerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='FAKE_VX_ONLY-ledger-')
        self.addCleanup(self.tmp.cleanup)
        self.ledger = MultiseatLedger(Path(self.tmp.name) / 'external.jsonl')
        self.t0 = '2026-12-27T04:00:00.000000Z'
        self.nb = '2026-12-27T03:59:00.000000Z'
        self.exp = '2026-12-27T04:10:00.000000Z'
        self.ledger.set_clock_override(self.t0)
        self.ledger.register_target('CONTRACT', 'mch_TESTt1', 1)
        self.proposer = _p('proposer', 'subj-p', 'mch_TESTp1')
        self.approver = _p('approver', 'subj-a', 'mch_TESTa1')
        self.target = _p('target', 'subj-t', 'mch_TESTt1')
        self.before = digest(b'before\n')
        self.after = digest(b'after\n')

    def _seal_and_approve(self, pid='p1', nonce_p=None, nonce_a=None, injection='none',
                          rollback=True, proposer=None, approver=None, decision='approve'):
        pr = proposer or self.proposer
        ap = approver or self.approver
        prop, p_sha, _ = self.ledger.seal_proposal(
            pr,
            {
                'proposal_id': pid,
                'target': {
                    'logical_target_id': 'CONTRACT',
                    'machine_id': 'mch_TESTt1',
                    'generation': 1,
                    'resource_id': 'FILE_CONTRACT',
                },
                'before_sha256': self.before,
                'content': 'after\n',
                'failure_injection': injection,
                'rollback_authorized': rollback,
                'proposal_nonce': nonce_p or secrets.token_hex(32),
            },
        )
        app, a_sha, _ = self.ledger.decide_proposal(
            ap,
            pid,
            {
                'proposal_sha256': p_sha,
                'decision': decision,
                'auto_rollback_authorized': rollback,
                'approval_nonce': nonce_a or secrets.token_hex(32),
                'not_before': self.nb,
                'expires_at': self.exp,
            },
        )
        return prop, p_sha, app, a_sha

    def _prepare_grant(self, pid='p1', injection='none', rollback=True):
        prop, p_sha, app, a_sha = self._seal_and_approve(pid=pid, injection=injection, rollback=rollback)
        eid, st = self.ledger.freeze_target(pid, self.before)
        self.assertEqual(st, 'frozen')
        self.ledger.record_point_ready(
            eid,
            point_id='pnt_TEST' + pid,
            point_of='mch_TESTt1',
            manifest_sha256=digest(b'manifest'),
            live_source_disk_ids=['dsk_live1'],
            frozen_disk_ids=['dsk_frozen1'],
            topology_sha256=digest(b'topo'),
        )
        _, raw_grant, _ = self.ledger.commit_write_intent_and_issue_grant(eid)
        return eid, prop, p_sha, app, a_sha, raw_grant

    def test_full_verified_path_and_no_raw_grant_in_ledger(self):
        eid, prop, p_sha, app, a_sha, raw_grant = self._prepare_grant()
        self.assertNotIn(raw_grant, self.ledger.path.read_text())
        claim = self.ledger.claim_grant(self.target, {
            'execution_id': eid,
            'proposal_sha256': p_sha,
            'approval_sha256': a_sha,
            'before_sha256': self.before,
            'desired_after_sha256': self.after,
            'grant': raw_grant,
        })
        self.assertTrue(claim['claimed'])
        # Replay claim rejected
        with self.assertRaises(MultiseatError) as ctx:
            self.ledger.claim_grant(self.target, {
                'execution_id': eid,
                'proposal_sha256': p_sha,
                'approval_sha256': a_sha,
                'before_sha256': self.before,
                'desired_after_sha256': self.after,
                'grant': raw_grant,
            })
        self.assertEqual(ctx.exception.code, 'REPLAY')
        self.ledger.record_written_unverified(eid, self.after)
        # O01: mismatched B/C readback must NOT verify
        res = self.ledger.verify_or_rollback(eid, readback_b_sha256=self.after, readback_c_sha256=self.before)
        self.assertEqual(res, EXEC_PENDING_REVIEW)
        # Non-proposer adjudicates back to verified
        with self.assertRaises(MultiseatError):
            self.ledger.adjudicate_review(eid, actor_subject='subj-p', evidence_sha256=digest(b'ev'), target_state=EXEC_VERIFIED)
        self.ledger.adjudicate_review(eid, actor_subject='subj-a', evidence_sha256=digest(b'ev'), target_state=EXEC_VERIFIED)
        pm_id, _ = self.ledger.issue_permit(
            eid, permit_kind=PERMIT_VERIFIED_RESTORE, machine_id='mch_TESTt1',
            generation=1, expected_sha256=self.after,
        )
        # Cross-kind permit ACK rejected
        with self.assertRaises(MultiseatError):
            self.ledger.ack_permit(self.target, {
                'permit_id': pm_id, 'kind': PERMIT_ABORT_UNFREEZE,
                'machine_id': 'mch_TESTt1', 'generation': 1,
                'before_sha256': self.before, 'actual_sha256': self.after, 'frozen': False,
            }, second_readback_sha256=self.after)
        final = self.ledger.ack_permit(self.target, {
            'permit_id': pm_id, 'kind': PERMIT_VERIFIED_RESTORE,
            'machine_id': 'mch_TESTt1', 'generation': 1,
            'before_sha256': self.before, 'actual_sha256': self.after, 'frozen': False,
        }, second_readback_sha256=self.after)
        self.assertEqual(final, EXEC_WRITES_RESTORED)

    def test_V2_01_abort_wins_blocks_claim(self):
        eid, prop, p_sha, app, a_sha, raw_grant = self._prepare_grant()
        self.ledger.request_abort_unwritten(eid)
        with self.assertRaises(MultiseatError) as ctx:
            self.ledger.claim_grant(self.target, {
                'execution_id': eid,
                'proposal_sha256': p_sha,
                'approval_sha256': a_sha,
                'before_sha256': self.before,
                'desired_after_sha256': self.after,
                'grant': raw_grant,
            })
        self.assertEqual(ctx.exception.code, 'STATE_CONFLICT')
        pm_id, _ = self.ledger.issue_permit(
            eid, permit_kind=PERMIT_ABORT_UNFREEZE, machine_id='mch_TESTt1',
            generation=1, expected_sha256=self.before,
            independent_readback_sha256=self.before,
        )
        final = self.ledger.ack_permit(self.target, {
            'permit_id': pm_id, 'kind': PERMIT_ABORT_UNFREEZE,
            'machine_id': 'mch_TESTt1', 'generation': 1,
            'before_sha256': self.before, 'actual_sha256': self.before, 'frozen': False,
        }, second_readback_sha256=self.before)
        self.assertEqual(final, EXEC_ABORTED_UNWRITTEN)
        self.assertIsNone(self.ledger.snapshot()['executions'][eid]['recovery_id'])

    def test_V2_02_claim_wins_blocks_abort_unwritten(self):
        eid, prop, p_sha, app, a_sha, raw_grant = self._prepare_grant()
        self.ledger.claim_grant(self.target, {
            'execution_id': eid,
            'proposal_sha256': p_sha,
            'approval_sha256': a_sha,
            'before_sha256': self.before,
            'desired_after_sha256': self.after,
            'grant': raw_grant,
        })
        with self.assertRaises(MultiseatError) as ctx:
            self.ledger.request_abort_unwritten(eid)
        self.assertEqual(ctx.exception.code, 'STATE_CONFLICT')
        # Crash/restart after claim moves to pending_review, NOT aborted_unwritten
        self.ledger.recover()
        self.assertEqual(self.ledger.snapshot()['executions'][eid]['state'], EXEC_PENDING_REVIEW)

    def test_F33_recover_preserves_clean_grant_issued_and_allows_single_claim(self):
        eid, prop, p_sha, app, a_sha, raw_grant = self._prepare_grant(pid='f33-clean')
        events_before = [json.loads(line) for line in self.ledger.path.read_text().splitlines() if line.strip()]
        grant_issued_before = [e for e in events_before if e['kind'] == 'grant_issued']
        write_intent_before = [e for e in events_before if e['kind'] == 'write_intent']

        restarted = MultiseatLedger(self.ledger.path)
        restarted.set_clock_override('2026-12-27T04:00:30.000000Z')
        changed = restarted.recover()
        self.assertEqual(changed, [])
        ex = restarted.snapshot()['executions'][eid]
        self.assertEqual(ex['state'], 'grant_issued')
        self.assertIsNone(ex['pending_reason'])
        self.assertFalse(ex['grant_used'])
        self.assertNotIn(raw_grant, restarted.path.read_text())

        events_after = [json.loads(line) for line in restarted.path.read_text().splitlines() if line.strip()]
        self.assertEqual(len([e for e in events_after if e['kind'] == 'grant_issued']), len(grant_issued_before))
        self.assertEqual(len([e for e in events_after if e['kind'] == 'write_intent']), len(write_intent_before))
        self.assertEqual(len([e for e in events_after if e['kind'] == 'pending_review']), 0)

        # Re-issue is still blocked
        with self.assertRaises(MultiseatError) as ctx:
            restarted.commit_write_intent_and_issue_grant(eid)
        self.assertEqual(ctx.exception.code, 'REPLAY')

        # Original grant can still be claimed exactly once
        claim = restarted.claim_grant(self.target, {
            'execution_id': eid,
            'proposal_sha256': p_sha,
            'approval_sha256': a_sha,
            'before_sha256': self.before,
            'desired_after_sha256': self.after,
            'grant': raw_grant,
        })
        self.assertTrue(claim['claimed'])
        ex_claimed = restarted.snapshot()['executions'][eid]
        self.assertEqual(ex_claimed['state'], EXEC_WRITE_ATTEMPTED)
        self.assertTrue(ex_claimed['grant_used'])
        events_after_claim = [json.loads(line) for line in restarted.path.read_text().splitlines() if line.strip()]
        self.assertEqual(len([e for e in events_after_claim if e['kind'] == 'write_attempted']), 1)
        self.assertEqual(len([e for e in events_after_claim if e['kind'] == 'grant_issued']), len(grant_issued_before))
        self.assertEqual(len([e for e in events_after_claim if e['kind'] == 'write_intent']), len(write_intent_before))

        # Replay claim rejected with no second write_attempted
        with self.assertRaises(MultiseatError) as ctx:
            restarted.claim_grant(self.target, {
                'execution_id': eid,
                'proposal_sha256': p_sha,
                'approval_sha256': a_sha,
                'before_sha256': self.before,
                'desired_after_sha256': self.after,
                'grant': raw_grant,
            })
        self.assertEqual(ctx.exception.code, 'REPLAY')
        events_after_replay = [json.loads(line) for line in restarted.path.read_text().splitlines() if line.strip()]
        self.assertEqual(len([e for e in events_after_replay if e['kind'] == 'write_attempted']), 1)

    def test_F33_recover_after_grant_expiry_rejects_claim_with_expired(self):
        eid, prop, p_sha, app, a_sha, raw_grant = self._prepare_grant(pid='f33-exp')
        snap_before = self.ledger.snapshot()
        ex_before = snap_before['executions'][eid]
        exp_at = ex_before['grant_expires_at']
        grant_sha_before = ex_before['grant_sha256']
        pid = ex_before['proposal_id']
        consumed_before = snap_before['proposals'][pid]['approval_consumed_at']
        events_before = [json.loads(line) for line in self.ledger.path.read_text().splitlines() if line.strip()]
        gi_before = len([e for e in events_before if e['kind'] == 'grant_issued'])
        wi_before = len([e for e in events_before if e['kind'] == 'write_intent'])

        restarted = MultiseatLedger(self.ledger.path)
        # Exact boundary now == expires_at must also reject per half-open window and §2.3.2.
        restarted.set_clock_override(exp_at)
        self.assertEqual(restarted.recover(), [])
        self.assertEqual(restarted.snapshot()['executions'][eid]['state'], 'grant_issued')
        req = {
            'execution_id': eid,
            'proposal_sha256': p_sha,
            'approval_sha256': a_sha,
            'before_sha256': self.before,
            'desired_after_sha256': self.after,
            'grant': raw_grant,
        }
        with self.assertRaises(MultiseatError) as ctx:
            restarted.claim_grant(self.target, req)
        self.assertEqual(ctx.exception.code, 'EXPIRED')

        snap = restarted.snapshot()
        ex_after = snap['executions'][eid]
        self.assertEqual(ex_after['state'], EXEC_PENDING_REVIEW)
        self.assertEqual(ex_after['pending_reason'], 'grant_expired_while_frozen')
        self.assertTrue(ex_after['grant_revoked'])
        self.assertFalse(ex_after['grant_used'])
        self.assertEqual(ex_after['grant_sha256'], grant_sha_before)
        self.assertEqual(ex_after['grant_expires_at'], exp_at)
        # Proposal must stay approved and keep exact approval_consumed_at timestamp
        self.assertEqual(snap['proposals'][pid]['proposal_state'], 'approved')
        self.assertEqual(snap['proposals'][pid]['approval_consumed_at'], consumed_before)

        events_after = [json.loads(line) for line in restarted.path.read_text().splitlines() if line.strip()]
        self.assertEqual(len([e for e in events_after if e['kind'] == 'grant_issued']), gi_before)
        self.assertEqual(len([e for e in events_after if e['kind'] == 'write_intent']), wi_before)
        self.assertEqual(len([e for e in events_after if e['kind'] == 'write_attempted']), 0)
        pending_events = [e for e in events_after if e['kind'] == 'pending_review']
        self.assertEqual(len(pending_events), 1)
        self.assertEqual(pending_events[0]['reason'], 'grant_expired_while_frozen')

        # Retrying the same claim returns STATE_CONFLICT and does not append a second pending_review
        with self.assertRaises(MultiseatError) as ctx2:
            restarted.claim_grant(self.target, req)
        self.assertEqual(ctx2.exception.code, 'STATE_CONFLICT')
        events_retry = [json.loads(line) for line in restarted.path.read_text().splitlines() if line.strip()]
        self.assertEqual(len([e for e in events_retry if e['kind'] == 'pending_review']), 1)

    def test_F33_recover_sends_aborted_grant_issued_to_pending_review(self):
        eid, prop, p_sha, app, a_sha, raw_grant = self._prepare_grant(pid='f33-abort')
        self.ledger.request_abort_unwritten(eid)
        restarted = MultiseatLedger(self.ledger.path)
        restarted.set_clock_override('2026-12-27T04:00:30.000000Z')
        changed = restarted.recover()
        self.assertEqual(changed, [eid])
        self.assertEqual(restarted.snapshot()['executions'][eid]['state'], EXEC_PENDING_REVIEW)

    def test_F33_is_recoverable_grant_issued_rejects_incomplete_records(self):
        base = {
            'state': 'grant_issued',
            'grant_sha256': 'a' * 64,
            'grant_expires_at': '2026-12-27T04:05:00.000000Z',
            'grant_used': False,
            'grant_revoked': False,
            'abort_requested': False,
            'active_permit_id': None,
            'pending_reason': None,
        }
        self.assertTrue(self.ledger._is_recoverable_grant_issued(base))
        for field, bad_val in [
            ('grant_sha256', ''),
            ('grant_sha256', 'not-hex'),
            ('grant_expires_at', ''),
            ('grant_expires_at', 'not-rfc3339'),
            ('grant_used', True),
            ('grant_revoked', True),
            ('abort_requested', True),
            ('active_permit_id', 'pmt_123'),
            ('pending_reason', 'conflict'),
        ]:
            bad = dict(base)
            bad[field] = bad_val
            self.assertFalse(self.ledger._is_recoverable_grant_issued(bad), f'{field}={bad_val}')

    def test_F33_register_target_idempotent_and_rejects_conflict(self):
        with tempfile.TemporaryDirectory(prefix='FAKE_VX_ONLY-reg-guard-') as td:
            lg = MultiseatLedger(Path(td) / 'external.jsonl')
            lg.register_target('CONTRACT', 'mch_TESTt1', 1)
            events_1 = [json.loads(line) for line in lg.path.read_text().splitlines() if line.strip()]
            self.assertEqual(len([e for e in events_1 if e['kind'] == 'target_registered']), 1)

            # Same M/G is idempotent: no new event, active target unchanged.
            ret = lg.register_target('CONTRACT', 'mch_TESTt1', 1)
            self.assertIsNone(ret)
            events_2 = [json.loads(line) for line in lg.path.read_text().splitlines() if line.strip()]
            self.assertEqual(len(events_2), len(events_1))
            self.assertEqual(
                lg.snapshot()['active_targets']['CONTRACT'],
                {'machine_id': 'mch_TESTt1', 'generation': 1},
            )

            # Different M or G raises STATE_CONFLICT, no new event, active target unchanged.
            for bad_m, bad_g in (('mch_TESTt2', 1), ('mch_TESTt1', 2), ('mch_TESTt2', 2)):
                with self.assertRaises(MultiseatError) as ctx:
                    lg.register_target('CONTRACT', bad_m, bad_g)
                self.assertEqual(ctx.exception.code, 'STATE_CONFLICT')
                events_after = [json.loads(line) for line in lg.path.read_text().splitlines() if line.strip()]
                self.assertEqual(len(events_after), len(events_1))
                self.assertEqual(
                    lg.snapshot()['active_targets']['CONTRACT'],
                    {'machine_id': 'mch_TESTt1', 'generation': 1},
                )

    def test_V2_03_abort_ack_mismatch_goes_pending_review(self):
        eid, *_ = self._prepare_grant()
        self.ledger.request_abort_unwritten(eid)
        pm_id, _ = self.ledger.issue_permit(
            eid, permit_kind=PERMIT_ABORT_UNFREEZE, machine_id='mch_TESTt1',
            generation=1, expected_sha256=self.before,
            independent_readback_sha256=self.before,
        )
        # Missing/mismatched readback after ACK -> pending_review
        st = self.ledger.ack_permit(self.target, {
            'permit_id': pm_id, 'kind': PERMIT_ABORT_UNFREEZE,
            'machine_id': 'mch_TESTt1', 'generation': 1,
            'before_sha256': self.before, 'actual_sha256': self.before, 'frozen': False,
        }, second_readback_sha256=self.after)
        self.assertEqual(st, EXEC_PENDING_REVIEW)

    def test_V2_04_clock_rollback_pauses_new_permits(self):
        self.ledger.set_clock_override('2026-12-27T03:00:00.000000Z')
        with self.assertRaises(MultiseatError) as ctx:
            self.ledger.seal_proposal(self.proposer, {
                'proposal_id': 'p-rollback-clk',
                'target': {
                    'logical_target_id': 'CONTRACT',
                    'machine_id': 'mch_TESTt1',
                    'generation': 1,
                    'resource_id': 'FILE_CONTRACT',
                },
                'before_sha256': self.before,
                'content': 'after\n',
                'proposal_nonce': secrets.token_hex(32),
            })
        self.assertEqual(ctx.exception.code, 'OUTCOME_UNDETERMINED')

    def test_V2_05_normal_rotation_vs_compromise_revocation(self):
        prop, p_sha, app, a_sha = self._seal_and_approve(pid='p-norm')
        # Normal rotation preserves unconsumed approval eligibility
        self.ledger.apply_lifecycle_event(
            LIFECYCLE_CREDENTIAL_ROTATION_NORMAL,
            revoked_credential_ids=['cred-proposer-1'],
        )
        eid, st = self.ledger.freeze_target('p-norm', self.before)
        self.assertEqual(st, 'frozen')

        # Compromise revocation revokes unconsumed proposal referencing affected epoch
        self._seal_and_approve(pid='p-comp')
        self.ledger.apply_lifecycle_event(
            LIFECYCLE_CREDENTIAL_REVOKED_COMPROMISE,
            subject='subj-p',
            affected_epoch=1,
            reason='simulated-canary-leak',
            revoked_credential_ids=['cred-proposer-1'],
        )
        snap = self.ledger.snapshot()
        self.assertEqual(snap['proposals']['p-comp']['proposal_state'], PROPOSAL_REVOKED)
        # In-flight p-norm moves to pending_review
        self.assertEqual(snap['executions'][eid]['state'], EXEC_PENDING_REVIEW)

    def test_V2_06_target_generation_rotation_and_recovery_binding(self):
        eid, prop, p_sha, app, a_sha, raw_grant = self._prepare_grant(injection='append-marker-v1', rollback=True)
        self.ledger.claim_grant(self.target, {
            'execution_id': eid,
            'proposal_sha256': p_sha,
            'approval_sha256': a_sha,
            'before_sha256': self.before,
            'desired_after_sha256': self.after,
            'grant': raw_grant,
        })
        bad_after = digest(b'after\nMARKER')
        self.ledger.record_written_unverified(eid, bad_after)
        st = self.ledger.verify_or_rollback(
            eid, readback_b_sha256=bad_after, readback_c_sha256=bad_after, deterministic_marker=True
        )
        self.assertEqual(st, EXEC_ROLLBACK_STARTED)
        rid = self.ledger.bind_recovery(
            eid, point_id='pnt_TESTp1', new_machine_id='mch_TESTt2', new_generation=2
        )
        self.assertTrue(rid.startswith('rec_'))
        # Complete rollback requires fenced + route + direct readback == before
        self.assertEqual(
            self.ledger.complete_rollback(eid, old_machine_fenced=False,
                                          route_readback_sha256=self.before,
                                          direct_readback_sha256=self.before),
            EXEC_PENDING_REVIEW,
        )
        self.ledger.adjudicate_review(eid, actor_subject='subj-a', evidence_sha256=digest(b'ev'),
                                      target_state=EXEC_ROLLBACK_STARTED)
        self.assertEqual(
            self.ledger.complete_rollback(eid, old_machine_fenced=True,
                                          route_readback_sha256=self.before,
                                          direct_readback_sha256=self.before),
            EXEC_ROLLED_BACK,
        )
        # Rotate target to G=2
        self.ledger.apply_lifecycle_event(
            LIFECYCLE_TARGET_GENERATION_ROTATION,
            logical_target_id='CONTRACT',
            new_machine_id='mch_TESTt2',
            new_generation=2,
            revoked_credential_ids=['cred-target-1'],
        )
        # Old G=1 proposal must be rejected with GENERATION_STALE
        with self.assertRaises(MultiseatError) as ctx:
            self.ledger.seal_proposal(self.proposer, {
                'proposal_id': 'p-stale-g1',
                'target': {
                    'logical_target_id': 'CONTRACT',
                    'machine_id': 'mch_TESTt1',
                    'generation': 1,
                    'resource_id': 'FILE_CONTRACT',
                },
                'before_sha256': self.before,
                'content': 'new\n',
                'proposal_nonce': secrets.token_hex(32),
            })
        self.assertEqual(ctx.exception.code, 'GENERATION_STALE')

    def test_hash_chain_tamper_and_partial_tail_detected(self):
        self._seal_and_approve(pid='p-chain')
        raw = self.ledger.path.read_text()
        # Append partial tail
        self.ledger.path.write_text(raw + '{"partial":')
        with self.assertRaises(MultiseatError) as ctx:
            self.ledger.snapshot()
        self.assertEqual(ctx.exception.code, 'OUTCOME_UNDETERMINED')
        # Tamper middle entry
        lines = raw.splitlines()
        obj = json.loads(lines[0])
        obj['machine_id'] = 'mch_TAMPERED'
        lines[0] = json.dumps(obj)
        self.ledger.path.write_text('\n'.join(lines) + '\n')
        with self.assertRaises(MultiseatError) as ctx:
            self.ledger.snapshot()
        self.assertEqual(ctx.exception.code, 'OUTCOME_UNDETERMINED')

    def test_frozen_v3_alignments_credential_id_and_readback_unavailable(self):
        tok = generate_scoped_token()
        cid1 = generate_credential_id()
        cid2 = generate_credential_id()
        self.assertTrue(cid1.startswith('cid_'))
        self.assertNotEqual(cid1, cid2)
        self.assertNotIn(tok[:8], cid1)
        self.assertNotIn(token_verifier(tok)[:8], cid1)

        eid, prop, p_sha, app, a_sha, raw_grant = self._prepare_grant(pid='p-rb-unavail')
        self.ledger.claim_grant(self.target, {
            'execution_id': eid,
            'proposal_sha256': p_sha,
            'approval_sha256': a_sha,
            'before_sha256': self.before,
            'desired_after_sha256': self.after,
            'grant': raw_grant,
        })
        self.ledger.record_written_unverified(eid, self.after)
        st = self.ledger.verify_or_rollback(
            eid, readback_b_sha256=None, readback_c_sha256=self.after, readback_independent=True
        )
        self.assertEqual(st, EXEC_PENDING_REVIEW)
        self.assertEqual(
            self.ledger.snapshot()['executions'][eid]['pending_reason'],
            'independent_readback_unavailable',
        )


if __name__ == '__main__':
    unittest.main()
