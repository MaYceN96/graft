"""Transactional off-machine ledger for the multiseat proposal/approval/target workflow.

All state mutations share a single POSIX flock + fsync transaction over one append-only
hash-chained JSONL file so registry active generation, revocation, target leases,
grant consumption, abort barriers, and recovery records are committed atomically.

Note: Without an external anchor, the hash chain detects accidental truncation or
in-place tampering (consistency check); it is NOT described as tamper-proof.
"""
import contextlib
import copy
import datetime as dt
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import uuid

from .core import canonical
from .multiseat_cj import (
    CJError,
    build_approval,
    build_sealed_proposal,
    cj_encode,
    cj_sha256,
    is_ascii_id,
    is_hex64,
    parse_utc_rfc3339,
    time_in_half_open_window,
    utc_now_rfc3339,
    validate_approval,
    validate_sealed_proposal,
)
from .multiseat_auth import MultiseatError, public_event_whitelist
from .multiseat_states import (
    ERROR_AUTH_INVALID,
    ERROR_EXPIRED,
    ERROR_GENERATION_STALE,
    ERROR_OUTCOME_UNDETERMINED,
    ERROR_REPLAY,
    ERROR_ROLE_OR_SCOPE,
    ERROR_SEALED_MISMATCH,
    ERROR_STATE_CONFLICT,
    EXEC_ABORTED_UNWRITTEN,
    EXEC_FROZEN,
    EXEC_GRANT_ISSUED,
    EXEC_PENDING_REVIEW,
    EXEC_POINT_READY,
    EXEC_ROLLED_BACK,
    EXEC_ROLLBACK_FAILED,
    EXEC_ROLLBACK_STARTED,
    EXEC_VERIFIED,
    EXEC_WRITES_RESTORED,
    EXEC_WRITE_ATTEMPTED,
    EXEC_WRITE_INTENT,
    EXEC_WRITTEN_UNVERIFIED,
    LIFECYCLE_CREDENTIAL_REVOKED_COMPROMISE,
    LIFECYCLE_CREDENTIAL_ROTATION_NORMAL,
    LIFECYCLE_TARGET_GENERATION_ROTATION,
    PERMIT_ABORT_UNFREEZE,
    PERMIT_ROLLBACK_RESTORE,
    PERMIT_VERIFIED_RESTORE,
    PROPOSAL_APPROVED,
    PROPOSAL_AWAITING_APPROVAL,
    PROPOSAL_EXPIRED,
    PROPOSAL_REJECTED,
    PROPOSAL_REVOKED,
    PROPOSAL_SEALED,
    PROPOSAL_SUPERSEDED,
    PROPOSAL_TERMINAL_STATES,
    RESTORE_PERMIT_KINDS,
)

GENESIS_HASH = '0' * 64
SCHEMA_VERSION = 2


def _entry_hash(entry):
    body = {k: v for k, v in entry.items() if k != 'entry_hash'}
    return hashlib.sha256(canonical(body)).hexdigest()


def _new_receipt():
    return 'rcpt_' + uuid.uuid4().hex


def _new_event_id():
    return 'evt_' + uuid.uuid4().hex


def _new_grant_token():
    return secrets.token_urlsafe(32)


def _hash_token(raw):
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()


def _default_state():
    return {
        'sequence': 0,
        'last_hash': GENESIS_HASH,
        'last_clock_utc': None,
        'registry_revision': 1,
        'proposals': {},          # proposal_id -> dict
        'used_proposal_nonces': {},  # nonce -> proposal_id
        'used_approval_nonces': {},  # nonce -> proposal_id
        'active_targets': {},     # logical_target_id -> {'machine_id', 'generation'}
        'target_leases': {},      # logical_target_id -> execution_id
        'executions': {},         # execution_id -> dict
        'points': {},             # point_id -> dict
        'recoveries': {},         # recovery_id -> dict
        'permits': {},            # permit_id -> dict
        'revoked_credential_ids': [],
        'revoked_epochs': {},     # f"{subject}:{epoch}" -> reason
        'suspended_subjects': [],
        'audit_events': [],       # public-safe audit records
    }


def _apply_event(state, event):
    kind = event['kind']
    if event.get('at'):
        state['last_clock_utc'] = event['at']
    if kind == 'audit_rejected':
        state['audit_events'].append(event['data'])
        return
    if kind == 'target_registered':
        tid = event['logical_target_id']
        state['active_targets'][tid] = {
            'machine_id': event['machine_id'],
            'generation': event['generation'],
        }
        return
    if kind == 'proposal_sealed':
        p = event['proposal']
        pid = p['proposal_id']
        state['used_proposal_nonces'][p['proposal_nonce']] = pid
        state['proposals'][pid] = {
            'proposal': copy.deepcopy(p),
            'proposal_sha256': event['proposal_sha256'],
            'proposal_state': PROPOSAL_AWAITING_APPROVAL,
            'seal_receipt_id': event['receipt_id'],
            'approval': None,
            'approval_sha256': None,
            'approval_receipt_id': None,
            'approval_consumed_at': None,
            'execution_id': None,
            'revoked_reason': None,
            'supersedes_proposal_id': event.get('supersedes_proposal_id'),
            'decision_reason': None,
        }
        return
    if kind == 'approval_decided':
        pid = event['proposal_id']
        rec = state['proposals'][pid]
        app = event['approval']
        state['used_approval_nonces'][app['approval_nonce']] = pid
        rec['approval'] = copy.deepcopy(app)
        rec['approval_sha256'] = event['approval_sha256']
        rec['approval_receipt_id'] = event['receipt_id']
        rec['proposal_state'] = PROPOSAL_APPROVED if app['decision'] == 'approve' else PROPOSAL_REJECTED
        rec['decision_reason'] = event.get('decision_reason')
        return
    if kind == 'proposal_superseded':
        rec = state['proposals'][event['proposal_id']]
        rec['proposal_state'] = PROPOSAL_SUPERSEDED
        rec['superseded_by'] = event['superseded_by']
        return
    if kind == 'proposal_expired':
        rec = state['proposals'][event['proposal_id']]
        rec['proposal_state'] = PROPOSAL_EXPIRED
        return
    if kind == 'proposal_revoked':
        rec = state['proposals'][event['proposal_id']]
        rec['proposal_state'] = PROPOSAL_REVOKED
        rec['revoked_reason'] = event['reason']
        return
    if kind == 'target_frozen':
        eid = event['execution_id']
        pid = event['proposal_id']
        tid = event['logical_target_id']
        state['target_leases'][tid] = eid
        state['proposals'][pid]['execution_id'] = eid
        state['executions'][eid] = {
            'execution_id': eid,
            'proposal_id': pid,
            'proposal_sha256': event['proposal_sha256'],
            'approval_sha256': event['approval_sha256'],
            'logical_target_id': tid,
            'target_machine_id': event['target_machine_id'],
            'target_generation': event['target_generation'],
            'before_sha256': event['before_sha256'],
            'desired_after_sha256': event['desired_after_sha256'],
            'failure_injection': event['failure_injection'],
            'auto_rollback_authorized': event['auto_rollback_authorized'],
            'state': EXEC_FROZEN,
            'point_id': None,
            'grant_sha256': None,
            'grant_expires_at': None,
            'grant_revoked': False,
            'grant_used': False,
            'write_intent_at': None,
            'write_attempted_at': None,
            'attempt_receipt_id': None,
            'reported_after_sha256': None,
            'abort_requested': False,
            'abort_revocation_receipt': None,
            'recovery_id': None,
            'pending_reason': None,
            'outcome': None,
            'target_unfrozen': False,
            'active_permit_id': None,
            'writes_restored_at': None,
        }
        return
    if kind == 'point_ready':
        ex = state['executions'][event['execution_id']]
        ex['state'] = EXEC_POINT_READY
        ex['point_id'] = event['point_id']
        state['points'][event['point_id']] = {
            'point_id': event['point_id'],
            'point_of': event['point_of'],
            'execution_id': event['execution_id'],
            'proposal_id': ex['proposal_id'],
            'proposal_sha256': ex['proposal_sha256'],
            'approval_sha256': ex['approval_sha256'],
            'target_machine_id': ex['target_machine_id'],
            'target_generation': ex['target_generation'],
            'before_sha256': ex['before_sha256'],
            'manifest_sha256': event['manifest_sha256'],
            'point_ready_receipt_id': event['receipt_id'],
            'live_source_disk_ids': copy.deepcopy(event['live_source_disk_ids']),
            'frozen_disk_ids': copy.deepcopy(event['frozen_disk_ids']),
            'topology_sha256': event['topology_sha256'],
            'bound_recovery_id': None,
            'retired': False,
        }
        return
    if kind == 'write_intent':
        ex = state['executions'][event['execution_id']]
        rec = state['proposals'][ex['proposal_id']]
        rec['approval_consumed_at'] = event['at']
        ex['state'] = EXEC_WRITE_INTENT
        ex['write_intent_at'] = event['at']
        return
    if kind == 'grant_issued':
        ex = state['executions'][event['execution_id']]
        ex['state'] = EXEC_GRANT_ISSUED
        ex['grant_sha256'] = event['grant_sha256']
        ex['grant_expires_at'] = event['expires_at']
        ex['grant_revoked'] = False
        ex['grant_used'] = False
        return
    if kind == 'write_attempted':
        ex = state['executions'][event['execution_id']]
        ex['state'] = EXEC_WRITE_ATTEMPTED
        ex['grant_used'] = True
        ex['write_attempted_at'] = event['at']
        ex['attempt_receipt_id'] = event['receipt_id']
        ex['attempt_origin'] = 'controller_durable_claim'
        return
    if kind == 'written_unverified':
        ex = state['executions'][event['execution_id']]
        ex['state'] = EXEC_WRITTEN_UNVERIFIED
        ex['reported_after_sha256'] = event['actual_sha256']
        return
    if kind == 'verified':
        ex = state['executions'][event['execution_id']]
        ex['state'] = EXEC_VERIFIED
        ex['outcome'] = EXEC_VERIFIED
        return
    if kind == 'rollback_started':
        ex = state['executions'][event['execution_id']]
        ex['state'] = EXEC_ROLLBACK_STARTED
        ex['pending_reason'] = event.get('reason')
        return
    if kind == 'recovery_bound':
        rid = event['recovery_id']
        ex = state['executions'][event['execution_id']]
        pt = state['points'][event['point_id']]
        ex['recovery_id'] = rid
        pt['bound_recovery_id'] = rid
        state['recoveries'][rid] = {
            'recovery_id': rid,
            'execution_id': event['execution_id'],
            'proposal_id': ex['proposal_id'],
            'proposal_sha256': ex['proposal_sha256'],
            'point_id': event['point_id'],
            'old_machine_id': ex['target_machine_id'],
            'old_generation': ex['target_generation'],
            'new_machine_id': event['new_machine_id'],
            'new_generation': event['new_generation'],
            'before_sha256': ex['before_sha256'],
            'state': 'bound',
        }
        return
    if kind == 'rolled_back':
        ex = state['executions'][event['execution_id']]
        ex['state'] = EXEC_ROLLED_BACK
        ex['outcome'] = EXEC_ROLLED_BACK
        ex['old_machine_fenced'] = True
        ex['route_readback_ok'] = True
        if ex.get('point_id') in state['points']:
            state['points'][ex['point_id']]['retired'] = True
        if ex.get('recovery_id') in state['recoveries']:
            state['recoveries'][ex['recovery_id']]['state'] = 'rolled_back'
        return
    if kind == 'pending_review':
        ex = state['executions'][event['execution_id']]
        ex['state'] = EXEC_PENDING_REVIEW
        ex['pending_reason'] = event['reason']
        ex['grant_revoked'] = True
        return
    if kind == 'abort_barrier':
        ex = state['executions'][event['execution_id']]
        ex['abort_requested'] = True
        ex['grant_revoked'] = True
        ex['abort_revocation_receipt'] = event['receipt_id']
        return
    if kind == 'permit_issued':
        pid = event['permit_id']
        ex = state['executions'][event['execution_id']]
        ex['active_permit_id'] = pid
        state['permits'][pid] = {
            'permit_id': pid,
            'kind': event['permit_kind'],
            'execution_id': event['execution_id'],
            'machine_id': event['machine_id'],
            'generation': event['generation'],
            'expected_sha256': event['expected_sha256'],
            'before_sha256': event['before_sha256'],
            'revocation_receipt': event.get('revocation_receipt'),
            'not_before': event['not_before'],
            'expires_at': event['expires_at'],
            'acked': False,
            'consumed': False,
        }
        return
    if kind == 'permit_acked':
        pm = state['permits'][event['permit_id']]
        pm['acked'] = True
        pm['consumed'] = True
        pm['acked_at'] = event['at']
        pm['actual_sha256'] = event['actual_sha256']
        ex = state['executions'][pm['execution_id']]
        ex['target_unfrozen'] = True
        return
    if kind == 'aborted_unwritten':
        ex = state['executions'][event['execution_id']]
        ex['state'] = EXEC_ABORTED_UNWRITTEN
        ex['outcome'] = EXEC_ABORTED_UNWRITTEN
        ex['target_unfrozen'] = True
        if state['target_leases'].get(ex['logical_target_id']) == ex['execution_id']:
            del state['target_leases'][ex['logical_target_id']]
        return
    if kind == 'writes_restored':
        ex = state['executions'][event['execution_id']]
        ex['state'] = EXEC_WRITES_RESTORED
        ex['writes_restored_at'] = event['at']
        if state['target_leases'].get(ex['logical_target_id']) == ex['execution_id']:
            del state['target_leases'][ex['logical_target_id']]
        return
    if kind == 'review_decided':
        ex = state['executions'][event['execution_id']]
        ex['state'] = event['target_state']
        ex['pending_reason'] = None
        ex['review_decision'] = {
            'actor_subject': event['actor_subject'],
            'evidence_sha256': event['evidence_sha256'],
            'target_state': event['target_state'],
            'at': event['at'],
        }
        return
    if kind == 'lifecycle_event':
        ev_type = event['lifecycle_type']
        state['registry_revision'] = event['registry_revision']
        if ev_type == LIFECYCLE_CREDENTIAL_ROTATION_NORMAL:
            for cid in event.get('revoked_credential_ids', ()):
                if cid not in state['revoked_credential_ids']:
                    state['revoked_credential_ids'].append(cid)
        elif ev_type == LIFECYCLE_CREDENTIAL_REVOKED_COMPROMISE:
            for cid in event.get('revoked_credential_ids', ()):
                if cid not in state['revoked_credential_ids']:
                    state['revoked_credential_ids'].append(cid)
            key = f"{event['subject']}:{event['affected_epoch']}"
            state['revoked_epochs'][key] = event['reason']
        elif ev_type == LIFECYCLE_TARGET_GENERATION_ROTATION:
            tid = event['logical_target_id']
            state['active_targets'][tid] = {
                'machine_id': event['new_machine_id'],
                'generation': event['new_generation'],
            }
            for cid in event.get('revoked_credential_ids', ()):
                if cid not in state['revoked_credential_ids']:
                    state['revoked_credential_ids'].append(cid)
        return
    raise ValueError('unknown ledger event kind: ' + str(kind))


class MultiseatLedger:
    """Single-lock append-only transactional ledger for multiseat runs."""

    def __init__(self, path, *, fail_audit_write=False):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock_path = self.path.with_suffix(self.path.suffix + '.lock')
        self.fail_audit_write = fail_audit_write
        self._clock_override = None

    def set_clock_override(self, utc_str):
        """Test helper for deterministic half-open boundary testing."""
        self._clock_override = utc_str

    def _now_utc(self):
        return self._clock_override if self._clock_override is not None else utc_now_rfc3339()

    def _check_clock_monotonic(self, state, now_str):
        last = state.get('last_clock_utc')
        if last is not None:
            if parse_utc_rfc3339(now_str) < parse_utc_rfc3339(last):
                raise MultiseatError.from_spec(
                    ERROR_OUTCOME_UNDETERMINED,
                    'controller clock rollback detected; pausing new permits',
                )

    @contextlib.contextmanager
    def transaction(self):
        with open(self.lock_path, 'a+b') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                state = _default_state()
                if self.path.exists():
                    raw = self.path.read_bytes()
                    if raw and not raw.endswith(b'\n'):
                        raise MultiseatError.from_spec(
                            ERROR_OUTCOME_UNDETERMINED,
                            'ledger partial tail; reconciliation required',
                        )
                    prev_hash = GENESIS_HASH
                    seq = 0
                    for line in raw.splitlines():
                        try:
                            entry = json.loads(line.decode('utf-8'))
                        except Exception as err:
                            raise MultiseatError.from_spec(
                                ERROR_OUTCOME_UNDETERMINED,
                                'ledger corrupt JSON; reconciliation required',
                            ) from err
                        if (
                            not isinstance(entry, dict)
                            or entry.get('schema_version') != SCHEMA_VERSION
                            or entry.get('sequence') != seq + 1
                            or entry.get('prev_hash') != prev_hash
                        ):
                            raise MultiseatError.from_spec(
                                ERROR_OUTCOME_UNDETERMINED,
                                'ledger hash chain mismatch; reconciliation required',
                            )
                        computed = _entry_hash(entry)
                        if not hmac.compare_digest(entry.get('entry_hash', ''), computed):
                            raise MultiseatError.from_spec(
                                ERROR_OUTCOME_UNDETERMINED,
                                'ledger entry hash mismatch; reconciliation required',
                            )
                        seq += 1
                        prev_hash = computed
                        state['sequence'] = seq
                        state['last_hash'] = prev_hash
                        _apply_event(state, entry)

                def append(kind, **fields):
                    if self.fail_audit_write:
                        raise MultiseatError.from_spec(
                            ERROR_OUTCOME_UNDETERMINED,
                            'audit write failed; fail-closed',
                        )
                    at = fields.pop('at', None) or self._now_utc()
                    entry = {
                        'schema_version': SCHEMA_VERSION,
                        'sequence': state['sequence'] + 1,
                        'prev_hash': state['last_hash'],
                        'event_id': _new_event_id(),
                        'receipt_id': _new_receipt(),
                        'kind': kind,
                        'at': at,
                    }
                    entry.update(fields)
                    entry['entry_hash'] = _entry_hash(entry)
                    encoded = canonical(entry) + b'\n'
                    is_new = not self.path.exists()
                    with open(self.path, 'ab') as stream:
                        stream.write(encoded)
                        stream.flush()
                        os.fsync(stream.fileno())
                    if is_new:
                        fd = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
                        try:
                            os.fsync(fd)
                        finally:
                            os.close(fd)
                    state['sequence'] = entry['sequence']
                    state['last_hash'] = entry['entry_hash']
                    _apply_event(state, entry)
                    return entry

                yield state, append
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)

    def snapshot(self):
        with self.transaction() as (state, _):
            return copy.deepcopy(state)

    def audit_rejection(self, event_dict):
        cleaned = public_event_whitelist(event_dict)
        with self.transaction() as (_, append):
            return append('audit_rejected', data=cleaned)

    def register_target(self, logical_target_id, machine_id, generation):
        if type(generation) is not int or generation < 1:
            raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'generation must be positive int')
        with self.transaction() as (state, append):
            active = state['active_targets'].get(logical_target_id)
            if active is not None:
                if active['machine_id'] == machine_id and active['generation'] == generation:
                    return None
                raise MultiseatError.from_spec(
                    ERROR_STATE_CONFLICT,
                    'active target already registered with different machine/generation; use target_generation_rotation',
                )
            return append(
                'target_registered',
                logical_target_id=logical_target_id,
                machine_id=machine_id,
                generation=generation,
            )

    def seal_proposal(self, principal, draft):
        if principal.role != 'proposer':
            raise MultiseatError.from_spec(ERROR_ROLE_OR_SCOPE, 'only proposer can seal')
        if not isinstance(draft, dict):
            raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'draft must be object')
        target = draft.get('target')
        if not isinstance(target, dict):
            raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'target must be object')
        tid = target.get('logical_target_id')
        machine_id = target.get('machine_id')
        generation = target.get('generation')
        resource_id = target.get('resource_id')
        if not isinstance(tid, str) or not is_ascii_id(tid):
            raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'invalid logical_target_id')
        if not isinstance(machine_id, str) or not is_ascii_id(machine_id):
            raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'invalid target.machine_id')
        if type(generation) is not int or generation < 1:
            raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'invalid target.generation')
        if not isinstance(resource_id, str) or not is_ascii_id(resource_id):
            raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'invalid target.resource_id')
        pid = draft.get('proposal_id')
        before_sha = draft.get('before_sha256')
        nonce = draft.get('proposal_nonce')
        content = draft.get('content')
        if not isinstance(pid, str) or not is_ascii_id(pid):
            raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'invalid proposal_id')
        if not isinstance(before_sha, str) or not is_hex64(before_sha):
            raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'invalid before_sha256')
        if not isinstance(nonce, str) or not is_hex64(nonce):
            raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'invalid proposal_nonce')
        if not isinstance(content, str):
            raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'invalid content')
        supersedes_pid = draft.get('supersedes_proposal_id')
        if supersedes_pid is not None and (not isinstance(supersedes_pid, str) or not is_ascii_id(supersedes_pid)):
            raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'invalid supersedes_proposal_id')
        if tid not in principal.allowed_target_ids:
            raise MultiseatError.from_spec(ERROR_ROLE_OR_SCOPE, 'target out of scope')
        with self.transaction() as (state, append):
            now_str = self._now_utc()
            self._check_clock_monotonic(state, now_str)
            active = state['active_targets'].get(tid)
            if active is None:
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'target not registered')
            if (
                machine_id != active['machine_id']
                or generation != active['generation']
            ):
                raise MultiseatError.from_spec(ERROR_GENERATION_STALE, 'target M/G stale')
            if pid in state['proposals']:
                raise MultiseatError.from_spec(ERROR_REPLAY, 'duplicate proposal_id')
            if nonce in state['used_proposal_nonces']:
                raise MultiseatError.from_spec(ERROR_REPLAY, 'proposal nonce already used')
            if supersedes_pid is not None:
                prev = state['proposals'].get(supersedes_pid)
                if prev is None:
                    raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'unknown supersedes_proposal_id')
                prev_p = prev['proposal']
                if (
                    prev_p['proposer_subject'] != principal.subject
                    or prev_p['target']['logical_target_id'] != tid
                ):
                    raise MultiseatError.from_spec(ERROR_ROLE_OR_SCOPE, 'supersedes target or proposer mismatch')
                if prev['proposal_state'] != PROPOSAL_REJECTED:
                    raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'supersedes proposal must be rejected')
            # Subject and epoch ALWAYS come from authenticated Principal, never request body.
            try:
                proposal, prop_sha = build_sealed_proposal(
                    run_id=principal.run_id,
                    proposal_id=pid,
                    proposer_subject=principal.subject,
                    proposer_credential_epoch=principal.credential_epoch,
                    target=dict(target),
                    before_sha256=before_sha,
                    content=content,
                    failure_injection=draft.get('failure_injection', 'none'),
                    rollback_authorized=draft.get('rollback_authorized', False),
                    proposal_nonce=nonce,
                    sealed_at=now_str,
                )
            except CJError as err:
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, str(err)) from err
            extra = {'supersedes_proposal_id': supersedes_pid} if supersedes_pid is not None else {}
            entry = append('proposal_sealed', proposal=proposal, proposal_sha256=prop_sha, at=now_str, **extra)
            return proposal, prop_sha, entry['receipt_id']

    def get_proposal_view(self, principal, proposal_id):
        with self.transaction() as (state, _):
            rec = state['proposals'].get(proposal_id)
            if rec is None:
                raise MultiseatError.from_spec(ERROR_ROLE_OR_SCOPE, 'proposal not accessible')
            p = rec['proposal']
            tid = p['target']['logical_target_id']
            if principal.role == 'proposer':
                if p['proposer_subject'] != principal.subject or tid not in principal.allowed_target_ids:
                    raise MultiseatError.from_spec(ERROR_ROLE_OR_SCOPE, 'cross-scope read denied')
            elif principal.role == 'approver':
                if tid not in principal.allowed_target_ids:
                    raise MultiseatError.from_spec(ERROR_ROLE_OR_SCOPE, 'cross-scope read denied')
            elif principal.role != 'operator':
                raise MultiseatError.from_spec(ERROR_ROLE_OR_SCOPE, 'role cannot read proposal')
            view = {
                'proposal': copy.deepcopy(p),
                'proposal_sha256': rec['proposal_sha256'],
                'proposal_state': rec['proposal_state'],
                'approval_sha256': rec['approval_sha256'],
                'execution_id': rec['execution_id'],
            }
            if rec.get('supersedes_proposal_id') is not None:
                view['supersedes_proposal_id'] = rec['supersedes_proposal_id']
            if rec.get('decision_reason') is not None:
                view['decision_reason'] = rec['decision_reason']
            return view

    def decide_proposal(self, principal, proposal_id, req):
        if principal.role != 'approver':
            raise MultiseatError.from_spec(ERROR_ROLE_OR_SCOPE, 'only approver can decide')
        with self.transaction() as (state, append):
            now_str = self._now_utc()
            self._check_clock_monotonic(state, now_str)
            if f"{principal.subject}:{principal.credential_epoch}" in state['revoked_epochs']:
                raise MultiseatError.from_spec(ERROR_AUTH_INVALID, 'credential epoch revoked')
            rec = state['proposals'].get(proposal_id)
            if rec is None:
                raise MultiseatError.from_spec(ERROR_ROLE_OR_SCOPE, 'unknown proposal')
            p = rec['proposal']
            tid = p['target']['logical_target_id']
            if tid not in principal.allowed_target_ids:
                raise MultiseatError.from_spec(ERROR_ROLE_OR_SCOPE, 'target out of scope')
            if rec['proposal_state'] in PROPOSAL_TERMINAL_STATES or rec['approval'] is not None:
                raise MultiseatError.from_spec(ERROR_REPLAY, 'proposal already decided or terminal')
            if principal.subject == p['proposer_subject']:
                raise MultiseatError.from_spec(ERROR_ROLE_OR_SCOPE, 'self-approval prohibited')
            if req.get('proposal_sha256') != rec['proposal_sha256']:
                raise MultiseatError.from_spec(ERROR_SEALED_MISMATCH, 'proposal_sha256 mismatch')
            active = state['active_targets'].get(tid)
            if (
                active is None
                or p['target']['machine_id'] != active['machine_id']
                or p['target']['generation'] != active['generation']
            ):
                raise MultiseatError.from_spec(ERROR_GENERATION_STALE, 'target M/G stale')
            nonce = req['approval_nonce']
            if nonce in state['used_approval_nonces']:
                raise MultiseatError.from_spec(ERROR_REPLAY, 'approval nonce already used')
            if not time_in_half_open_window(now_str, req['not_before'], req['expires_at']):
                raise MultiseatError.from_spec(ERROR_EXPIRED, 'approval outside validity window')
            reason = req.get('reason')
            if reason is not None:
                if not isinstance(reason, str) or not (1 <= len(reason.strip()) <= 500):
                    raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'invalid decision reason')
                reason = reason.strip()
            approval, app_sha = build_approval(
                sealed_proposal=p,
                proposal_sha256=rec['proposal_sha256'],
                approver_subject=principal.subject,
                approver_credential_epoch=principal.credential_epoch,
                decision=req['decision'],
                auto_rollback_authorized=req['auto_rollback_authorized'],
                approval_nonce=nonce,
                not_before=req['not_before'],
                expires_at=req['expires_at'],
                approved_at=now_str,
            )
            extra = {'decision_reason': reason} if reason is not None else {}
            entry = append(
                'approval_decided',
                proposal_id=proposal_id,
                approval=approval,
                approval_sha256=app_sha,
                at=now_str,
                **extra,
            )
            return approval, app_sha, entry['receipt_id']

    def supersede_proposal(self, old_proposal_id, new_proposal_id):
        with self.transaction() as (state, append):
            rec = state['proposals'].get(old_proposal_id)
            if rec is None:
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'unknown proposal')
            if rec['proposal_state'] == PROPOSAL_APPROVED or rec['proposal_state'] in PROPOSAL_TERMINAL_STATES:
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'cannot supersede approved/terminal proposal')
            return append('proposal_superseded', proposal_id=old_proposal_id, superseded_by=new_proposal_id)

    def freeze_target(self, proposal_id, actual_before_sha256):
        with self.transaction() as (state, append):
            now_str = self._now_utc()
            self._check_clock_monotonic(state, now_str)
            rec = state['proposals'].get(proposal_id)
            if rec is None:
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'unknown proposal')
            if rec['proposal_state'] != PROPOSAL_APPROVED:
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'proposal not approved')
            p = rec['proposal']
            app = rec['approval']
            tid = p['target']['logical_target_id']
            if tid in state['target_leases']:
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'target already leased/frozen')
            active = state['active_targets'].get(tid)
            if (
                active is None
                or p['target']['machine_id'] != active['machine_id']
                or p['target']['generation'] != active['generation']
            ):
                raise MultiseatError.from_spec(ERROR_GENERATION_STALE, 'target M/G stale')
            if actual_before_sha256 != p['before_sha256']:
                eid = 'exec_' + uuid.uuid4().hex
                append(
                    'target_frozen',
                    execution_id=eid,
                    proposal_id=proposal_id,
                    proposal_sha256=rec['proposal_sha256'],
                    approval_sha256=rec['approval_sha256'],
                    logical_target_id=tid,
                    target_machine_id=p['target']['machine_id'],
                    target_generation=p['target']['generation'],
                    before_sha256=p['before_sha256'],
                    desired_after_sha256=p['desired_after_sha256'],
                    failure_injection=p['failure_injection'],
                    auto_rollback_authorized=app['auto_rollback_authorized'],
                    at=now_str,
                )
                append('pending_review', execution_id=eid, reason='before_sha256_mismatch', at=now_str)
                return eid, EXEC_PENDING_REVIEW
            eid = 'exec_' + uuid.uuid4().hex
            append(
                'target_frozen',
                execution_id=eid,
                proposal_id=proposal_id,
                proposal_sha256=rec['proposal_sha256'],
                approval_sha256=rec['approval_sha256'],
                logical_target_id=tid,
                target_machine_id=p['target']['machine_id'],
                target_generation=p['target']['generation'],
                before_sha256=p['before_sha256'],
                desired_after_sha256=p['desired_after_sha256'],
                failure_injection=p['failure_injection'],
                auto_rollback_authorized=app['auto_rollback_authorized'],
                at=now_str,
            )
            return eid, EXEC_FROZEN

    def record_point_ready(self, execution_id, *, point_id, point_of, manifest_sha256,
                           live_source_disk_ids, frozen_disk_ids, topology_sha256):
        with self.transaction() as (state, append):
            ex = state['executions'].get(execution_id)
            if ex is None or ex['state'] != EXEC_FROZEN:
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'execution not frozen')
            if point_of != ex['target_machine_id']:
                raise MultiseatError.from_spec(ERROR_SEALED_MISMATCH, 'point.of mismatch')
            if point_id in state['points']:
                raise MultiseatError.from_spec(ERROR_REPLAY, 'point already bound')
            return append(
                'point_ready',
                execution_id=execution_id,
                point_id=point_id,
                point_of=point_of,
                manifest_sha256=manifest_sha256,
                live_source_disk_ids=list(live_source_disk_ids),
                frozen_disk_ids=list(frozen_disk_ids),
                topology_sha256=topology_sha256,
            )

    def commit_write_intent_and_issue_grant(self, execution_id, *, grant_ttl_seconds=300):
        """Atomic write_intent (consuming approval) -> fsync -> grant_issued (hash only)."""
        with self.transaction() as (state, append):
            now_str = self._now_utc()
            self._check_clock_monotonic(state, now_str)
            ex = state['executions'].get(execution_id)
            if ex is None:
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'unknown execution')
            if ex['abort_requested']:
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'execution aborted')
            if ex['state'] == EXEC_GRANT_ISSUED:
                raise MultiseatError.from_spec(ERROR_REPLAY, 'grant already issued')
            if ex['state'] != EXEC_POINT_READY:
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'execution not point_ready')
            rec = state['proposals'][ex['proposal_id']]
            if rec['approval_consumed_at'] is not None:
                raise MultiseatError.from_spec(ERROR_REPLAY, 'approval already consumed')
            if rec['proposal_state'] != PROPOSAL_APPROVED:
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'proposal not approved')
            app = rec['approval']
            p = rec['proposal']
            if f"{p['proposer_subject']}:{p['proposer_credential_epoch']}" in state['revoked_epochs']:
                raise MultiseatError.from_spec(ERROR_AUTH_INVALID, 'proposer epoch revoked')
            if f"{app['approver_subject']}:{app['approver_credential_epoch']}" in state['revoked_epochs']:
                raise MultiseatError.from_spec(ERROR_AUTH_INVALID, 'approver epoch revoked')
            active = state['active_targets'].get(ex['logical_target_id'])
            if (
                active is None
                or ex['target_machine_id'] != active['machine_id']
                or ex['target_generation'] != active['generation']
            ):
                raise MultiseatError.from_spec(ERROR_GENERATION_STALE, 'target M/G stale')
            if not time_in_half_open_window(now_str, app['not_before'], app['expires_at']):
                raise MultiseatError.from_spec(ERROR_EXPIRED, 'approval expired')
            # Step 1: Durable write_intent (consumes approval) BEFORE issuing any grant.
            append('write_intent', execution_id=execution_id, at=now_str)
            # Step 2: Generate raw grant transiently, persist ONLY its SHA-256 hash.
            raw_grant = _new_grant_token()
            exp_dt = parse_utc_rfc3339(now_str) + dt.timedelta(seconds=grant_ttl_seconds)
            exp_str = exp_dt.strftime('%Y-%m-%dT%H:%M:%S.') + f'{exp_dt.microsecond:06d}Z'
            entry = append(
                'grant_issued',
                execution_id=execution_id,
                grant_sha256=_hash_token(raw_grant),
                expires_at=exp_str,
                at=now_str,
            )
            return entry['receipt_id'], raw_grant, exp_str

    def claim_grant(self, principal, req):
        """Authenticated target claim. Commits grant_used + write_attempted BEFORE returning permit."""
        if principal.role != 'target':
            raise MultiseatError.from_spec(ERROR_ROLE_OR_SCOPE, 'only target can claim')
        with self.transaction() as (state, append):
            now_str = self._now_utc()
            self._check_clock_monotonic(state, now_str)
            eid = req['execution_id']
            ex = state['executions'].get(eid)
            if ex is None:
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'unknown execution')
            if ex['abort_requested']:
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'execution aborted before claim')
            if ex['grant_used'] or ex['state'] == EXEC_WRITE_ATTEMPTED:
                raise MultiseatError.from_spec(ERROR_REPLAY, 'grant already claimed')
            if ex['grant_revoked'] or ex['state'] != EXEC_GRANT_ISSUED:
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'grant not claimable')
            active = state['active_targets'].get(ex['logical_target_id'])
            if (
                active is None
                or principal.machine_id != active['machine_id']
                or ex['target_machine_id'] != active['machine_id']
                or ex['target_generation'] != active['generation']
            ):
                raise MultiseatError.from_spec(ERROR_GENERATION_STALE, 'target M/G mismatch or stale')
            if (
                req['proposal_sha256'] != ex['proposal_sha256']
                or req['approval_sha256'] != ex['approval_sha256']
                or req['before_sha256'] != ex['before_sha256']
                or req['desired_after_sha256'] != ex['desired_after_sha256']
            ):
                raise MultiseatError.from_spec(ERROR_SEALED_MISMATCH, 'claim binding mismatch')
            if not hmac.compare_digest(ex['grant_sha256'] or '', _hash_token(req['grant'])):
                raise MultiseatError.from_spec(ERROR_AUTH_INVALID, 'grant mismatch')
            if not time_in_half_open_window(now_str, '1970-01-01T00:00:00.000000Z', ex['grant_expires_at']):
                # F33a / §2.3.2: claim rejected on expired grant while target frozen -> persist pending_review.
                append('pending_review', execution_id=eid, reason='grant_expired_while_frozen', at=now_str)
                raise MultiseatError.from_spec(ERROR_EXPIRED, 'grant expired')
            entry = append(
                'write_attempted',
                execution_id=eid,
                target_subject=principal.subject,
                target_machine_id=principal.machine_id,
                target_generation=ex['target_generation'],
                at=now_str,
            )
            return {'claimed': True, 'attempt_receipt_id': entry['receipt_id'], 'execution_id': eid}

    def request_abort_unwritten(self, execution_id):
        """Atomic abort barrier sharing the exact same lock as claim_grant.

        If claim already committed write_attempted, abort fails and cannot reach aborted_unwritten.
        """
        with self.transaction() as (state, append):
            ex = state['executions'].get(execution_id)
            if ex is None:
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'unknown execution')
            if ex['grant_used'] or ex['write_attempted_at'] is not None or ex['state'] in {
                EXEC_WRITE_ATTEMPTED, EXEC_WRITTEN_UNVERIFIED, EXEC_VERIFIED,
                EXEC_ROLLBACK_STARTED, EXEC_ROLLED_BACK, EXEC_WRITES_RESTORED,
            }:
                raise MultiseatError.from_spec(
                    ERROR_STATE_CONFLICT,
                    'write_attempted already recorded; cannot abort_unwritten',
                )
            return append('abort_barrier', execution_id=execution_id)

    def issue_permit(self, execution_id, *, permit_kind, machine_id, generation,
                     expected_sha256, ttl_seconds=300, independent_readback_sha256=None):
        if permit_kind not in RESTORE_PERMIT_KINDS:
            raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'unknown permit kind')
        with self.transaction() as (state, append):
            now_str = self._now_utc()
            self._check_clock_monotonic(state, now_str)
            ex = state['executions'].get(execution_id)
            if ex is None:
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'unknown execution')
            if permit_kind == PERMIT_ABORT_UNFREEZE:
                if not ex['abort_requested'] or ex['grant_used'] or ex['write_attempted_at'] is not None:
                    raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'abort barrier required before unfreeze permit')
                if independent_readback_sha256 != ex['before_sha256']:
                    append('pending_review', execution_id=execution_id, reason='abort_readback_mismatch', at=now_str)
                    raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'independent readback != before')
            elif permit_kind == PERMIT_VERIFIED_RESTORE:
                if ex['state'] != EXEC_VERIFIED:
                    raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'verified state required')
            elif permit_kind == PERMIT_ROLLBACK_RESTORE:
                if (
                    ex['state'] != EXEC_ROLLED_BACK
                    or not ex.get('old_machine_fenced')
                    or not ex.get('recovery_id')
                ):
                    raise MultiseatError.from_spec(
                        ERROR_STATE_CONFLICT,
                        'rolled_back + fenced + pre-bound recovery_id required',
                    )
            pid = 'pmt_' + uuid.uuid4().hex
            exp_dt = parse_utc_rfc3339(now_str) + dt.timedelta(seconds=ttl_seconds)
            exp_str = exp_dt.strftime('%Y-%m-%dT%H:%M:%S.') + f'{exp_dt.microsecond:06d}Z'
            append(
                'permit_issued',
                permit_id=pid,
                permit_kind=permit_kind,
                execution_id=execution_id,
                machine_id=machine_id,
                generation=generation,
                expected_sha256=expected_sha256,
                before_sha256=ex['before_sha256'],
                revocation_receipt=ex.get('abort_revocation_receipt'),
                not_before=now_str,
                expires_at=exp_str,
                at=now_str,
            )
            return pid, exp_str

    def ack_permit(self, principal, req, *, second_readback_sha256,
                   second_readback_independent=True):
        if principal.role != 'target':
            raise MultiseatError.from_spec(ERROR_ROLE_OR_SCOPE, 'only target can ack permit')
        with self.transaction() as (state, append):
            now_str = self._now_utc()
            self._check_clock_monotonic(state, now_str)
            # E1: Verify authenticated target principal status/revocation/registry snapshot
            # inside the same ledger transaction BEFORE touching or consuming any permit.
            if principal.credential_id in state['revoked_credential_ids']:
                raise MultiseatError.from_spec(ERROR_AUTH_INVALID, 'credential revoked')
            if f"{principal.subject}:{principal.credential_epoch}" in state['revoked_epochs']:
                raise MultiseatError.from_spec(ERROR_AUTH_INVALID, 'credential epoch revoked')
            if principal.subject in state['suspended_subjects']:
                raise MultiseatError.from_spec(ERROR_AUTH_INVALID, 'subject suspended')
            if principal.registry_revision != state['registry_revision']:
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'registry revision mismatch')
            pm = state['permits'].get(req['permit_id'])
            if pm is None:
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'unknown permit')
            ex = state['executions'][pm['execution_id']]
            prop = state['proposals'][ex['proposal_id']]['proposal']
            if principal.run_id != prop['run_id']:
                raise MultiseatError.from_spec(ERROR_ROLE_OR_SCOPE, 'run mismatch')
            if ex['logical_target_id'] not in principal.allowed_target_ids:
                raise MultiseatError.from_spec(ERROR_ROLE_OR_SCOPE, 'target out of scope')
            if principal.machine_id != pm['machine_id']:
                raise MultiseatError.from_spec(ERROR_ROLE_OR_SCOPE, 'principal machine mismatch')
            active = state['active_targets'].get(ex['logical_target_id'])
            if (
                active is None
                or active['machine_id'] != pm['machine_id']
                or active['generation'] != pm['generation']
            ):
                raise MultiseatError.from_spec(ERROR_GENERATION_STALE, 'permit M/G not active')
            if pm['kind'] != req['kind']:
                raise MultiseatError.from_spec(ERROR_SEALED_MISMATCH, 'permit kind mismatch')
            if pm['consumed']:
                raise MultiseatError.from_spec(ERROR_REPLAY, 'permit already consumed')
            if (
                req['machine_id'] != pm['machine_id']
                or req['generation'] != pm['generation']
                or req['before_sha256'] != pm['before_sha256']
            ):
                raise MultiseatError.from_spec(ERROR_SEALED_MISMATCH, 'permit binding mismatch')
            if not time_in_half_open_window(now_str, pm['not_before'], pm['expires_at']):
                raise MultiseatError.from_spec(ERROR_EXPIRED, 'permit expired')
            if req.get('frozen') is not False or req['actual_sha256'] != pm['expected_sha256']:
                append('pending_review', execution_id=ex['execution_id'], reason='permit_ack_mismatch', at=now_str)
                return EXEC_PENDING_REVIEW
            if not second_readback_independent or second_readback_sha256 is None:
                append('pending_review', execution_id=ex['execution_id'], reason='post_ack_readback_unavailable', at=now_str)
                return EXEC_PENDING_REVIEW
            if second_readback_sha256 != pm['expected_sha256']:
                append('pending_review', execution_id=ex['execution_id'], reason='post_ack_readback_mismatch', at=now_str)
                return EXEC_PENDING_REVIEW
            append('permit_acked', permit_id=pm['permit_id'], actual_sha256=req['actual_sha256'], at=now_str)
            if pm['kind'] == PERMIT_ABORT_UNFREEZE:
                append('aborted_unwritten', execution_id=ex['execution_id'], at=now_str)
                return EXEC_ABORTED_UNWRITTEN
            append('writes_restored', execution_id=ex['execution_id'], at=now_str)
            return EXEC_WRITES_RESTORED

    def record_written_unverified(self, execution_id, actual_sha256):
        with self.transaction() as (state, append):
            ex = state['executions'].get(execution_id)
            if ex is None or ex['state'] != EXEC_WRITE_ATTEMPTED:
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'write_attempted required')
            return append('written_unverified', execution_id=execution_id, actual_sha256=actual_sha256)

    def verify_or_rollback(self, execution_id, *, readback_b_sha256, readback_c_sha256,
                           deterministic_marker=False, readback_independent=True):
        with self.transaction() as (state, append):
            ex = state['executions'].get(execution_id)
            if ex is None or ex['state'] != EXEC_WRITTEN_UNVERIFIED:
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'written_unverified required')
            if not readback_independent or readback_b_sha256 is None or readback_c_sha256 is None:
                append('pending_review', execution_id=execution_id, reason='independent_readback_unavailable')
                return EXEC_PENDING_REVIEW
            if (
                readback_b_sha256 == ex['desired_after_sha256']
                and readback_c_sha256 == ex['desired_after_sha256']
                and ex['reported_after_sha256'] == ex['desired_after_sha256']
            ):
                append('verified', execution_id=execution_id)
                return EXEC_VERIFIED
            if deterministic_marker and ex['auto_rollback_authorized'] and ex['point_id']:
                append('rollback_started', execution_id=execution_id, reason='deterministic_marker')
                return EXEC_ROLLBACK_STARTED
            append('pending_review', execution_id=execution_id, reason='independent_readback_mismatch')
            return EXEC_PENDING_REVIEW

    def bind_recovery(self, execution_id, *, point_id, new_machine_id, new_generation):
        with self.transaction() as (state, append):
            ex = state['executions'].get(execution_id)
            if ex is None or ex['state'] != EXEC_ROLLBACK_STARTED:
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'recovery requires rollback_started')
            pt = state['points'].get(point_id)
            if pt is None or pt['retired'] or pt['execution_id'] != execution_id:
                raise MultiseatError.from_spec(ERROR_SEALED_MISMATCH, 'point cannot bind to recovery')
            if new_generation != ex['target_generation'] + 1:
                raise MultiseatError.from_spec(ERROR_GENERATION_STALE, 'new_generation must be G+1')
            if ex['recovery_id'] is not None:
                raise MultiseatError.from_spec(ERROR_REPLAY, 'recovery_id already bound')
            rid = 'rec_' + uuid.uuid4().hex
            append(
                'recovery_bound',
                recovery_id=rid,
                execution_id=execution_id,
                point_id=point_id,
                new_machine_id=new_machine_id,
                new_generation=new_generation,
            )
            return rid

    def complete_rollback(self, execution_id, *, old_machine_fenced, route_readback_sha256,
                          direct_readback_sha256):
        with self.transaction() as (state, append):
            ex = state['executions'].get(execution_id)
            if ex is None or ex['state'] != EXEC_ROLLBACK_STARTED:
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'rollback_started required')
            if (
                old_machine_fenced is not True
                or route_readback_sha256 != ex['before_sha256']
                or direct_readback_sha256 != ex['before_sha256']
            ):
                append('pending_review', execution_id=execution_id, reason='rollback_verification_failed')
                return EXEC_PENDING_REVIEW
            append('rolled_back', execution_id=execution_id)
            return EXEC_ROLLED_BACK

    def mark_pending_review(self, execution_id, reason):
        """Append pending_review through the existing hash-chained transaction.

        Allows recording failure/unknown effect from rollback_started (and other
        non-terminal states), setting grant_revoked=True so fence/route/rollback
        cannot proceed without explicit adjudication.
        """
        if not isinstance(reason, str) or not reason:
            raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'pending_review reason required')
        with self.transaction() as (state, append):
            ex = state['executions'].get(execution_id)
            if ex is None:
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'unknown execution')
            if ex['state'] in {EXEC_WRITES_RESTORED, EXEC_ABORTED_UNWRITTEN, EXEC_ROLLED_BACK}:
                raise MultiseatError.from_spec(
                    ERROR_STATE_CONFLICT,
                    'cannot move terminal execution to pending_review',
                )
            return append('pending_review', execution_id=execution_id, reason=reason)

    def adjudicate_review(self, execution_id, *, actor_subject, evidence_sha256, target_state):
        with self.transaction() as (state, append):
            ex = state['executions'].get(execution_id)
            if ex is None or ex['state'] != EXEC_PENDING_REVIEW:
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'not in pending_review')
            proposer = state['proposals'][ex['proposal_id']]['proposal']['proposer_subject']
            if actor_subject == proposer:
                raise MultiseatError.from_spec(ERROR_ROLE_OR_SCOPE, 'proposer cannot adjudicate own review')
            if target_state not in {EXEC_VERIFIED, EXEC_ROLLBACK_STARTED, EXEC_ROLLBACK_FAILED}:
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'invalid review target state')
            if target_state == EXEC_ROLLBACK_STARTED and not (ex['auto_rollback_authorized'] and ex['point_id']):
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'rollback not authorized')
            return append(
                'review_decided',
                execution_id=execution_id,
                actor_subject=actor_subject,
                evidence_sha256=evidence_sha256,
                target_state=target_state,
            )

    def apply_lifecycle_event(self, lifecycle_type, **kwargs):
        with self.transaction() as (state, append):
            new_rev = state['registry_revision'] + 1
            if lifecycle_type == LIFECYCLE_CREDENTIAL_ROTATION_NORMAL:
                return append(
                    'lifecycle_event',
                    lifecycle_type=lifecycle_type,
                    registry_revision=new_rev,
                    revoked_credential_ids=list(kwargs.get('revoked_credential_ids', ())),
                )
            if lifecycle_type == LIFECYCLE_CREDENTIAL_REVOKED_COMPROMISE:
                subject = kwargs['subject']
                epoch = kwargs['affected_epoch']
                reason = kwargs['reason']
                append(
                    'lifecycle_event',
                    lifecycle_type=lifecycle_type,
                    registry_revision=new_rev,
                    subject=subject,
                    affected_epoch=epoch,
                    reason=reason,
                    revoked_credential_ids=list(kwargs.get('revoked_credential_ids', ())),
                )
                for pid, rec in list(state['proposals'].items()):
                    p = rec['proposal']
                    app = rec['approval']
                    affected_prop = (p['proposer_subject'] == subject and p['proposer_credential_epoch'] == epoch)
                    affected_app = (
                        app is not None
                        and app['approver_subject'] == subject
                        and app['approver_credential_epoch'] == epoch
                    )
                    if not (affected_prop or affected_app):
                        continue
                    if rec['approval_consumed_at'] is None:
                        # E3: ALL unconsumed affected records (including frozen/point_ready)
                        # MUST transition to terminal 'revoked'; if an execution exists, also
                        # mark it pending_review to preserve in-flight execution facts.
                        if rec['proposal_state'] not in PROPOSAL_TERMINAL_STATES:
                            append('proposal_revoked', proposal_id=pid, reason=reason)
                        eid = rec['execution_id']
                        if eid and state['executions'][eid]['state'] not in {
                            EXEC_WRITES_RESTORED, EXEC_ABORTED_UNWRITTEN, EXEC_ROLLED_BACK,
                        }:
                            append('pending_review', execution_id=eid, reason='compromise_revocation')
                    else:
                        eid = rec['execution_id']
                        if eid and state['executions'][eid]['state'] not in {
                            EXEC_WRITES_RESTORED, EXEC_ABORTED_UNWRITTEN, EXEC_ROLLED_BACK,
                        }:
                            append('pending_review', execution_id=eid, reason='compromise_revocation')
                return new_rev
            if lifecycle_type == LIFECYCLE_TARGET_GENERATION_ROTATION:
                tid = kwargs['logical_target_id']
                new_m = kwargs['new_machine_id']
                new_g = kwargs['new_generation']
                active = state['active_targets'].get(tid)
                if active and new_g != active['generation'] + 1:
                    raise MultiseatError.from_spec(ERROR_GENERATION_STALE, 'generation must increment by 1')
                return append(
                    'lifecycle_event',
                    lifecycle_type=lifecycle_type,
                    registry_revision=new_rev,
                    logical_target_id=tid,
                    new_machine_id=new_m,
                    new_generation=new_g,
                    revoked_credential_ids=list(kwargs.get('revoked_credential_ids', ())),
                )
            raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'unknown lifecycle event')

    def _is_recoverable_grant_issued(self, ex):
        """Return True iff grant_issued can be preserved across restart (F33).

        Only preserves a complete, unclaimed, unrevoked, non-aborted grant record
        with no active permit or pending conflict. Never re-issues or reconstructs
        a raw grant token; expiry/M-G/binding checks remain enforced at claim_grant.
        """
        if ex.get('state') != EXEC_GRANT_ISSUED:
            return False
        if not is_hex64(ex.get('grant_sha256') or ''):
            return False
        exp = ex.get('grant_expires_at')
        if not isinstance(exp, str) or not exp:
            return False
        try:
            parse_utc_rfc3339(exp)
        except Exception:
            return False
        if ex.get('grant_used') or ex.get('grant_revoked') or ex.get('abort_requested'):
            return False
        if ex.get('active_permit_id') is not None or ex.get('pending_reason') is not None:
            return False
        return True

    def recover(self):
        """Move any in-flight execution to pending_review on controller restart."""
        inflight = {
            EXEC_FROZEN,
            EXEC_POINT_READY,
            EXEC_WRITE_INTENT,
            EXEC_GRANT_ISSUED,
            EXEC_WRITE_ATTEMPTED,
            EXEC_WRITTEN_UNVERIFIED,
            EXEC_ROLLBACK_STARTED,
        }
        changed = []
        with self.transaction() as (state, append):
            for eid, ex in list(state['executions'].items()):
                if ex['state'] == EXEC_GRANT_ISSUED:
                    if not self._is_recoverable_grant_issued(ex):
                        append('pending_review', execution_id=eid, reason='controller_restarted_inflight')
                        changed.append(eid)
                    continue
                if ex['state'] in inflight or (
                    ex.get('active_permit_id') is not None
                    and not ex.get('target_unfrozen')
                    and ex['state'] in {EXEC_VERIFIED, EXEC_ROLLED_BACK}
                ):
                    append('pending_review', execution_id=eid, reason='controller_restarted_inflight')
                    changed.append(eid)
        return changed
