"""External append-only ledger and guarded demo workflow. POSIX stdlib only."""
import contextlib
import copy
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import uuid

FAKE_KEY = 'FAKE-DEMO-ONLY'
class Rejected(ValueError):
    pass

def require(condition, message):
    if not condition:
        raise Rejected(message)

def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()

def digest(data):
    return hashlib.sha256(data).hexdigest()

def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')

def expiry_valid(value):
    try:
        date = dt.datetime.fromisoformat(value)
        return date.utcoffset() is not None and date > dt.datetime.now(dt.timezone.utc)
    except (TypeError, ValueError):
        return False

class Ledger:
    """flock + append/fsync, refusing partial/corrupt tails. No tamper-proof claim."""
    def __init__(self, path, *, demo=True):
        self.demo = demo
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock_path = self.path.with_suffix(self.path.suffix + '.lock')

    @contextlib.contextmanager
    def locked(self):
        with open(self.lock_path, 'a+b') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                rows = []
                if self.path.exists():
                    raw = self.path.read_bytes()
                    require(not raw or raw.endswith(b'\n'), 'ledger incomplete tail; operator review required')
                    for line in raw.splitlines():
                        try:
                            row = json.loads(line)
                            require(isinstance(row, dict) and row.get('schema_version') == 1, 'ledger schema')
                            rows.append(row)
                        except (ValueError, TypeError) as error:
                            raise Rejected('ledger corrupt; operator review required') from error
                yield rows
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)

    def _append(self, rows, record):
        record = copy.deepcopy(record)
        record.update(schema_version=1, receipt_id=str(uuid.uuid4()), recorded_at=now(), demo=self.demo)
        new = not self.path.exists()
        with open(self.path, 'ab') as stream:
            stream.write(canonical(record) + b'\n')
            stream.flush()
            os.fsync(stream.fileno())
        if new:
            fd = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        rows.append(record)
        return copy.deepcopy(record)

    def get(self, pid):
        with self.locked() as rows:
            return self.current(rows, pid)

    @staticmethod
    def current(rows, pid):
        matches = [r for r in rows if r.get('proposal_id') == pid]
        require(bool(matches), 'unknown proposal')
        return copy.deepcopy(matches[-1])

    def change(self, pid, allowed, mutate, state=None):
        with self.locked() as rows:
            record = self.current(rows, pid)
            require(record['state'] in allowed, 'state guard: ' + record['state'])
            previous = record['state']
            mutate(record, rows)
            record['previous_state'] = previous
            if state:
                record['state'] = state
            return self._append(rows, record)

class Workflow:
    def __init__(self, path):
        self.ledger = Ledger(path)

    def propose(self, pid, target, content, before, source_machine_id='FAKE-SOURCE'):
        require(isinstance(content, str), 'content must be UTF-8 text')
        require(len(before) == 64 and all(c in '0123456789abcdef' for c in before), 'before hash')
        require(bool(pid) and bool(target), 'proposal and target required')
        proposal = {'target': target, 'content': content, 'expected_before_sha256': before}
        with self.ledger.locked() as rows:
            require(not any(r.get('proposal_id') == pid for r in rows), 'duplicate proposal')
            record = dict(proposal, proposal_id=pid, proposal_sha256=digest(canonical(proposal)),
                          desired_after_sha256=digest(content.encode()), source_machine_id=source_machine_id,
                          state='proposed', previous_state=None, approval_nonce=None, approval_expiry=None,
                          approval_consumed_at=None, auto_rollback_authorized=False, point_id=None,
                          invalidated_points=[], point_ready_recorded_at=None, after_sha256=None,
                          rollback_sha256=None, replacement_machine_id=None, disk_copies=[],
                          route_before=[], route_after=[], write_attempted_at=None, validation=None,
                          failure_class=None, service_probe=None, route_readback=None,
                          old_machine_fence=None, writes_restored_at=None, command_refs=[],
                          virtax_version='NOT-EXECUTED', evidence_paths=[])
            return self.ledger._append(rows, record)

    def approve(self, pid, nonce, expiry, actor, auto_rollback=False):
        def mutate(r, rows):
            require(bool(actor) and actor != 'proposer', 'separate demo approver required')
            require(bool(nonce) and expiry_valid(expiry), 'nonce/expiry invalid')
            require(not any(x.get('approval_nonce') == nonce for x in rows), 'nonce already used')
            r.update(approval_nonce=nonce, approval_expiry=expiry, approver=actor,
                     auto_rollback_authorized=bool(auto_rollback), approval_scope='whole-machine P0 rollback')
        return self.ledger.change(pid, {'proposed'}, mutate, 'approved')

    def freeze(self, pid, before, guest_frozen):
        def mutate(r, rows):
            require(guest_frozen is True, 'guest not quiescent')
            require(before == r['expected_before_sha256'], 'before hash mismatch')
            require(expiry_valid(r['approval_expiry']), 'approval expired')
            require(not any(x.get('target') == r['target'] and x.get('proposal_id') != pid
                            and x['state'] in {'frozen', 'point_ready', 'write_attempted', 'write_authorized', 'applied', 'verified', 'pending_review', 'rollback_started', 'rolled_back', 'rollback_failed'} for x in
                            {x['proposal_id']: x for x in rows}.values()), 'target already reserved')
            r['freeze_evidence'] = {'before_sha256': before, 'quiescent': True}
        return self.ledger.change(pid, {'approved'}, mutate, 'frozen')

    def point(self, pid, point_id, ready, disks, egress, baseline):
        def mutate(r, rows):
            require(ready is True and bool(point_id) and bool(disks) and bool(baseline), 'point evidence missing')
            require(expiry_valid(r['approval_expiry']), 'approval expired')
            require(isinstance(disks, list) and all(isinstance(d, str) and d for d in disks), 'disk list')
            require(point_id not in r['invalidated_points'], 'point invalidated')
            if r.get('point_id') and r['point_id'] != point_id:
                r['invalidated_points'].append(r['point_id'])
            r.update(point_id=point_id, point_ready_recorded_at=now(), disks=disks,
                     original_egress=egress, baseline_version=baseline)
        return self.ledger.change(pid, {'frozen', 'point_ready'}, mutate, 'point_ready')

    def authorize(self, pid):
        # The durable consumption record MUST precede issuing any guest capability.
        def consume(r, rows):
            require(not r['approval_consumed_at'], 'approval consumed')
            require(expiry_valid(r['approval_expiry']), 'approval expired')
            r.update(approval_consumed_at=now(), write_attempted_at=now(), grant=None)
        self.ledger.change(pid, {'point_ready'}, consume, 'write_attempted')
        def issue(r, rows):
            r.update(grant='FAKE-GRANT-' + str(uuid.uuid4()), grant_used=False)
        return self.ledger.change(pid, {'write_attempted'}, issue, 'write_authorized')

    def claim(self, pid, grant, target, content, before):
        def mutate(r, rows):
            require(r.get('grant') == grant and bool(grant), 'grant mismatch')
            require(not r.get('grant_used'), 'grant already claimed')
            require(expiry_valid(r['approval_expiry']), 'approval expired')
            require((r['target'], r['content'], r['expected_before_sha256']) == (target, content, before),
                    'grant binding mismatch')
            r['grant_used'] = True
            r['grant_claimed_at'] = now()
        return self.ledger.change(pid, {'write_authorized'}, mutate)

    def applied(self, pid, after):
        def mutate(r, rows):
            require(r.get('grant_used'), 'guest did not claim grant')
            r['after_sha256'] = after
        return self.ledger.change(pid, {'write_authorized'}, mutate, 'applied')

    def validate(self, pid, actual, probe_ok, failure_class='deterministic'):
        def mutate(r, rows):
            require(failure_class in {'deterministic', 'undetermined'}, 'failure class')
            good = actual == r['desired_after_sha256'] and probe_ok is True
            r.update(validation={'actual_sha256': actual, 'service_probe_ok': probe_ok},
                     failure_class=None if good else failure_class)
            if good:
                r['state'] = 'verified'
            elif failure_class == 'deterministic' and r['auto_rollback_authorized']:
                r['state'] = 'rollback_started'
            else:
                r['state'] = 'pending_review'
        return self.ledger.change(pid, {'applied'}, mutate)

    def uncertain(self, pid, reason):
        def mutate(r, rows):
            r.update(failure_class='undetermined', pending_reason=reason, grant=None)
        return self.ledger.change(pid, {'write_attempted', 'write_authorized', 'applied', 'rollback_started', 'verified', 'rolled_back'},
                                  mutate, 'pending_review')

    def judge(self, pid, actor, evidence, target):
        def mutate(r, rows):
            require(bool(actor) and bool(evidence), 'external judgement evidence required')
            require(target in {'verified', 'rollback_started', 'rollback_failed'}, 'judgement target')
            if target == 'rollback_started':
                require(r['auto_rollback_authorized'] and r['point_id'], 'rollback not authorized')
            r.update(judgement={'actor': actor, 'evidence': evidence, 'target_state': target},
                     state=target, grant=None)
        return self.ledger.change(pid, {'pending_review'}, mutate)

    def rollback(self, pid, point_id, replacement, after, fence, route_ok, disks):
        def mutate(r, rows):
            require(point_id == r['point_id'] and point_id not in r['invalidated_points'], 'inactive point')
            require(replacement and replacement != r['source_machine_id'], 'replacement id')
            require(after == r['expected_before_sha256'], 'rollback hash mismatch')
            require(fence is True and route_ok is True, 'fence/route evidence required')
            require(len(disks) == len(r['disks']) and bool(disks), 'all disks required')
            r.update(replacement_machine_id=replacement, rollback_sha256=after,
                     old_machine_fence=True, route_readback=True, disk_copies=disks)
        return self.ledger.change(pid, {'rollback_started'}, mutate, 'rolled_back')

    def prepare_restore(self, pid, old_stopped=False, dry_run=False, ledger_ok=False):
        def mutate(r, rows):
            require(dry_run is True and ledger_ok is True, 'write readiness evidence required')
            if r['state'] == 'rolled_back':
                require(r.get('old_machine_fence') is True and old_stopped is True,
                        'old machine not stopped/fenced')
            r.update(restore_authorized=True, old_machine_stopped=old_stopped)
        return self.ledger.change(pid, {'verified', 'rolled_back'}, mutate)

    def restore(self, pid, old_stopped=False, dry_run=False, ledger_ok=False):
        def mutate(r, rows):
            require(dry_run is True and ledger_ok is True, 'write readiness evidence required')
            if r['state'] == 'rolled_back':
                require(r.get('old_machine_fence') is True and old_stopped is True,
                        'old machine not stopped/fenced')
            r.update(writes_restored_at=now(), outcome=r['state'], old_machine_stopped=old_stopped)
        return self.ledger.change(pid, {'verified', 'rolled_back'}, mutate, 'writes_restored')

    def recover(self):
        # Restart never guesses at an in-flight outcome or reissues its capability.
        with self.ledger.locked() as rows:
            records = {r['proposal_id']: r for r in rows}
        changed = []
        for pid, r in records.items():
            if r['state'] in {'write_attempted', 'write_authorized', 'applied', 'rollback_started'} or (r.get('restore_authorized') and r['state'] in {'verified', 'rolled_back'}):
                changed.append(self.uncertain(pid, 'controller restarted with in-flight operation'))
        return changed
