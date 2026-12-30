"""Workflow reuse with scoped non-fake capabilities and explicit real-mode ledger."""
import hmac
import secrets
from .core import Workflow, Ledger, canonical, digest, expiry_valid, now, require
from .vx_adapter import resource
from .real_protocol import Handler


class RealWorkflow(Workflow):
    def __init__(self, path):
        self.ledger = Ledger(path, demo=False)
        with self.ledger.locked() as rows:
            require(all(r.get('demo') is False for r in rows), 'real runner refuses a fake demo ledger')

    def propose(self, pid, target, content, before, source_machine_id, injection='none'):
        resource(source_machine_id, 'mch')
        require('FAKE' not in source_machine_id, 'real mode requires platform resource ID')
        require(injection in {'none', 'append-marker-v1'}, 'unknown test injection')
        record = super().propose(pid, target, content, before, source_machine_id)
        def bind(r, rows):
            r.update(failure_injection=injection, execution_mode='REAL_RUNNER',
                     proposal_sha256=digest(canonical(dict(target=target, content=content,
                         expected_before_sha256=before, source_machine_id=source_machine_id,
                         failure_injection=injection))))
        return self.ledger.change(pid, {'proposed'}, bind)

    @staticmethod
    def real_id(value, prefix):
        resource(value, prefix)
        require('FAKE' not in value, 'fake resource attestation prohibited in real workflow')
        return value

    def point(self, pid, point_id, ready, disks, egress, baseline):
        self.real_id(point_id, 'pnt')
        for disk in disks:
            self.real_id(disk, 'dsk')
        return super().point(pid, point_id, ready, disks, egress, baseline)

    def rollback(self, pid, point_id, replacement, after, fence, route_ok, disks):
        self.real_id(point_id, 'pnt'); self.real_id(replacement, 'mch')
        for disk in disks:
            self.real_id(disk, 'dsk')
        return super().rollback(pid, point_id, replacement, after, fence, route_ok, disks)

    def authorize(self, pid):
        def consume(r, rows):
            require(not r['approval_consumed_at'], 'approval consumed')
            require(expiry_valid(r['approval_expiry']), 'approval expired')
            require(r.get('execution_mode') == 'REAL_RUNNER', 'wrong workflow mode')
            r.update(approval_consumed_at=now(), write_attempted_at=now(), grant=None)
        self.ledger.change(pid, {'point_ready'}, consume, 'write_attempted')
        capability = secrets.token_urlsafe(48)
        def issue(r, rows):
            r.update(grant_sha256=digest(capability.encode()), grant_used=False)
        result = self.ledger.change(pid, {'write_attempted'}, issue, 'write_authorized')
        # Raw capability is transient and transported on vx exec stdin, never argv/ledger.
        return result, capability

    def claim(self, pid, grant, target, content, before, injection='none'):
        def mutate(r, rows):
            require(isinstance(grant, str) and hmac.compare_digest(
                r.get('grant_sha256', ''), digest(grant.encode())), 'grant mismatch')
            require(not r.get('grant_used'), 'grant already claimed')
            require(expiry_valid(r['approval_expiry']), 'approval expired')
            require((r['target'], r['content'], r['expected_before_sha256'], r['failure_injection']) ==
                    (target, content, before, injection), 'claim binding mismatch')
            r.update(grant_used=True, grant_claimed_at=now())
        return self.ledger.change(pid, {'write_authorized'}, mutate)

    def uncertain(self, pid, reason):
        def mutate(r, rows):
            r.update(failure_class='undetermined', pending_reason=reason,
                     grant=None, grant_sha256=None, restore_authorized=False)
        return self.ledger.change(pid, {'proposed', 'approved', 'frozen', 'point_ready',
                'write_attempted', 'write_authorized', 'applied', 'rollback_started',
                'verified', 'rolled_back', 'pending_review'}, mutate, 'pending_review')

    def recover(self):
        with self.ledger.locked() as rows:
            records = {r['proposal_id']: r for r in rows}
        return [self.uncertain(pid, 'real controller restarted; reconcile before any new action')
                for pid, r in records.items() if r['state'] not in
                {'proposed', 'approved', 'pending_review', 'writes_restored', 'rollback_failed'}]


def controller_handler(workflow):
    class Controller(Handler):
        def read(self):
            from urllib.parse import urlparse, parse_qs
            self.authorized()
            u = urlparse(self.path)
            if u.path == '/health':
                return {'ok': True, 'controller': 'OUTSIDE_GUEST'}
            require(u.path == '/status', 'unknown endpoint')
            r = workflow.ledger.get(parse_qs(u.query)['id'][0])
            return {k: r.get(k) for k in ('proposal_id', 'state', 'target', 'restore_authorized',
                    'rollback_sha256', 'outcome', 'desired_after_sha256')}

        def write(self, body):
            require(self.path == '/claim', 'unknown endpoint')
            r = workflow.claim(body['pid'], body['grant'], body['target'], body['content'],
                               body['before'], body['injection'])
            return {'claimed': True, 'proposal_id': body['pid'], 'receipt_id': r['receipt_id']}
    return Controller
