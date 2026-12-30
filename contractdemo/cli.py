"""Prewritten CLI. All attested points/routes are FAKE until a real adapter exists."""
import argparse
import json
import sys
from .core import Workflow, Rejected, require
from .httpio import call

def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--ledger', default='demo-state/ledger.jsonl')
    s = p.add_subparsers(dest='command', required=True)
    q = s.add_parser('propose'); q.add_argument('pid'); q.add_argument('--target', required=True)
    q.add_argument('--content', required=True); q.add_argument('--before', required=True)
    q = s.add_parser('approve'); q.add_argument('pid'); q.add_argument('--nonce', required=True)
    q.add_argument('--expiry', required=True); q.add_argument('--actor', required=True)
    q.add_argument('--auto-rollback', action='store_true')
    for name in ('freeze', 'apply', 'verify'):
        q = s.add_parser(name); q.add_argument('pid'); q.add_argument('--guest', required=True)
    q = s.add_parser('point'); q.add_argument('pid'); q.add_argument('--id', required=True)
    q.add_argument('--disks', nargs='+', required=True); q.add_argument('--egress', required=True)
    q.add_argument('--baseline', required=True); q.add_argument('--fake-ready', action='store_true', required=True)
    for name in ('authorize', 'status'):
        s.add_parser(name).add_argument('pid')
    q = s.add_parser('judge'); q.add_argument('pid'); q.add_argument('--actor', required=True)
    q.add_argument('--evidence', required=True); q.add_argument('--state', required=True)
    q = s.add_parser('restore'); q.add_argument('pid'); q.add_argument('--guest', required=True)
    q.add_argument('--old-stopped', action='store_true')
    q = s.add_parser('attest-fake-rollback'); q.add_argument('pid'); q.add_argument('--point', required=True)
    q.add_argument('--replacement', required=True); q.add_argument('--hash', required=True)
    q.add_argument('--copies', nargs='+', required=True); q.add_argument('--fenced', action='store_true')
    q.add_argument('--route-ok', action='store_true')
    q = s.add_parser('serve-controller'); q.add_argument('--port', type=int, default=8801)
    q = s.add_parser('serve-guest'); q.add_argument('--port', type=int, default=8802)
    q.add_argument('--file', required=True); q.add_argument('--target', required=True)
    q.add_argument('--controller', default='http://127.0.0.1:8801')
    return p

def execute(a):
    c = a.command
    if c == 'serve-guest':
        from .guest import Guest, server
        with server(Guest(a.file, a.target, a.controller), port=a.port) as http:
            http.serve_forever()
    w = Workflow(a.ledger)
    if c == 'serve-controller':
        from .controller import server
        w.recover()
        with server(w, port=a.port) as http:
            http.serve_forever()
    if c == 'propose': return w.propose(a.pid, a.target, a.content, a.before)
    if c == 'approve': return w.approve(a.pid, a.nonce, a.expiry, a.actor, a.auto_rollback)
    if c == 'status': return w.ledger.get(a.pid)
    if c == 'point':
        require(a.id.startswith('FAKE-'), 'this slice accepts only explicitly fake point attestations')
        return w.point(a.pid, a.id, a.fake_ready, a.disks, a.egress, a.baseline)
    if c == 'authorize': return w.authorize(a.pid)
    if c == 'judge': return w.judge(a.pid, a.actor, a.evidence, a.state)
    if c == 'attest-fake-rollback':
        require(a.point.startswith('FAKE-') and a.replacement.startswith('FAKE-'), 'fake IDs required')
        return w.rollback(a.pid, a.point, a.replacement, a.hash, a.fenced, a.route_ok, a.copies)
    if c == 'freeze':
        r = call(a.guest, '/freeze', {})
        require(r['target'] == w.ledger.get(a.pid)['target'], 'freeze target mismatch')
        return w.freeze(a.pid, r['sha256'], r['frozen'])
    if c == 'apply':
        r = w.ledger.get(a.pid)
        require(r['state'] == 'write_authorized', 'not authorized')
        try:
            result = call(a.guest, '/apply', dict(pid=a.pid, grant=r['grant'], target=r['target'],
                         content=r['content'], before=r['expected_before_sha256']))
            return w.applied(a.pid, result['sha256'])
        except Exception:
            w.uncertain(a.pid, 'guest response uncertain; do not retry consumed approval')
            raise
    if c == 'verify':
        try:
            actual = call(a.guest, '/status')
        except Exception:
            return w.uncertain(a.pid, 'probe unavailable')
        r = w.ledger.get(a.pid)
        return w.validate(a.pid, actual['sha256'], actual['target'] == r['target'] and
                          actual['content'] == r['content'])
    if c == 'restore':
        r = call(a.guest, '/status')
        known = w.ledger.get(a.pid)
        expected = known['rollback_sha256'] if known['state'] == 'rolled_back' or known.get('outcome') == 'rolled_back' else known['desired_after_sha256']
        require(r['target'] == known['target'] and r['sha256'] == expected, 'readiness mismatch')
        # This sample has no write queue or app cache: dry-run means target validation only.
        if known['state'] != 'writes_restored':
            w.prepare_restore(a.pid, old_stopped=a.old_stopped, dry_run=True, ledger_ok=True)
        try:
            result = call(a.guest, '/restore', {'pid': a.pid})
        except Exception:
            if known['state'] != 'writes_restored':
                w.uncertain(a.pid, 'write restore acknowledgement uncertain')
            raise
        if known['state'] != 'writes_restored':
            w.restore(a.pid, old_stopped=a.old_stopped, dry_run=True, ledger_ok=True)
        return result
    raise Rejected('unknown command')

def main():
    try:
        result = execute(parser().parse_args())
        if result is not None: print(json.dumps(result, sort_keys=True))
    except Exception as error:
        print(json.dumps({'error': str(error), 'type': type(error).__name__}), file=sys.stderr)
        return 1
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
