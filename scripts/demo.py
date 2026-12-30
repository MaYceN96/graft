#!/usr/bin/env python3
"""One-command LOCAL fake-data happy path. Never calls vx or any cloud API."""
import contextlib
import hashlib
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]

def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]

def main():
    with tempfile.TemporaryDirectory(prefix='.demo-', dir=ROOT) as folder, contextlib.ExitStack() as stack:
        folder = Path(folder)
        ledger = folder / 'external' / 'ledger.jsonl'
        target = folder / 'guest' / 'contract.txt'
        target.parent.mkdir(); target.write_text('old')
        def cli(*args):
            p = subprocess.run([sys.executable, '-m', 'contractdemo.cli', '--ledger', str(ledger), *args],
                               cwd=ROOT, capture_output=True, text=True, timeout=10)
            if p.returncode: raise RuntimeError(p.stderr)
            return json.loads(p.stdout)
        def launch(*args):
            p = subprocess.Popen([sys.executable, '-m', 'contractdemo.cli', '--ledger', str(ledger), *args],
                                 cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            def stop():
                if p.poll() is None: p.terminate()
                try: p.wait(timeout=5)
                except subprocess.TimeoutExpired: p.kill(); p.wait()
                p.stderr.close()
            stack.callback(stop)
            return p
        cp, gp = free_port(), free_port()
        while gp == cp: gp = free_port()
        controller = 'http://127.0.0.1:' + str(cp)
        guest = 'http://127.0.0.1:' + str(gp)
        cproc = launch('serve-controller', '--port', str(cp))
        gproc = launch('serve-guest', '--port', str(gp), '--file', str(target),
                       '--target', 'FAKE-contract', '--controller', controller)
        for _ in range(100):
            if cproc.poll() is not None or gproc.poll() is not None:
                raise RuntimeError('demo server exited')
            try:
                with urlopen(guest + '/status', timeout=.2): pass
                # The controller status endpoint requires an existing proposal;
                # a structured unknown-proposal response still proves readiness.
                try: urlopen(controller + '/status?id=FAKE-readiness', timeout=.2).close()
                except __import__('urllib.error', fromlist=['HTTPError']).HTTPError as error: error.close()
                break
            except OSError: time.sleep(.05)
        else: raise RuntimeError('demo readiness timeout')
        cli('propose', 'FAKE-p1', '--target', 'FAKE-contract', '--content', 'new',
            '--before', hashlib.sha256(b'old').hexdigest())
        cli('approve', 'FAKE-p1', '--nonce', 'FAKE-NONCE-1', '--expiry',
            '2099-01-01T00:00:00+00:00', '--actor', 'FAKE-APPROVER', '--auto-rollback')
        cli('freeze', 'FAKE-p1', '--guest', guest)
        cli('point', 'FAKE-p1', '--id', 'FAKE-P0', '--disks', 'FAKE-boot',
            '--egress', 'FAKE-none', '--baseline', 'FAKE-v1', '--fake-ready')
        cli('authorize', 'FAKE-p1')
        cli('apply', 'FAKE-p1', '--guest', guest)
        cli('verify', 'FAKE-p1', '--guest', guest)
        cli('restore', 'FAKE-p1', '--guest', guest)
        final = cli('status', 'FAKE-p1')
        print(json.dumps({'demo': 'LOCAL-FAKE-ONLY', 'state': final['state'],
              'outcome': final['outcome'], 'guest_content': target.read_text(),
              'ledger_records': len(ledger.read_text().splitlines()),
              'virtax_executed': False}, sort_keys=True))
if __name__ == '__main__': main()
