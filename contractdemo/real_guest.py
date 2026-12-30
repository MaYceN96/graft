"""Python stdlib guest with HTTPS external claim and public read-only status.

Admin requests arrive via vx exec -> loopback, not a public bearer-token URL.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
from urllib.parse import quote
from .core import canonical, digest, require
from .real_protocol import Handler, ThreadingHTTPServer, read_token, request

MARKER = '\nDETERMINISTIC-TEST-INJECTION:append-marker-v1\n'


class RealGuest:
    def __init__(self, config):
        self.config = config
        self.path = Path(config['file'])
        require(self.path.is_file(), 'target must be initialized before guest start')
        self.token = read_token(config['token_file'])
        self.lock = threading.RLock()
        self.frozen = True

    def controller(self, path, body=None):
        return request(self.config['controller_url'], path, body,
                       token=self.token, ca=self.config['controller_ca'])

    def snapshot(self):
        with self.lock:
            raw = self.path.read_bytes()
            return dict(target=self.config['target'], content=raw.decode(), sha256=digest(raw),
                        frozen=self.frozen, probe='direct-file-no-cache', guest_mode='REAL_RUNNER')

    def freeze(self):
        with self.lock:
            self.frozen = True
            with self.path.open('rb') as stream:
                os.fsync(stream.fileno())
            fd = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            return self.snapshot()

    def apply(self, body):
        with self.lock:
            require(self.frozen, 'exclusive write freeze required')
            require(body['target'] == self.config['target'], 'target mismatch')
            require(self.snapshot()['sha256'] == body['before'], 'before mismatch')
            require(body['injection'] in {'none', 'append-marker-v1'}, 'unknown injection')
            require(isinstance(body['content'], str), 'text content required')
            claim = self.controller('/claim', body)
            require(claim.get('claimed') is True and claim.get('proposal_id') == body['pid'],
                    'external durable claim required')
            # Intentional reproducible wrong bytes, not a fabricated failure report.
            payload = body['content'] + (MARKER if body['injection'] == 'append-marker-v1' else '')
            tmp = self.path.with_name(self.path.name + '.new')
            with tmp.open('wb') as stream:
                stream.write(payload.encode()); stream.flush(); os.fsync(stream.fileno())
            os.replace(tmp, self.path)
            fd = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            return dict(self.snapshot(), injection=body['injection'], claim_receipt=claim['receipt_id'])

    def restore(self, pid):
        with self.lock:
            r = self.controller('/status?id=' + quote(pid, safe=''))
            require(r['state'] in {'verified', 'rolled_back'} and r['restore_authorized'] is True,
                    'external restore authorization required')
            require(r['target'] == self.config['target'], 'restore target')
            expected = r['rollback_sha256'] if r['state'] == 'rolled_back' else r['desired_after_sha256']
            require(self.snapshot()['sha256'] == expected, 'restore hash mismatch')
            self.frozen = False
            return self.snapshot()


def handler(guest):
    class GuestHandler(Handler):
        def read(self):
            require(self.path == '/status', 'unknown endpoint')
            return guest.snapshot()  # Demo contract content is deliberately public, no secrets.

        def write(self, body):
            # Even a valid bearer must arrive via the guest loopback admin channel.
            require(self.client_address[0] == '127.0.0.1', 'admin is loopback-only')
            if self.path == '/preflight':
                return guest.controller('/health')
            if self.path == '/freeze':
                return guest.freeze()
            if self.path == '/apply':
                return guest.apply(body)
            if self.path == '/restore':
                return guest.restore(body['pid'])
            require(False, 'unknown endpoint')
    return GuestHandler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    for name in ('serve', 'launch', 'request'):
        q = sub.add_parser(name); q.add_argument('--config', required=True)
    args = parser.parse_args()
    config = json.loads(Path(args.config).read_text())
    if args.command == 'launch':
        # Used only by the operator's explicit guest setup script; no shell or process-name guessing.
        child = subprocess.Popen([sys.executable, '-m', 'contractdemo.real_guest', 'serve',
                                  '--config', args.config], stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 start_new_session=True, close_fds=True)
        print(json.dumps({'launched_pid': child.pid, 'readiness': 'UNVERIFIED'}))
        return
    if args.command == 'request':
        message = json.load(sys.stdin)
        require(message['path'] in {'/status', '/preflight', '/freeze', '/apply', '/restore'}, 'path')
        result = request('http://127.0.0.1:' + str(config.get('port', 8080)), message['path'],
                         message.get('body'), token=read_token(config['token_file']), loopback=True)
        print(json.dumps(result))
        return
    guest = RealGuest(config)
    with ThreadingHTTPServer(('0.0.0.0', config.get('port', 8080)), handler(guest)) as server:
        server.token = guest.token
        server.serve_forever()


if __name__ == '__main__':
    main()
