"""Single demo target writer; no exec/write API. Initially frozen, fail-closed."""
import os
from pathlib import Path
import threading
from .core import digest, require
from .httpio import Handler, ThreadingHTTPServer, call

class Guest:
    def __init__(self, path, target, controller):
        self.path, self.target, self.controller = Path(path), target, controller
        require(self.path.exists(), 'initialize fake target file before start')
        self.lock = threading.RLock()
        self.frozen = True

    def snapshot(self):
        with self.lock:
            raw = self.path.read_bytes()
            return {'target': self.target, 'content': raw.decode('utf-8'), 'sha256': digest(raw),
                    'frozen': self.frozen, 'demo': True, 'probe': 'direct-file-no-cache'}

    def freeze(self):
        with self.lock:
            self.frozen = True
            return self.snapshot()

    def apply(self, p):
        with self.lock:
            require(self.frozen, 'exclusive write freeze required')
            require(p['target'] == self.target, 'target binding mismatch')
            require(digest(self.path.read_bytes()) == p['before'], 'before hash mismatch')
            require(isinstance(p['content'], str), 'content must be text')
            # External ledger fsyncs claim BEFORE guest touches target bytes.
            call(self.controller, '/claim', p)
            tmp = self.path.with_name(self.path.name + '.new')
            with open(tmp, 'wb') as stream:
                stream.write(p['content'].encode('utf-8'))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, self.path)
            fd = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            return self.snapshot()

    def restore(self, pid):
        with self.lock:
            r = call(self.controller, '/status?id=' + __import__('urllib.parse', fromlist=['quote']).quote(pid))
            require(r['state'] in {'verified', 'rolled_back', 'writes_restored'} and r.get('restore_authorized') is True and r['target'] == self.target, 'external restore guard')
            expected = r['rollback_sha256'] if r['state'] == 'rolled_back' or r.get('outcome') == 'rolled_back' else r['desired_after_sha256']
            require(self.snapshot()['sha256'] == expected, 'restore target mismatch')
            self.frozen = False
            return self.snapshot()


def server(guest, host='127.0.0.1', port=0):
    class GuestHandler(Handler):
        def read(self):
            require(self.path == '/status', 'unknown endpoint')
            return guest.snapshot()
        def write(self, body):
            if self.path == '/freeze':
                return guest.freeze()
            if self.path == '/apply':
                return guest.apply(body)
            if self.path == '/restore':
                return guest.restore(body['pid'])
            require(False, 'unknown endpoint')
    return ThreadingHTTPServer((host, port), GuestHandler)
