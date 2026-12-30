"""Loopback fake-key HTTP helpers. Not a production authentication boundary."""
import json
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from .core import FAKE_KEY, Rejected, require

LIMIT = 1024 * 1024

def call(base, path, body=None):
    req = Request(base.rstrip('/') + path,
                  data=None if body is None else json.dumps(body).encode(),
                  headers={'Content-Type': 'application/json', 'X-Demo-Key': FAKE_KEY})
    try:
        with urlopen(req, timeout=3) as response:
            return json.load(response)
    except HTTPError as error:
        error.close()
        raise

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def respond(self, code, obj):
        raw = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def body(self):
        require(self.headers.get('X-Demo-Key') == FAKE_KEY, 'fake demo key required')
        n = int(self.headers.get('Content-Length', '0'))
        require(0 < n <= LIMIT, 'body size')
        result = json.loads(self.rfile.read(n))
        require(isinstance(result, dict), 'JSON object required')
        return result

    def do_GET(self):
        try:
            self.respond(200, self.read())
        except (ValueError, KeyError) as e:
            self.respond(409, {'error': str(e)})

    def do_POST(self):
        try:
            self.respond(200, self.write(self.body()))
        except (ValueError, KeyError) as e:
            self.respond(409, {'error': str(e)})
        except Exception as e:
            self.respond(503, {'error': type(e).__name__, 'outcome': 'undetermined'})
