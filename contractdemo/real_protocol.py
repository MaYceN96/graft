"""Scoped demo HTTP protocol. No Virtax API keys. TLS required across networks."""
import hmac
import json
from pathlib import Path
import ssl
from urllib.request import Request, build_opener, HTTPRedirectHandler, HTTPSHandler
from urllib.error import HTTPError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from .core import require

LIMIT = 1024 * 1024


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # Never forward scoped credentials to a redirect target.


def read_token(path):
    p = Path(path)
    require(p.is_file() and p.stat().st_mode & 0o077 == 0, 'token file must be private (0600)')
    token = p.read_text().strip()
    require(len(token) >= 40 and not token.startswith('FAKE'), 'strong scoped token required')
    return token


def request(base, path, body=None, *, token=None, ca=None, loopback=False):
    from urllib.parse import urlparse
    u = urlparse(base)
    require(not u.username and not u.password and not u.query and not u.fragment, 'URL credentials/query prohibited')
    require(u.scheme == 'https' or (loopback and u.scheme == 'http' and u.hostname == '127.0.0.1'),
            'HTTPS required outside guest loopback')
    context = ssl.create_default_context(cafile=ca) if u.scheme == 'https' else None
    req = Request(base.rstrip('/') + path, data=None if body is None else json.dumps(body).encode(),
                  headers={'Content-Type': 'application/json', 'Connection': 'close',
                           **({'Authorization': 'Bearer ' + token} if token else {})})
    try:
        opener = build_opener(NoRedirect(), HTTPSHandler(context=context))
        with opener.open(req, timeout=8) as response:
            raw = response.read(LIMIT + 1)
            require(len(raw) <= LIMIT, 'response size')
            result = json.loads(raw)
            require(isinstance(result, dict), 'response object')
            return result
    except HTTPError as error:
        error.close()
        raise


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def authorized(self):
        require(hmac.compare_digest(self.headers.get('Authorization', ''),
                                    'Bearer ' + self.server.token), 'scoped bearer required')

    def body(self):
        n = int(self.headers.get('Content-Length', '0'))
        require(0 < n <= LIMIT, 'body size')
        result = json.loads(self.rfile.read(n))
        require(isinstance(result, dict), 'body object')
        return result

    def respond(self, code, result):
        raw = json.dumps(result).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Connection', 'close')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        try:
            self.respond(200, self.read())
        except (ValueError, KeyError) as error:
            self.respond(409, {'error': type(error).__name__})
        except Exception as error:
            self.respond(503, {'error': type(error).__name__, 'outcome': 'undetermined'})

    def do_POST(self):
        try:
            self.authorized()
            self.respond(200, self.write(self.body()))
        except (ValueError, KeyError) as error:
            self.respond(409, {'error': type(error).__name__})
        except Exception as error:
            self.respond(503, {'error': type(error).__name__, 'outcome': 'undetermined'})


def tls_server(handler, host, port, token, cert, key):
    server = ThreadingHTTPServer((host, port), handler)
    server.token = token
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        return server
    except BaseException:
        server.server_close()
        raise
