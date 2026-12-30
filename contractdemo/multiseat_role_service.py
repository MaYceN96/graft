"""Minimal per-role HTTP service entrypoint for proposer, approver, and target.

Each machine runs ONLY its own role with ONLY its own scoped bearer token and
controller CA certificate. Never holds platform API keys, vx, registry, or ledger.

Usage:
  python3 -m contractdemo.multiseat_role_service serve   --config /run/multiseat/config.json
  python3 -m contractdemo.multiseat_role_service launch  --config /run/multiseat/config.json
  python3 -m contractdemo.multiseat_role_service request --config /run/multiseat/config.json
"""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import threading
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, quote, urlparse
from urllib.request import Request, build_opener, HTTPSHandler

from .core import digest, require
from .multiseat_auth import check_private_path, read_scoped_token_file
from .real_protocol import LIMIT, NoRedirect

MARKER = '\nDETERMINISTIC-TEST-INJECTION:append-marker-v1\n'
ALLOWED_ROLES = frozenset({'proposer', 'approver', 'target'})
ROLE_PATHS = {
    'proposer': frozenset({'/health', '/seal', '/proposal', '/probe'}),
    'approver': frozenset({'/health', '/proposal', '/decide', '/readback'}),
    'target': frozenset({'/status', '/health', '/freeze', '/apply', '/claim', '/restore', '/restore/ack'}),
}


def _controller_call(base_url, path, *, method='GET', body=None, token, ca):
    parsed = urlparse(base_url)
    require(parsed.scheme == 'https', 'controller_url must be HTTPS')
    data = None if body is None else json.dumps(
        body, sort_keys=True, separators=(',', ':'), ensure_ascii=False
    ).encode('utf-8')
    req = Request(
        base_url.rstrip('/') + path,
        data=data,
        method=method,
        headers={
            'Content-Type': 'application/json',
            'Connection': 'close',
            'Authorization': 'Bearer ' + token,
        },
    )
    ctx = ssl.create_default_context(cafile=str(ca))
    opener = build_opener(NoRedirect(), HTTPSHandler(context=ctx))
    try:
        with opener.open(req, timeout=10) as resp:
            raw = resp.read(LIMIT + 1)
            require(len(raw) <= LIMIT, 'controller response too large')
            return resp.status, json.loads(raw.decode('utf-8'))
    except HTTPError as err:
        raw = err.read(LIMIT)
        err.close()
        try:
            payload = json.loads(raw.decode('utf-8'))
        except Exception:
            payload = {'error': 'HTTP_ERROR', 'status': err.code}
        return err.code, payload


def _direct_probe(host, port, timeout=3.0):
    """Bounded direct TCP connect probe (no role token sent) for cross-network isolation check."""
    require(isinstance(host, str) and bool(host), 'probe host required')
    require(type(port) is int and 1 <= port <= 65535, 'probe port range')
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return {'reachable': True, 'host': host, 'port': port, 'result': 'CONNECTED'}
    except socket.timeout:
        return {'reachable': False, 'host': host, 'port': port, 'result': 'TIMEOUT'}
    except OSError as err:
        return {
            'reachable': False,
            'host': host,
            'port': port,
            'result': 'CONNECT_FAILED',
            'errno': err.errno,
            'error_type': type(err).__name__,
        }


class RoleService:
    def __init__(self, config):
        role = config['role']
        require(role in ALLOWED_ROLES, 'invalid role')
        self.role = role
        self.config = config
        self.token = read_scoped_token_file(config['token_file'])
        self.controller_url = config['controller_url']
        self.controller_ca = config['controller_ca']
        self.lock = threading.RLock()
        self.frozen = True
        self.target_path = Path(config['file']) if role == 'target' else None
        if self.role == 'target':
            require(self.target_path is not None and self.target_path.is_file(),
                    'target file must exist before start')

    def snapshot(self):
        require(self.role == 'target', 'status snapshot only for target')
        with self.lock:
            raw = self.target_path.read_bytes()
            return {
                'role': 'target',
                'target': self.config.get('logical_target_id', ''),
                'content': raw.decode('utf-8'),
                'sha256': digest(raw),
                'frozen': self.frozen,
            }

    def freeze(self):
        require(self.role == 'target', 'freeze only for target')
        with self.lock:
            self.frozen = True
            with self.target_path.open('rb') as stream:
                os.fsync(stream.fileno())
            fd = os.open(self.target_path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            return self.snapshot()

    def apply(self, body):
        """Claim write_attempted from controller BEFORE writing a single byte to disk."""
        require(self.role == 'target', 'apply only for target')
        with self.lock:
            require(self.frozen is True, 'target must be frozen before apply')
            require(body.get('target') == self.config.get('logical_target_id', ''), 'target mismatch')
            require(self.snapshot()['sha256'] == body['before_sha256'], 'before_sha256 mismatch')
            injection = body.get('injection', 'none')
            require(injection in {'none', 'append-marker-v1'}, 'unknown injection')
            content = body['content']
            require(isinstance(content, str), 'content must be string')
            claim_payload = {
                'execution_id': body['execution_id'],
                'proposal_sha256': body['proposal_sha256'],
                'approval_sha256': body['approval_sha256'],
                'before_sha256': body['before_sha256'],
                'desired_after_sha256': digest(content.encode('utf-8')),
                'grant': body['grant'],
            }
            code, claim = self.call_controller('/v1/claims', 'POST', claim_payload)
            if code != 200 or claim.get('claimed') is not True:
                return code, {'applied': False, 'error': claim.get('error', 'CLAIM_REJECTED')}
            payload = content + (MARKER if injection == 'append-marker-v1' else '')
            tmp = self.target_path.with_name(self.target_path.name + '.new')
            with tmp.open('wb') as stream:
                stream.write(payload.encode('utf-8'))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, self.target_path)
            fd = os.open(self.target_path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            return 200, dict(
                self.snapshot(),
                applied=True,
                injection=injection,
                attempt_receipt_id=claim.get('attempt_receipt_id'),
            )

    def unfreeze_via_ack(self, body):
        """Forward restore ACK to controller; unfreeze ONLY if controller confirms terminal restore.

        Direct caller unfreeze without a controller permit + server-side independent readback
        is intentionally prohibited.
        """
        require(self.role == 'target', 'restore/ack only for target')
        with self.lock:
            code, resp = self.call_controller('/v1/restores/ack', 'POST', body)
            if code == 200 and resp.get('state') in {'writes_restored', 'aborted_unwritten'}:
                self.frozen = False
            return code, resp

    def call_controller(self, path, method='GET', body=None):
        return _controller_call(
            self.controller_url, path, method=method, body=body,
            token=self.token, ca=self.controller_ca,
        )


def make_role_handler(service):
    class RoleHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass  # Never log Authorization headers or tokens.

        def _send(self, code, payload):
            raw = json.dumps(payload, sort_keys=True, separators=(',', ':')).encode('utf-8')
            self.send_response(code)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Connection', 'close')
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _require_loopback(self):
            require(self.client_address[0] == '127.0.0.1', 'admin channel is loopback-only')

        def _read_body(self):
            n = int(self.headers.get('Content-Length', '0'))
            require(0 < n <= LIMIT, 'body size out of bounds')
            obj = json.loads(self.rfile.read(n).decode('utf-8'))
            require(isinstance(obj, dict), 'JSON object required')
            return obj

        def do_GET(self):
            try:
                parsed = urlparse(self.path)
                path = parsed.path
                if path == '/status' and service.role == 'target':
                    self._send(200, service.snapshot())
                    return
                self._require_loopback()
                if path == '/health':
                    code, resp = service.call_controller('/v1/health')
                    self._send(code, resp)
                    return
                if path == '/proposal' and service.role in {'proposer', 'approver'}:
                    pid = parse_qs(parsed.query)['id'][0]
                    code, resp = service.call_controller('/v1/proposals/' + quote(pid, safe=''))
                    self._send(code, resp)
                    return
                if path == '/readback' and service.role == 'approver':
                    pid = parse_qs(parsed.query)['id'][0]
                    code, resp = service.call_controller(
                        '/v1/proposals/' + quote(pid, safe='') + '/readback'
                    )
                    self._send(code, resp)
                    return
                if path == '/restore' and service.role == 'target':
                    qs = parsed.query
                    suffix = '?' + qs if qs else ''
                    code, resp = service.call_controller('/v1/targets/self/restore' + suffix)
                    self._send(code, resp)
                    return
                self._send(404, {'error': 'UNKNOWN_ENDPOINT'})
            except (ValueError, KeyError) as err:
                self._send(400, {'error': type(err).__name__})
            except URLError:
                self._send(503, {'error': 'CONTROLLER_UNREACHABLE'})

        def do_POST(self):
            try:
                self._require_loopback()
                path = urlparse(self.path).path
                body = self._read_body()
                if service.role == 'proposer':
                    if path == '/seal':
                        code, resp = service.call_controller('/v1/proposals/seal', 'POST', body)
                        self._send(code, resp)
                        return
                    if path == '/probe':
                        self._send(200, _direct_probe(
                            body['host'], int(body['port']), float(body.get('timeout', 3.0))
                        ))
                        return
                elif service.role == 'approver':
                    if path == '/decide':
                        pid = body.pop('proposal_id')
                        code, resp = service.call_controller(
                            '/v1/proposals/' + quote(pid, safe='') + '/decisions', 'POST', body
                        )
                        self._send(code, resp)
                        return
                elif service.role == 'target':
                    if path == '/freeze':
                        self._send(200, service.freeze())
                        return
                    if path == '/apply':
                        code, resp = service.apply(body)
                        self._send(code, resp)
                        return
                    if path == '/claim':
                        code, resp = service.call_controller('/v1/claims', 'POST', body)
                        self._send(code, resp)
                        return
                    if path == '/restore/ack':
                        code, resp = service.unfreeze_via_ack(body)
                        self._send(code, resp)
                        return
                self._send(403, {'error': 'ROLE_OR_ENDPOINT'})
            except (ValueError, KeyError) as err:
                self._send(400, {'error': type(err).__name__})
            except URLError:
                self._send(503, {'error': 'CONTROLLER_UNREACHABLE'})

    return RoleHandler


def _loopback_request(port, path, body=None):
    data = None if body is None else json.dumps(body).encode('utf-8')
    req = Request(
        f'http://127.0.0.1:{port}{path}',
        data=data,
        method='GET' if body is None else 'POST',
        headers={'Content-Type': 'application/json', 'Connection': 'close'},
    )
    opener = build_opener(NoRedirect())
    try:
        with opener.open(req, timeout=12) as resp:
            return {'status': resp.status, 'body': json.loads(resp.read(LIMIT).decode('utf-8'))}
    except HTTPError as err:
        raw = err.read(LIMIT)
        err.close()
        return {'status': err.code, 'body': json.loads(raw.decode('utf-8'))}


def main():
    parser = argparse.ArgumentParser(description='Multiseat role service entrypoint')
    sub = parser.add_subparsers(dest='command', required=True)
    for cmd in ('serve', 'launch', 'request'):
        sp = sub.add_parser(cmd)
        sp.add_argument('--config', required=True)
    args = parser.parse_args()
    os.umask(0o077)
    cfg_path = check_private_path(args.config, is_dir=False)
    cfg = json.loads(cfg_path.read_text(encoding='utf-8'))
    role = cfg['role']
    require(role in ALLOWED_ROLES, 'invalid role')
    port = int(cfg.get('port', 8080))

    if args.command == 'launch':
        child = subprocess.Popen(
            [sys.executable, '-m', 'contractdemo.multiseat_role_service', 'serve',
             '--config', str(cfg_path)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )
        print(json.dumps({'launched_pid': child.pid, 'role': role, 'port': port}))
        return

    if args.command == 'request':
        msg = json.load(sys.stdin)
        path = msg['path']
        require(urlparse(path).path in ROLE_PATHS[role], 'path not permitted for role')
        print(json.dumps(_loopback_request(port, path, msg.get('body'))))
        return

    service = RoleService(cfg)
    bind = cfg.get('bind', '0.0.0.0' if role == 'target' else '127.0.0.1')
    with ThreadingHTTPServer((bind, port), make_role_handler(service)) as server:
        server.serve_forever()


if __name__ == '__main__':
    main()
