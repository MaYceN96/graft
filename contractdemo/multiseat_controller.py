"""TLS controller HTTP API for the multiseat proposal/approval/target workflow.

Endpoints (interface review v1, section 3):
- POST /v1/proposals/seal                (proposer)
- GET  /v1/proposals/{id}                (owner proposer or in-scope approver)
- POST /v1/proposals/{id}/decisions      (approver)
- GET  /v1/proposals/{id}/readback       (owner proposer or in-scope approver)
- POST /v1/claims                        (target)
- GET  /v1/targets/self/restore          (target)
- POST /v1/restores/ack                  (target)
- GET  /v1/health                        (any registered role)

Authentication uses standard server-side TLS (internal self-signed TLS in local tests)
plus per-role scoped bearer tokens mapped through CredentialRegistry. Never claims mTLS.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import ssl
import threading
from urllib.parse import parse_qs, urlparse

from .multiseat_auth import MultiseatError, public_event_whitelist
from .multiseat_cj import CJError, MAX_REQUEST_BYTES, cj_decode, is_ascii_id
from .multiseat_states import (
    ERROR_AUTH_INVALID,
    ERROR_OUTCOME_UNDETERMINED,
    ERROR_ROLE_OR_SCOPE,
    ERROR_SEALED_MISMATCH,
    ERROR_STATE_CONFLICT,
)

_PROPOSAL_GET_RE = re.compile(r'^/v1/proposals/([A-Za-z0-9._:-]+)$')
_PROPOSAL_DECIDE_RE = re.compile(r'^/v1/proposals/([A-Za-z0-9._:-]+)/decisions$')
_PROPOSAL_READBACK_RE = re.compile(r'^/v1/proposals/([A-Za-z0-9._:-]+)/readback$')


class MultiseatController:
    def __init__(self, registry, ledger, *, expected_run_id=None, readback_provider=None,
                 post_ack_readback_provider=None, registry_file=None):
        self.registry = registry
        self.registry_file = registry_file
        self._registry_lock = threading.Lock()
        self._registry_sig = None
        if self.registry_file is not None:
            try:
                st = os.stat(self.registry_file)
                self._registry_sig = (st.st_mtime_ns, st.st_size)
            except OSError:
                self._registry_sig = None
        self.ledger = ledger
        self.expected_run_id = expected_run_id
        # Optional callable(proposal_id) -> list of public-safe independent readback dicts
        self.readback_provider = readback_provider
        # E2: Server-side independent observer callable(permit_id, machine_id, generation)
        # -> {'sha256': hex64, 'independent': bool} | hex64 | None.
        # Target request body can NEVER supply independent readback evidence.
        self.post_ack_readback_provider = post_ack_readback_provider

    def _maybe_reload_registry(self):
        if self.registry_file is None:
            return self.registry
        from .multiseat_auth import CredentialRegistry
        with self._registry_lock:
            st = os.stat(self.registry_file)
            sig = (st.st_mtime_ns, st.st_size)
            if sig != self._registry_sig:
                self.registry = CredentialRegistry.from_file(self.registry_file)
                self._registry_sig = sig
            return self.registry

    def authenticate(self, auth_header):
        reg = self._maybe_reload_registry()
        snap = self.ledger.snapshot()
        return reg.authenticate_bearer(
            auth_header,
            now_utc=self.ledger._now_utc(),
            expected_run_id=self.expected_run_id,
            revoked_credential_ids=snap['revoked_credential_ids'],
        )

    def start_execution(self, operator_principal, proposal_id, expected_proposal_sha,
                        expected_approval_sha, actual_before_sha256):
        """Operator-only internal execution starter (never exposed as a role HTTP shortcut)."""
        self.registry.require_role(operator_principal, {'operator'})
        snap = self.ledger.snapshot()
        rec = snap['proposals'].get(proposal_id)
        if rec is None:
            raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'unknown proposal')
        if rec['proposal_sha256'] != expected_proposal_sha:
            raise MultiseatError.from_spec(ERROR_SEALED_MISMATCH, 'proposal SHA mismatch')
        if rec['approval_sha256'] != expected_approval_sha:
            raise MultiseatError.from_spec(ERROR_SEALED_MISMATCH, 'approval SHA mismatch')
        return self.ledger.freeze_target(proposal_id, actual_before_sha256)

    def get_restore_view(self, principal, recovery_id=None):
        self.registry.require_role(principal, {'target'})
        snap = self.ledger.snapshot()
        for pm in snap['permits'].values():
            if pm['machine_id'] == principal.machine_id and not pm['consumed']:
                ex = snap['executions'][pm['execution_id']]
                if recovery_id is not None and ex.get('recovery_id') != recovery_id:
                    continue
                return {
                    'permit_id': pm['permit_id'],
                    'kind': pm['kind'],
                    'execution_id': pm['execution_id'],
                    'recovery_id': ex.get('recovery_id'),
                    'machine_id': pm['machine_id'],
                    'generation': pm['generation'],
                    'expected_sha256': pm['expected_sha256'],
                    'before_sha256': pm['before_sha256'],
                    'expires_at': pm['expires_at'],
                }
        raise MultiseatError.from_spec(ERROR_ROLE_OR_SCOPE, 'no authorized restore view')


def make_multiseat_handler(controller):
    class MultiseatHTTPHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass  # Never log raw request headers, Authorization, or query tokens.

        def _send_json(self, status, payload):
            raw = json.dumps(payload, sort_keys=True, separators=(',', ':')).encode('utf-8')
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Connection', 'close')
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _audit_reject(self, principal, error_code, stage, proposal_id=None):
            event = {
                'stage': stage,
                'result': 'rejected',
                'error_code': error_code,
            }
            if principal is not None:
                event.update({
                    'role': principal.role,
                    'subject': principal.subject,
                    'credential_id': principal.credential_id,
                    'credential_epoch': principal.credential_epoch,
                    'registry_revision': principal.registry_revision,
                    'run_id': principal.run_id,
                })
            if proposal_id:
                event['proposal_id'] = proposal_id
            controller.ledger.audit_rejection(public_event_whitelist(event))

        def _read_cj_body(self):
            raw_len = self.headers.get('Content-Length', '0')
            try:
                length = int(raw_len)
            except ValueError as err:
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'invalid content-length') from err
            if length <= 0 or length > MAX_REQUEST_BYTES:
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'body size out of bounds')
            raw = self.rfile.read(length)
            try:
                return cj_decode(raw, max_bytes=MAX_REQUEST_BYTES)
            except CJError as err:
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, str(err)) from err

        def _handle_error(self, err, principal, stage, proposal_id=None):
            if isinstance(err, MultiseatError):
                try:
                    self._audit_reject(principal, err.code, stage, proposal_id=proposal_id)
                except Exception:
                    self._send_json(503, {'error': 'OUTCOME_UNDETERMINED'})
                    return
                self._send_json(err.http_status, {'error': err.code})
                return
            self._send_json(503, {'error': 'OUTCOME_UNDETERMINED'})

        def do_GET(self):
            principal = None
            parsed = urlparse(self.path)
            path = parsed.path
            try:
                principal = controller.authenticate(self.headers.get('Authorization', ''))
                if path == '/v1/health':
                    self._send_json(200, {
                        'ok': True,
                        'role': principal.role,
                        'credential_id': principal.credential_id,
                        'credential_epoch': principal.credential_epoch,
                        'machine_id': principal.machine_id,
                        'protocol_version': 1,
                        'registry_revision': principal.registry_revision,
                    })
                    return
                m = _PROPOSAL_GET_RE.fullmatch(path)
                if m:
                    view = controller.ledger.get_proposal_view(principal, m.group(1))
                    self._send_json(200, view)
                    return
                m = _PROPOSAL_READBACK_RE.fullmatch(path)
                if m:
                    pid = m.group(1)
                    # Enforce same read scope check first
                    controller.ledger.get_proposal_view(principal, pid)
                    reports = []
                    if controller.readback_provider is not None:
                        reports = [public_event_whitelist(r) for r in controller.readback_provider(pid)]
                    self._send_json(200, {'proposal_id': pid, 'readbacks': reports})
                    return
                if path == '/v1/targets/self/restore':
                    qs = parse_qs(parsed.query)
                    rec_id = qs['recovery_id'][0] if 'recovery_id' in qs else None
                    self._send_json(200, controller.get_restore_view(principal, recovery_id=rec_id))
                    return
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'unknown endpoint')
            except Exception as err:
                self._handle_error(err, principal, 'GET ' + path)

        def do_POST(self):
            principal = None
            audit_proposal_id = None
            parsed = urlparse(self.path)
            path = parsed.path
            try:
                # Auth ALWAYS precedes body parsing and side effects.
                principal = controller.authenticate(self.headers.get('Authorization', ''))
                body = self._read_cj_body()
                if path == '/v1/proposals/seal':
                    pid_cand = body.get('proposal_id') if isinstance(body, dict) else None
                    if isinstance(pid_cand, str) and is_ascii_id(pid_cand):
                        audit_proposal_id = pid_cand
                    prop, p_sha, receipt = controller.ledger.seal_proposal(principal, body)
                    self._send_json(200, {
                        'proposal': prop,
                        'proposal_sha256': p_sha,
                        'receipt_id': receipt,
                    })
                    return
                m = _PROPOSAL_DECIDE_RE.fullmatch(path)
                if m:
                    pid = m.group(1)
                    app, a_sha, receipt = controller.ledger.decide_proposal(principal, pid, body)
                    self._send_json(200, {
                        'approval': app,
                        'approval_sha256': a_sha,
                        'receipt_id': receipt,
                    })
                    return
                if path == '/v1/claims':
                    res = controller.ledger.claim_grant(principal, body)
                    self._send_json(200, res)
                    return
                if path == '/v1/restores/ack':
                    # E2: Never accept independent readback evidence from target request body.
                    body.pop('second_readback_sha256', None)
                    rb_sha = None
                    rb_indep = False
                    if controller.post_ack_readback_provider is not None:
                        try:
                            obs = controller.post_ack_readback_provider(
                                body.get('permit_id'),
                                body.get('machine_id'),
                                body.get('generation'),
                            )
                            if isinstance(obs, dict):
                                rb_sha = obs.get('sha256')
                                rb_indep = bool(obs.get('independent', False))
                            elif isinstance(obs, str):
                                rb_sha = obs
                                rb_indep = True
                        except Exception:
                            rb_sha = None
                            rb_indep = False
                    st = controller.ledger.ack_permit(
                        principal,
                        body,
                        second_readback_sha256=rb_sha,
                        second_readback_independent=rb_indep,
                    )
                    self._send_json(200, {'state': st, 'permit_id': body['permit_id']})
                    return
                raise MultiseatError.from_spec(ERROR_STATE_CONFLICT, 'unknown endpoint')
            except Exception as err:
                self._handle_error(err, principal, 'POST ' + path, proposal_id=audit_proposal_id)

    return MultiseatHTTPHandler


def multiseat_tls_server(controller, host, port, cert, key):
    server = ThreadingHTTPServer((host, port), make_multiseat_handler(controller))
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        return server
    except BaseException:
        server.server_close()
        raise


def _load_post_ack_observer(cfg):
    """Build a controller-side independent post-ACK readback observer from config.

    Returns callable(permit_id, machine_id, generation) -> dict | None, or None if
    unconfigured (fail-closed -> pending_review). Target request bodies can never
    substitute for this observer.
    """
    spec = cfg.get('post_ack_observer')
    if spec is None:
        return None
    if not isinstance(spec, dict):
        raise ValueError('post_ack_observer must be an object')
    kind = spec.get('type')
    if kind == 'command':
        import subprocess
        from .vx_adapter import minimal_env
        argv = spec.get('argv')
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) and a for a in argv):
            raise ValueError('post_ack_observer.argv must be a non-empty list of strings')
        timeout = float(spec.get('timeout', 15.0))
        sub_env = minimal_env()

        def _cmd_observer(permit_id, machine_id, generation):
            payload = json.dumps({
                'permit_id': permit_id,
                'machine_id': machine_id,
                'generation': generation,
            }).encode('utf-8')
            res = subprocess.run(
                argv, shell=False, input=payload, capture_output=True,
                timeout=timeout, env=sub_env, check=False,
            )
            if res.returncode != 0:
                return None
            return json.loads(res.stdout.decode('utf-8'))

        return _cmd_observer
    if kind == 'file_json':
        from pathlib import Path
        obs_path = Path(spec['path'])

        def _file_observer(_permit_id, _machine_id, _generation):
            if not obs_path.is_file():
                return None
            return json.loads(obs_path.read_text(encoding='utf-8'))

        return _file_observer
    raise ValueError(f'unsupported post_ack_observer type: {kind}')


def main():
    """CLI entrypoint for running the off-machine multiseat TLS controller.

    Usage: python3 -m contractdemo.multiseat_controller --config /PRIVATE/controller.json
    """
    import argparse
    import os
    import signal
    from .multiseat_auth import CredentialRegistry, check_private_path

    parser = argparse.ArgumentParser(description='Multiseat TLS controller service')
    parser.add_argument('--config', required=True)
    args = parser.parse_args()
    os.umask(0o077)
    cfg_path = check_private_path(args.config, is_dir=False)
    cfg = json.loads(cfg_path.read_text(encoding='utf-8'))

    registry = CredentialRegistry.from_file(cfg['registry_file'])
    from .multiseat_ledger import MultiseatLedger
    ledger = MultiseatLedger(cfg['ledger_file'])
    # F33: Run recovery exactly once before mutating target registry or binding socket (fail-closed).
    ledger.recover()
    if 'register_target' in cfg:
        rt = cfg['register_target']
        ledger.register_target(rt['logical_target_id'], rt['machine_id'], rt['generation'])

    controller = MultiseatController(
        registry,
        ledger,
        expected_run_id=cfg.get('run_id'),
        registry_file=cfg['registry_file'],
        post_ack_readback_provider=_load_post_ack_observer(cfg),
    )
    host = cfg.get('bind', '0.0.0.0')
    port = int(cfg.get('port', 8443))
    server = multiseat_tls_server(controller, host, port, cfg['tls_cert'], cfg['tls_key'])

    def _stop(_signum, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, _stop)
    print(json.dumps({
        'status': 'listening',
        'bind': host,
        'port': server.server_port,
        'registry_revision': registry.revision,
        'tls_mode': 'server_tls',
    }, sort_keys=True), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()


if __name__ == '__main__':
    main()
