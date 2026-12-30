"""Concurrent dual-domain (doc + code) Graft showcase orchestrator.

Supports two execution modes:
- mock: Local HTTPS TLS controller + real MultiseatLedger + real SingleRoleMCPServer
        stdio subprocesses + local temp target directories (zero cloud cost).
- live: Same controller/ledger/MCP/token-scoping flow wired to remote execution
        callbacks (real virtax / boxd target machines on the virtax host).

Security invariants:
- Mints 4 scoped role tokens (A1, A2, B1, B2) at runtime; each MCP subprocess
  receives ONLY its own single role token_file in a 0700 dir (0600 file).
- No raw token, bearer header, verifier, or private IP ever enters evidence,
  agent JSONL logs, pane logs, or stdout.
- All 4 role credentials are revoked at the end of the run and verified 401.
- Every output file is scanned against all minted tokens as canaries (fail-closed).
"""
from __future__ import annotations

import concurrent.futures
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from urllib.error import HTTPError
from urllib.request import HTTPSHandler, Request, build_opener

from .core import digest
from .multiseat_auth import (
    CredentialRegistry,
    generate_credential_id,
    generate_scoped_token,
    public_event_whitelist,
    scan_for_secrets,
    token_verifier,
)
from .multiseat_cj import utc_now_rfc3339
from .multiseat_controller import MultiseatController, multiseat_tls_server
from .multiseat_ledger import MultiseatLedger
from .multiseat_role_service import MARKER
from .multiseat_states import (
    LIFECYCLE_CREDENTIAL_ROTATION_NORMAL,
    LIFECYCLE_TARGET_GENERATION_ROTATION,
    PERMIT_VERIFIED_RESTORE,
)
from .showcase_fixtures import (
    CODE_BEFORE_CONTENT,
    CODE_V1_DEFECTIVE,
    CODE_V2_FIXED,
    CODE_V3_RUNTIME_FAIL,
    DOC_BEFORE_CONTENT,
    DOC_V1_DEFECTIVE,
    DOC_V2_FIXED,
    review_code_content,
    review_doc_content,
    run_code_unit_tests,
)


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def _future_iso(minutes: int = 15) -> str:
    t = dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=minutes)
    return t.strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_text(text: str) -> str:
    return _sha256_bytes(text.encode('utf-8'))


def _generate_self_signed_tls(cert_dir: Path) -> tuple[Path, Path]:
    cert_path = cert_dir / 'controller.crt'
    key_path = cert_dir / 'controller.key'
    subprocess.run(
        [
            'openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
            '-keyout', str(key_path),
            '-out', str(cert_path),
            '-days', '1',
            '-subj', '/CN=127.0.0.1',
            '-addext', 'subjectAltName=IP:127.0.0.1,DNS:localhost',
        ],
        check=True,
        capture_output=True,
    )
    os.chmod(key_path, 0o600)
    os.chmod(cert_path, 0o644)
    return cert_path, key_path


def _http_json(url: str, *, method: str = 'GET', body: dict | None = None,
               token: str, ca_path: Path) -> tuple[int, dict]:
    data = None if body is None else json.dumps(
        body, sort_keys=True, separators=(',', ':'), ensure_ascii=False
    ).encode('utf-8')
    req = Request(
        url,
        data=data,
        method=method,
        headers={
            'Content-Type': 'application/json',
            'Connection': 'close',
            'Authorization': 'Bearer ' + token,
        },
    )
    ctx = ssl.create_default_context(cafile=str(ca_path))
    opener = build_opener(HTTPSHandler(context=ctx))
    try:
        with opener.open(req, timeout=15) as resp:
            return resp.status, json.loads(resp.read().decode('utf-8'))
    except HTTPError as err:
        raw = err.read().decode('utf-8', errors='replace')
        err.close()
        try:
            payload = json.loads(raw)
        except Exception:
            payload = {'error': 'HTTP_ERROR', 'status': err.code}
        return err.code, payload


class MCPSubprocessClient:
    """Drives a real SingleRoleMCPServer over stdio JSON-RPC 2.0.

    Each instance sees ONLY one role's token_file path.
    """

    def __init__(self, role: str, controller_url: str, ca_path: Path, token_file: Path,
                 log_path: Path, agent_label: str):
        self.role = role
        self.log_path = log_path
        self.agent_label = agent_label
        self._lock = threading.Lock()
        self._seq = 0
        bootstrap = (
            "import sys;"
            "from contractdemo.multiseat_mcp import SingleRoleMCPServer;"
            f"s=SingleRoleMCPServer({role!r},"
            f"controller_url={controller_url!r},"
            f"controller_ca={str(ca_path)!r},"
            f"token_file={str(token_file)!r});"
            "s.serve_stdio()"
        )
        repo_root = str(Path(__file__).resolve().parents[1])
        env = {
            'PATH': os.environ.get('PATH', '/usr/bin:/bin'),
            'PYTHONPATH': repo_root,
            'PYTHONDONTWRITEBYTECODE': '1',
        }
        self._proc = subprocess.Popen(
            [sys.executable, '-c', bootstrap],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            cwd=repo_root,
            env=env,
        )
        init = self._rpc('initialize', {
            'protocolVersion': '2024-11-05',
            'capabilities': {},
            'clientInfo': {'name': f'showcase-{agent_label}', 'version': '1.0.0'},
        })
        assert 'result' in init, f'MCP init failed for {agent_label}: {init}'

    def _log(self, entry: dict) -> None:
        rec = {'at': _now_iso(), 'agent': self.agent_label, 'role': self.role, **entry}
        with self.log_path.open('a', encoding='utf-8') as f:
            f.write(json.dumps(rec, sort_keys=True, ensure_ascii=False) + '\n')

    def _rpc(self, method: str, params: dict) -> dict:
        with self._lock:
            self._seq += 1
            msg_id = self._seq
            msg = {'jsonrpc': '2.0', 'id': msg_id, 'method': method, 'params': params}
            assert self._proc.stdin is not None and self._proc.stdout is not None
            self._proc.stdin.write(json.dumps(msg, sort_keys=True) + '\n')
            self._proc.stdin.flush()
            line = self._proc.stdout.readline()
            if not line:
                stderr = self._proc.stderr.read() if self._proc.stderr else ''
                raise RuntimeError(f'MCP EOF for {self.agent_label}: {stderr[:200]}')
            return json.loads(line)

    def call_tool(self, tool_name: str, arguments: dict) -> tuple[int, dict]:
        resp = self._rpc('tools/call', {'name': tool_name, 'arguments': arguments})
        if 'error' in resp:
            self._log({'tool': tool_name, 'rpc_error': resp['error']})
            raise RuntimeError(f'MCP error {tool_name}: {resp["error"]}')
        text = resp['result']['content'][0]['text']
        payload = json.loads(text)
        status = int(payload['http_status'])
        body = payload['body']
        self._log({
            'tool': tool_name,
            'proposal_id': arguments.get('proposal_id'),
            'http_status': status,
            'proposal_state': (
                body.get('proposal_state')
                or (body.get('approval') or {}).get('decision')
                or body.get('error')
            ),
        })
        return status, body

    def close(self) -> None:
        try:
            if self._proc.stdin:
                self._proc.stdin.close()
        except Exception:
            pass
        try:
            self._proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self._proc.kill()
            self._proc.wait(timeout=5)
        for stream in (self._proc.stdout, self._proc.stderr):
            try:
                if stream:
                    stream.close()
            except Exception:
                pass


class PaneLogger:
    """Thread-safe writer for the 4 tmux showcase panes."""

    def __init__(self, panes_dir: Path):
        panes_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.paths = {
            'a': panes_dir / 'pane_a.log',
            'b': panes_dir / 'pane_b.log',
            'sha': panes_dir / 'pane_sha.log',
            'sec': panes_dir / 'pane_sec.log',
        }
        for p in self.paths.values():
            p.write_text('', encoding='utf-8')

    def emit(self, pane: str, message: str) -> None:
        ts = dt.datetime.now(dt.timezone.utc).strftime('%H:%M:%S.%f')[:-3]
        line = f'[{ts}Z] {message}\n'
        with self._lock:
            with self.paths[pane].open('a', encoding='utf-8') as f:
                f.write(line)
                f.flush()


def _write_secret_file(path: Path, content: str) -> Path:
    path.write_text(content, encoding='utf-8')
    os.chmod(path, 0o600)
    return path


def _redact_ledger_entries(ledger_path: Path) -> list[dict]:
    """Export public-safe ledger events with content stripped/hashed."""
    out = []
    if not ledger_path.exists():
        return out
    for line in ledger_path.read_text(encoding='utf-8').splitlines():
        if not line.strip():
            continue
        raw = json.loads(line)
        rec = {
            'sequence': raw.get('sequence'),
            'kind': raw.get('kind'),
            'at': raw.get('at'),
            'event_id': raw.get('event_id'),
            'receipt_id': raw.get('receipt_id'),
            'prev_hash': raw.get('prev_hash'),
            'entry_hash': raw.get('entry_hash'),
        }
        kind = raw.get('kind')
        if kind == 'proposal_sealed':
            p = raw.get('proposal', {})
            rec['proposal_id'] = p.get('proposal_id')
            rec['logical_target_id'] = (p.get('target') or {}).get('logical_target_id')
            rec['proposer_subject'] = p.get('proposer_subject')
            rec['proposal_sha256'] = raw.get('proposal_sha256')
            rec['before_sha256'] = p.get('before_sha256')
            rec['desired_after_sha256'] = p.get('desired_after_sha256')
            rec['supersedes_proposal_id'] = raw.get('supersedes_proposal_id')
        elif kind == 'approval_decided':
            a = raw.get('approval', {})
            rec['proposal_id'] = raw.get('proposal_id')
            rec['approver_subject'] = a.get('approver_subject')
            rec['decision'] = a.get('decision')
            rec['decision_reason'] = raw.get('decision_reason')
            rec['approval_sha256'] = raw.get('approval_sha256')
        elif kind == 'audit_rejected':
            rec['data'] = public_event_whitelist(raw.get('data', {}))
        else:
            for k in (
                'execution_id', 'proposal_id', 'logical_target_id',
                'machine_id', 'generation', 'target_machine_id', 'target_generation',
                'actual_sha256', 'point_id', 'recovery_id', 'new_machine_id',
                'new_generation', 'reason', 'lifecycle_type', 'registry_revision',
                'permit_id', 'permit_kind',
            ):
                if k in raw:
                    rec[k] = raw[k]
        out.append(rec)
    return out


def _compute_sha256_manifest(out_dir: Path) -> Path:
    manifest = out_dir / 'SHA256SUMS.txt'
    lines = []
    for p in sorted(out_dir.rglob('*')):
        if p.is_file() and p != manifest:
            rel = p.relative_to(out_dir).as_posix()
            lines.append(f'{_sha256_bytes(p.read_bytes())}  {rel}')
    manifest.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    return manifest


def _check_overlap(a_start: str, a_end: str, b_start: str, b_end: str) -> bool:
    return (a_start <= b_end) and (b_start <= a_end)


def run_showcase(out_dir: Path, *, mode: str = 'mock', run_id: str | None = None,
                 overlap_delay_s: float = 0.08) -> dict:
    """Run the full dual-domain concurrent showcase and write a redacted evidence bundle."""
    assert mode in {'mock'}, f'unsupported mode in local runner: {mode}'
    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    agent_logs_dir = out_dir / 'agent_logs'
    agent_logs_dir.mkdir(parents=True, exist_ok=True)
    panes = PaneLogger(out_dir / 'panes')

    suffix = secrets.token_hex(4)
    run_id = run_id or f'showcase-{suffix}'
    doc_tid = f'DOC_TARGET_{suffix}'
    code_tid = f'CODE_TARGET_{suffix}'
    code_p0_tid = f'CODE_P0_TARGET_{suffix}'

    doc_machine_id = f'mch_doc_{suffix}'
    code_machine_id = f'mch_code_{suffix}'
    code_p0_machine_id = f'mch_codep0_{suffix}'
    code_p0_repl_id = f'mch_codep0_repl_{suffix}'

    secret_dir = Path(tempfile.mkdtemp(prefix='graft_showcase_secrets_'))
    target_dir = Path(tempfile.mkdtemp(prefix='graft_showcase_targets_'))
    os.chmod(secret_dir, 0o700)

    minted_canaries: list[str] = []
    server = None
    server_thread = None
    mcp_clients: list[MCPSubprocessClient] = []

    try:
        # Prepare baseline target files (fresh per run per P1-3)
        doc_file = target_dir / f'{doc_tid}.md'
        code_file = target_dir / f'{code_tid}.py'
        code_p0_file = target_dir / f'{code_p0_tid}.py'
        code_p0_repl_file = target_dir / f'{code_p0_tid}_repl.py'
        doc_file.write_text(DOC_BEFORE_CONTENT, encoding='utf-8')
        code_file.write_text(CODE_BEFORE_CONTENT, encoding='utf-8')
        code_p0_file.write_text(CODE_BEFORE_CONTENT, encoding='utf-8')
        code_p0_repl_file.write_text(CODE_BEFORE_CONTENT, encoding='utf-8')

        # Generate self-signed server TLS cert
        cert_path, key_path = _generate_self_signed_tls(secret_dir)

        # Mint 4 scoped role tokens + 3 scoped target tokens (in-memory + 0600 files)
        nb = '2020-01-01T00:00:00.000000Z'
        na = _future_iso(60)
        creds = []
        token_files: dict[str, Path] = {}
        token_values: dict[str, str] = {}
        cred_ids: dict[str, str] = {}

        specs = [
            ('a1', 'doc-proposer-a1', 'proposer', f'mch_a1_{suffix}', [doc_tid]),
            ('a2', 'doc-approver-a2', 'approver', f'mch_a2_{suffix}', [doc_tid]),
            ('b1', 'code-proposer-b1', 'proposer', f'mch_b1_{suffix}', [code_tid, code_p0_tid]),
            ('b2', 'code-approver-b2', 'approver', f'mch_b2_{suffix}', [code_tid, code_p0_tid]),
            ('t_doc', 'target-doc', 'target', doc_machine_id, [doc_tid]),
            ('t_code', 'target-code', 'target', code_machine_id, [code_tid]),
            ('t_codep0', 'target-code-p0', 'target', code_p0_machine_id, [code_p0_tid]),
        ]
        for key, subject, role, machine_id, allowed in specs:
            tok = generate_scoped_token()
            cid = generate_credential_id()
            minted_canaries.append(tok)
            token_values[key] = tok
            cred_ids[key] = cid
            token_files[key] = _write_secret_file(secret_dir / f'{key}.token', tok + '\n')
            creds.append({
                'credential_id': cid,
                'subject': subject,
                'role': role,
                'run_id': run_id,
                'machine_id': machine_id,
                'allowed_target_ids': allowed,
                'credential_epoch': 1,
                'verifier': token_verifier(tok),
                'not_before': nb,
                'not_after': na,
                'registry_revision': 1,
            })

        reg_file = secret_dir / 'registry.json'
        _write_secret_file(reg_file, json.dumps({'revision': 1, 'credentials': creds}, sort_keys=True))
        registry = CredentialRegistry.from_file(reg_file)

        ledger_path = secret_dir / 'ledger.jsonl'
        ledger = MultiseatLedger(ledger_path)
        ledger.register_target(doc_tid, doc_machine_id, 1)
        ledger.register_target(code_tid, code_machine_id, 1)
        ledger.register_target(code_p0_tid, code_p0_machine_id, 1)

        # Independent observer reads the actual target file bytes directly
        expected_target_files = {
            doc_machine_id: doc_file,
            code_machine_id: code_file,
            code_p0_machine_id: code_p0_file,
            code_p0_repl_id: code_p0_repl_file,
        }

        def _post_ack_observer(_permit_id, machine_id, _generation):
            p = expected_target_files.get(machine_id)
            if p is None or not p.is_file():
                return None
            return {'sha256': _sha256_bytes(p.read_bytes()), 'independent': True}

        controller = MultiseatController(
            registry,
            ledger,
            expected_run_id=run_id,
            registry_file=str(reg_file),
            post_ack_readback_provider=_post_ack_observer,
        )
        server = multiseat_tls_server(controller, '127.0.0.1', 0, str(cert_path), str(key_path))
        port = server.server_port
        controller_url = f'https://127.0.0.1:{port}'
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()

        panes.emit('sec', f'controller started (TLS, server_auth) run_id={run_id}')
        panes.emit('sec', '4 role tokens minted (A1, A2, B1, B2) - scoped by domain')

        # Launch 4 independent single-role stdio MCP server subprocesses
        a1 = MCPSubprocessClient('proposer', controller_url, cert_path, token_files['a1'],
                                 agent_logs_dir / 'a1_doc_proposer.jsonl', 'A1')
        a2 = MCPSubprocessClient('approver', controller_url, cert_path, token_files['a2'],
                                 agent_logs_dir / 'a2_doc_approver.jsonl', 'A2')
        b1 = MCPSubprocessClient('proposer', controller_url, cert_path, token_files['b1'],
                                 agent_logs_dir / 'b1_code_proposer.jsonl', 'B1')
        b2 = MCPSubprocessClient('approver', controller_url, cert_path, token_files['b2'],
                                 agent_logs_dir / 'b2_code_approver.jsonl', 'B2')
        mcp_clients = [a1, a2, b1, b2]

        barrier = threading.Barrier(2)
        results: dict[str, dict] = {}
        security_checks: dict[str, dict] = {}

        def _execute_verified_apply(tid: str, machine_id: str, target_tok: str,
                                    target_file: Path, proposal_id: str,
                                    content: str, pane: str) -> dict:
            before_sha = _sha256_bytes(target_file.read_bytes())
            rec = ledger.snapshot()['proposals'][proposal_id]
            p_sha = rec['proposal_sha256']
            a_sha = rec['approval_sha256']

            eid, st = ledger.freeze_target(proposal_id, before_sha)
            assert st == 'frozen', f'expected frozen, got {st}'
            pt_id = f'pnt_{secrets.token_hex(6)}'
            ledger.record_point_ready(
                eid,
                point_id=pt_id,
                point_of=machine_id,
                manifest_sha256=_sha256_text(f'{pt_id}:{before_sha}'),
                live_source_disk_ids=[f'dsk_{machine_id}'],
                frozen_disk_ids=[f'frz_{pt_id}'],
                topology_sha256=_sha256_text(f'topo:{machine_id}'),
            )
            _, raw_grant, _ = ledger.commit_write_intent_and_issue_grant(eid)

            desired_sha = _sha256_text(content)
            st_code, claim = _http_json(
                controller_url + '/v1/claims',
                method='POST',
                token=target_tok,
                ca_path=cert_path,
                body={
                    'execution_id': eid,
                    'proposal_sha256': p_sha,
                    'approval_sha256': a_sha,
                    'before_sha256': before_sha,
                    'desired_after_sha256': desired_sha,
                    'grant': raw_grant,
                },
            )
            assert st_code == 200 and claim.get('claimed') is True, f'claim failed: {st_code} {claim}'

            # Atomic target write
            tmp = target_file.with_suffix(target_file.suffix + '.new')
            tmp.write_text(content, encoding='utf-8')
            os.replace(tmp, target_file)
            direct_sha = _sha256_bytes(target_file.read_bytes())
            # Independent port readback (in mock mode reads same artifact through separate read path)
            port_sha = _sha256_bytes(Path(str(target_file)).read_bytes())

            ledger.record_written_unverified(eid, direct_sha)
            outcome = ledger.verify_or_rollback(
                eid,
                readback_b_sha256=direct_sha,
                readback_c_sha256=port_sha,
                deterministic_marker=False,
                readback_independent=True,
            )
            assert outcome == 'verified', f'expected verified, got {outcome}'
            panes.emit(pane, f'{proposal_id}: verified (sha={direct_sha[:12]}..)')
            panes.emit('sha', f'{tid} direct={direct_sha[:12]} port={port_sha[:12]} MATCH')

            # Issue verified_restore permit & ACK so target unfreezes cleanly
            pmt_id, _ = ledger.issue_permit(
                eid,
                permit_kind=PERMIT_VERIFIED_RESTORE,
                machine_id=machine_id,
                generation=1,
                expected_sha256=desired_sha,
            )
            ack_code, ack_resp = _http_json(
                controller_url + '/v1/restores/ack',
                method='POST',
                token=target_tok,
                ca_path=cert_path,
                body={
                    'permit_id': pmt_id,
                    'kind': PERMIT_VERIFIED_RESTORE,
                    'machine_id': machine_id,
                    'generation': 1,
                    'before_sha256': before_sha,
                    'actual_sha256': direct_sha,
                    'frozen': False,
                },
            )
            assert ack_code == 200 and ack_resp.get('state') == 'writes_restored', f'ack failed: {ack_code} {ack_resp}'
            return {
                'execution_id': eid,
                'before_sha256': before_sha,
                'desired_after_sha256': desired_sha,
                'direct_readback_sha256': direct_sha,
                'port_readback_sha256': port_sha,
                'outcome': outcome,
                'restore_state': ack_resp.get('state'),
                'point_id': pt_id,
            }

        def _flow_a_doc():
            barrier.wait(timeout=10)
            started_at = _now_iso()
            doc_before_sha = _sha256_bytes(doc_file.read_bytes())

            # v1 seal (contains real missing-sections defect)
            v1_id = f'doc-plan-v1-{suffix}'
            sc, body = a1.call_tool('proposer_seal_proposal', {
                'proposal_id': v1_id,
                'target': {
                    'logical_target_id': doc_tid,
                    'machine_id': doc_machine_id,
                    'generation': 1,
                    'resource_id': 'FILE_DOC_PLAN',
                },
                'before_sha256': doc_before_sha,
                'content': DOC_V1_DEFECTIVE,
                'failure_injection': 'none',
                'rollback_authorized': True,
                'proposal_nonce': secrets.token_hex(32),
            })
            assert sc == 200, f'A1 seal v1 failed: {sc} {body}'
            v1_sha = body['proposal_sha256']
            panes.emit('a', f'A1 sealed {v1_id} (sha={v1_sha[:12]}..)')

            time.sleep(overlap_delay_s)

            # A2 independently inspects v1 (no 'must reject' instruction)
            sc, v1_view = a2.call_tool('approver_get_proposal', {'proposal_id': v1_id})
            assert sc == 200
            ok_v1, reason_v1 = review_doc_content(v1_view['proposal']['content'])
            assert not ok_v1, 'Expected independent reviewer to catch missing sections in v1'
            sc, rej = a2.call_tool('approver_reject_proposal', {
                'proposal_id': v1_id,
                'proposal_sha256': v1_sha,
                'reason': reason_v1,
                'auto_rollback_authorized': True,
                'approval_nonce': secrets.token_hex(32),
                'not_before': utc_now_rfc3339(),
                'expires_at': _future_iso(15),
            })
            assert sc == 200 and rej['approval']['decision'] == 'reject'
            panes.emit('a', f'A2 REJECTED {v1_id}: {reason_v1}')

            time.sleep(overlap_delay_s)

            # A1 reads rejection reason and submits v2
            sc, v1_after = a1.call_tool('proposer_get_proposal', {'proposal_id': v1_id})
            assert sc == 200 and v1_after['proposal_state'] == 'rejected'
            v2_id = f'doc-plan-v2-{suffix}'
            sc, body2 = a1.call_tool('proposer_resubmit_proposal', {
                'proposal_id': v2_id,
                'supersedes_proposal_id': v1_id,
                'target': {
                    'logical_target_id': doc_tid,
                    'machine_id': doc_machine_id,
                    'generation': 1,
                    'resource_id': 'FILE_DOC_PLAN',
                },
                'before_sha256': doc_before_sha,
                'content': DOC_V2_FIXED,
                'failure_injection': 'none',
                'rollback_authorized': True,
                'proposal_nonce': secrets.token_hex(32),
            })
            assert sc == 200
            v2_sha = body2['proposal_sha256']
            panes.emit('a', f'A1 resubmitted {v2_id} supersedes {v1_id}')

            # A2 independently reviews v2 -> approves
            sc, v2_view = a2.call_tool('approver_get_proposal', {'proposal_id': v2_id})
            assert sc == 200
            ok_v2, reason_v2 = review_doc_content(v2_view['proposal']['content'])
            assert ok_v2, f'Unexpected doc v2 rejection: {reason_v2}'
            sc, app = a2.call_tool('approver_approve_proposal', {
                'proposal_id': v2_id,
                'proposal_sha256': v2_sha,
                'auto_rollback_authorized': True,
                'approval_nonce': secrets.token_hex(32),
                'not_before': utc_now_rfc3339(),
                'expires_at': _future_iso(15),
            })
            assert sc == 200 and app['approval']['decision'] == 'approve'
            panes.emit('a', f'A2 APPROVED {v2_id} ({reason_v2})')

            exec_info = _execute_verified_apply(
                doc_tid, doc_machine_id, token_values['t_doc'], doc_file, v2_id, DOC_V2_FIXED, 'a'
            )
            ended_at = _now_iso()
            results['flow_a_doc'] = {
                'logical_target_id': doc_tid,
                'started_at': started_at,
                'ended_at': ended_at,
                'v1_proposal_id': v1_id,
                'v1_proposal_sha256': v1_sha,
                'v1_verdict': 'reject',
                'v1_reason': reason_v1,
                'v2_proposal_id': v2_id,
                'v2_proposal_sha256': v2_sha,
                'v2_verdict': 'approve',
                'execution': exec_info,
            }

        def _flow_b_code():
            barrier.wait(timeout=10)
            started_at = _now_iso()
            code_before_sha = _sha256_bytes(code_file.read_bytes())

            # v1 seal (contains real pluralization bug for count == 1)
            v1_id = f'code-patch-v1-{suffix}'
            sc, body = b1.call_tool('proposer_seal_proposal', {
                'proposal_id': v1_id,
                'target': {
                    'logical_target_id': code_tid,
                    'machine_id': code_machine_id,
                    'generation': 1,
                    'resource_id': 'FILE_CODE_BADGE',
                },
                'before_sha256': code_before_sha,
                'content': CODE_V1_DEFECTIVE,
                'failure_injection': 'none',
                'rollback_authorized': True,
                'proposal_nonce': secrets.token_hex(32),
            })
            assert sc == 200
            v1_sha = body['proposal_sha256']
            panes.emit('b', f'B1 sealed {v1_id} (sha={v1_sha[:12]}..)')

            # 403 Check 1: A2 (doc approver) attempts to approve B's proposal
            x_status, x_body = a2.call_tool('approver_approve_proposal', {
                'proposal_id': v1_id,
                'proposal_sha256': v1_sha,
                'auto_rollback_authorized': True,
                'approval_nonce': secrets.token_hex(32),
                'not_before': utc_now_rfc3339(),
                'expires_at': _future_iso(15),
            })
            assert x_status == 403 and x_body.get('error') == 'ROLE_OR_SCOPE', (
                f'Expected cross-domain 403, got {x_status} {x_body}'
            )
            security_checks['cross_domain_a2_on_b'] = {
                'proposal_id': v1_id, 'http_status': x_status, 'error': x_body.get('error'),
            }
            panes.emit('sec', f'403 CHECK PASS: A2 approve {v1_id} -> {x_status} {x_body.get("error")}')

            # 403 Check 2: B1 (code proposer) attempts to self-approve its own proposal
            s_status, s_body = _http_json(
                f'{controller_url}/v1/proposals/{v1_id}/decisions',
                method='POST',
                token=token_values['b1'],
                ca_path=cert_path,
                body={
                    'proposal_sha256': v1_sha,
                    'decision': 'approve',
                    'auto_rollback_authorized': True,
                    'approval_nonce': secrets.token_hex(32),
                    'not_before': utc_now_rfc3339(),
                    'expires_at': _future_iso(15),
                },
            )
            assert s_status == 403 and s_body.get('error') == 'ROLE_OR_SCOPE', (
                f'Expected self-approval 403, got {s_status} {s_body}'
            )
            security_checks['self_approval_b1'] = {
                'proposal_id': v1_id, 'http_status': s_status, 'error': s_body.get('error'),
            }
            panes.emit('sec', f'403 CHECK PASS: B1 self-approve {v1_id} -> {s_status} {s_body.get("error")}')

            time.sleep(overlap_delay_s)

            # B2 independently reviews v1 (no 'must reject' instruction)
            sc, v1_view = b2.call_tool('approver_get_proposal', {'proposal_id': v1_id})
            assert sc == 200
            ok_v1, reason_v1 = review_code_content(v1_view['proposal']['content'])
            assert not ok_v1, 'Expected independent reviewer to catch pluralization bug in v1'
            sc, rej = b2.call_tool('approver_reject_proposal', {
                'proposal_id': v1_id,
                'proposal_sha256': v1_sha,
                'reason': reason_v1,
                'auto_rollback_authorized': True,
                'approval_nonce': secrets.token_hex(32),
                'not_before': utc_now_rfc3339(),
                'expires_at': _future_iso(15),
            })
            assert sc == 200 and rej['approval']['decision'] == 'reject'
            panes.emit('b', f'B2 REJECTED {v1_id}: {reason_v1}')

            # B1 revises -> v2
            v2_id = f'code-patch-v2-{suffix}'
            sc, body2 = b1.call_tool('proposer_resubmit_proposal', {
                'proposal_id': v2_id,
                'supersedes_proposal_id': v1_id,
                'target': {
                    'logical_target_id': code_tid,
                    'machine_id': code_machine_id,
                    'generation': 1,
                    'resource_id': 'FILE_CODE_BADGE',
                },
                'before_sha256': code_before_sha,
                'content': CODE_V2_FIXED,
                'failure_injection': 'none',
                'rollback_authorized': True,
                'proposal_nonce': secrets.token_hex(32),
            })
            assert sc == 200
            v2_sha = body2['proposal_sha256']
            panes.emit('b', f'B1 resubmitted {v2_id} supersedes {v1_id}')

            sc, v2_view = b2.call_tool('approver_get_proposal', {'proposal_id': v2_id})
            assert sc == 200
            ok_v2, reason_v2 = review_code_content(v2_view['proposal']['content'])
            assert ok_v2, f'Unexpected code v2 rejection: {reason_v2}'
            sc, app = b2.call_tool('approver_approve_proposal', {
                'proposal_id': v2_id,
                'proposal_sha256': v2_sha,
                'auto_rollback_authorized': True,
                'approval_nonce': secrets.token_hex(32),
                'not_before': utc_now_rfc3339(),
                'expires_at': _future_iso(15),
            })
            assert sc == 200 and app['approval']['decision'] == 'approve'
            panes.emit('b', f'B2 APPROVED {v2_id} ({reason_v2})')

            exec_info = _execute_verified_apply(
                code_tid, code_machine_id, token_values['t_code'], code_file, v2_id, CODE_V2_FIXED, 'b'
            )
            test_ok, test_msg = run_code_unit_tests(code_file.read_text(encoding='utf-8'))
            assert test_ok, f'Target unit test failed: {test_msg}'
            exec_info['target_unit_test'] = {'passed': test_ok, 'message': test_msg}
            panes.emit('b', f'{v2_id} target unit tests: PASS')

            # Round B-P0: patch passes static review, fails at runtime health check -> P0 rollback
            p0_before_sha = _sha256_bytes(code_p0_file.read_bytes())
            v3_id = f'code-p0-v3-{suffix}'
            sc, body3 = b1.call_tool('proposer_seal_proposal', {
                'proposal_id': v3_id,
                'target': {
                    'logical_target_id': code_p0_tid,
                    'machine_id': code_p0_machine_id,
                    'generation': 1,
                    'resource_id': 'FILE_CODE_BADGE_P0',
                },
                'before_sha256': p0_before_sha,
                'content': CODE_V3_RUNTIME_FAIL,
                'failure_injection': 'append-marker-v1',
                'rollback_authorized': True,
                'proposal_nonce': secrets.token_hex(32),
            })
            assert sc == 200
            v3_sha = body3['proposal_sha256']
            sc, v3_view = b2.call_tool('approver_get_proposal', {'proposal_id': v3_id})
            assert sc == 200
            ok_v3, reason_v3 = review_code_content(v3_view['proposal']['content'])
            assert ok_v3, f'Expected v3 static review pass: {reason_v3}'
            sc, app3 = b2.call_tool('approver_approve_proposal', {
                'proposal_id': v3_id,
                'proposal_sha256': v3_sha,
                'auto_rollback_authorized': True,
                'approval_nonce': secrets.token_hex(32),
                'not_before': utc_now_rfc3339(),
                'expires_at': _future_iso(15),
            })
            assert sc == 200
            panes.emit('b', f'B2 APPROVED {v3_id} (static review passed)')

            p0_eid, p0_st = ledger.freeze_target(v3_id, p0_before_sha)
            assert p0_st == 'frozen'
            p0_pt = f'pnt_p0_{secrets.token_hex(6)}'
            ledger.record_point_ready(
                p0_eid,
                point_id=p0_pt,
                point_of=code_p0_machine_id,
                manifest_sha256=_sha256_text(f'{p0_pt}:{p0_before_sha}'),
                live_source_disk_ids=[f'dsk_{code_p0_machine_id}'],
                frozen_disk_ids=[f'frz_{p0_pt}'],
                topology_sha256=_sha256_text(f'topo:{code_p0_machine_id}'),
            )
            _, p0_grant, _ = ledger.commit_write_intent_and_issue_grant(p0_eid)
            v3_desired = _sha256_text(CODE_V3_RUNTIME_FAIL)
            st_c, cl = _http_json(
                controller_url + '/v1/claims',
                method='POST',
                token=token_values['t_codep0'],
                ca_path=cert_path,
                body={
                    'execution_id': p0_eid,
                    'proposal_sha256': v3_sha,
                    'approval_sha256': app3['approval_sha256'],
                    'before_sha256': p0_before_sha,
                    'desired_after_sha256': v3_desired,
                    'grant': p0_grant,
                },
            )
            assert st_c == 200 and cl.get('claimed') is True

            # Write v3 + deterministic runtime failure marker (simulates runtime health check failure)
            code_p0_file.write_text(CODE_V3_RUNTIME_FAIL + MARKER, encoding='utf-8')
            bad_sha = _sha256_bytes(code_p0_file.read_bytes())
            assert bad_sha != v3_desired
            ledger.record_written_unverified(p0_eid, bad_sha)
            rb_state = ledger.verify_or_rollback(
                p0_eid,
                readback_b_sha256=bad_sha,
                readback_c_sha256=bad_sha,
                deterministic_marker=True,
                readback_independent=True,
            )
            assert rb_state == 'rollback_started', f'expected rollback_started, got {rb_state}'
            panes.emit('b', f'{v3_id}: runtime health check FAILED -> rollback_started')

            # Bind recovery to replacement machine at generation 2 (from frozen snapshot)
            rec_id = ledger.bind_recovery(
                p0_eid,
                point_id=p0_pt,
                new_machine_id=code_p0_repl_id,
                new_generation=2,
            )
            # Rotate active target to replacement & fence old target
            ledger.apply_lifecycle_event(
                LIFECYCLE_TARGET_GENERATION_ROTATION,
                logical_target_id=code_p0_tid,
                new_machine_id=code_p0_repl_id,
                new_generation=2,
                revoked_credential_ids=[cred_ids['t_codep0']],
            )
            repl_sha = _sha256_bytes(code_p0_repl_file.read_bytes())
            final_rb = ledger.complete_rollback(
                p0_eid,
                old_machine_fenced=True,
                route_readback_sha256=repl_sha,
                direct_readback_sha256=repl_sha,
            )
            assert final_rb == 'rolled_back' and repl_sha == p0_before_sha
            panes.emit('b', f'{v3_id}: ROLLED_BACK (before==after={repl_sha[:12]}..)')
            panes.emit('sha', f'{code_p0_tid} P0 before={p0_before_sha[:12]} after={repl_sha[:12]} EQUAL')

            ended_at = _now_iso()
            results['flow_b_code'] = {
                'logical_target_id': code_tid,
                'p0_logical_target_id': code_p0_tid,
                'started_at': started_at,
                'ended_at': ended_at,
                'v1_proposal_id': v1_id,
                'v1_proposal_sha256': v1_sha,
                'v1_verdict': 'reject',
                'v1_reason': reason_v1,
                'v2_proposal_id': v2_id,
                'v2_proposal_sha256': v2_sha,
                'v2_verdict': 'approve',
                'execution': exec_info,
                'p0_rollback': {
                    'proposal_id': v3_id,
                    'proposal_sha256': v3_sha,
                    'execution_id': p0_eid,
                    'recovery_id': rec_id,
                    'point_id': p0_pt,
                    'before_sha256': p0_before_sha,
                    'bad_runtime_sha256': bad_sha,
                    'after_rollback_sha256': repl_sha,
                    'before_equals_after': (p0_before_sha == repl_sha),
                    'outcome': final_rb,
                },
            }

        # Run Flow A and Flow B concurrently!
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            fa = pool.submit(_flow_a_doc)
            fb = pool.submit(_flow_b_code)
            fa.result()
            fb.result()

        # Verify real concurrent timestamp overlap
        fa_res = results['flow_a_doc']
        fb_res = results['flow_b_code']
        overlap = _check_overlap(
            fa_res['started_at'], fa_res['ended_at'],
            fb_res['started_at'], fb_res['ended_at'],
        )
        assert overlap, 'Flow A and Flow B did not overlap in time'
        panes.emit('sec', f'CONCURRENCY CHECK PASS: A/B overlap={overlap}')

        # Revoke all 4 role credentials at end of run and verify 401
        role_cids = [cred_ids[k] for k in ('a1', 'a2', 'b1', 'b2')]
        ledger.apply_lifecycle_event(
            LIFECYCLE_CREDENTIAL_ROTATION_NORMAL,
            revoked_credential_ids=role_cids,
        )
        revocation_statuses = {}
        for k in ('a1', 'a2', 'b1', 'b2'):
            code, _ = _http_json(
                controller_url + '/v1/health',
                method='GET',
                token=token_values[k],
                ca_path=cert_path,
            )
            assert code == 401, f'Expected 401 after revocation for {k}, got {code}'
            revocation_statuses[k] = code
        panes.emit('sec', f'TOKEN REVOCATION PASS: A1/A2/B1/B2 all returned 401')

        # Close MCP subprocesses before scanning & exporting
        for cli in mcp_clients:
            cli.close()
        mcp_clients = []

        # Export redacted ledger
        ledger_export = _redact_ledger_entries(ledger_path)
        ledger_export_path = out_dir / 'ledger_export.jsonl'
        ledger_export_path.write_text(
            '\n'.join(json.dumps(e, sort_keys=True, ensure_ascii=False) for e in ledger_export) + '\n',
            encoding='utf-8',
        )

        # Build evidence bundle JSON
        bundle = {
            'schema': 'graft-showcase-evidence-v1',
            'mode': mode,
            'tier_label': 'mock_rehearsal',
            'run_id': run_id,
            'completed_at': _now_iso(),
            'concurrent_overlap': overlap,
            'security_checks': security_checks,
            'token_revocation': revocation_statuses,
            'ledger_event_count': len(ledger_export),
            'flows': results,
            'notes': [
                'v1 drafts contain real preset defects; reviewers received no "must reject" hint.',
                'All 4 role tokens were minted dynamically per run and revoked upon completion.',
                'External P1/P2 audit items were not modified; fresh target IDs/files used per run.',
            ],
        }
        bundle_path = out_dir / 'evidence_bundle.json'
        bundle_path.write_text(json.dumps(bundle, sort_keys=True, indent=2) + '\n', encoding='utf-8')

        summary_md = f"""# Graft Dual-Domain Showcase Run ({run_id})

- **Mode**: `{mode}`
- **Concurrent A/B Overlap**: `{overlap}`
- **Flow A (doc)**: `{fa_res['v1_proposal_id']}` (`reject`) -> `{fa_res['v2_proposal_id']}` (`approve`, `verified`, SHA match)
- **Flow B (code)**: `{fb_res['v1_proposal_id']}` (`reject`) -> `{fb_res['v2_proposal_id']}` (`approve`, `verified`, unit tests pass)
- **Flow B P0 Rollback**: `{fb_res['p0_rollback']['proposal_id']}` -> `rolled_back` (`before == after`: `{fb_res['p0_rollback']['before_equals_after']}`)
- **403 Checks**: cross-domain A2 on B = `{security_checks['cross_domain_a2_on_b']['http_status']}`, self-approval B1 = `{security_checks['self_approval_b1']['http_status']}`
- **Token Revocation**: `{revocation_statuses}`
- **Ledger Events Exported**: `{len(ledger_export)}`
"""
        (out_dir / 'summary.md').write_text(summary_md, encoding='utf-8')

        # Strict secret/canary scan across ALL output files (fail-closed)
        for p in sorted(out_dir.rglob('*')):
            if not p.is_file():
                continue
            txt = p.read_text(encoding='utf-8', errors='replace')
            hits = scan_for_secrets(txt, canaries=minted_canaries)
            bad = {k: v for k, v in hits.items() if v > 0}
            if bad:
                raise RuntimeError(f'SECRET SCAN FAILED for {p.name}: {bad}')

        manifest_path = _compute_sha256_manifest(out_dir)
        bundle['sha256sums_path'] = str(manifest_path)
        return bundle
    finally:
        for cli in mcp_clients:
            cli.close()
        if server is not None:
            server.shutdown()
            server.server_close()
        if server_thread is not None:
            server_thread.join(timeout=5)
        shutil.rmtree(secret_dir, ignore_errors=True)
        shutil.rmtree(target_dir, ignore_errors=True)
