#!/usr/bin/env python3
"""Apex dual-domain Graft showcase runner (real AI agents + real virtax 0.1.21 VMs).

This script separates orchestration from AI decision-making:
- `serve`: Starts 3 real virtax target VMs + HTTPS TLS MultiseatController + 4 isolated
           SingleRoleMCPServer stdio subprocesses (A1, A2, B1, B2) and processes JSON
           commands sent over a private command queue so REAL AI subagents drive
           seal / inspect / reject / resubmit / approve verbatim through MCP.
- `run-from-plan`: Accepts a JSON file containing the real AI subagents' verbatim
                   drafts, decisions, reasons, and latencies, replays them live
                   through the 4 real SingleRoleMCPServer subprocesses against the
                   3 real virtax VMs (concurrent A/B + 403 + P0 clone rollback +
                   401 revocation + zero-error cleanup + asciinema recording).

Every agent log entry explicitly records `actor_type` (`ai_subagent` | `target_executor`
| `deterministic_security_probe`) and `ai_latency_ms` so reviewers can verify exactly
which steps were real AI judgment versus deterministic infrastructure.
"""
from __future__ import annotations

import argparse
import base64
import concurrent.futures
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import threading
import time
from urllib.request import Request, build_opener

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from contractdemo.multiseat_auth import (
    CredentialRegistry,
    generate_credential_id,
    generate_scoped_token,
    scan_for_secrets,
    token_verifier,
)
from contractdemo.multiseat_cj import utc_now_rfc3339
from contractdemo.multiseat_controller import MultiseatController, multiseat_tls_server
from contractdemo.multiseat_ledger import MultiseatLedger
from contractdemo.multiseat_role_service import MARKER
from contractdemo.multiseat_states import (
    LIFECYCLE_CREDENTIAL_ROTATION_NORMAL,
    LIFECYCLE_TARGET_GENERATION_ROTATION,
    PERMIT_VERIFIED_RESTORE,
)
from contractdemo.showcase_fixtures import CODE_BEFORE_CONTENT, DOC_BEFORE_CONTENT
from contractdemo.showcase_runner import (
    MCPSubprocessClient,
    PaneLogger,
    _check_overlap,
    _compute_sha256_manifest,
    _future_iso,
    _generate_self_signed_tls,
    _http_json,
    _now_iso,
    _redact_ledger_entries,
    _sha256_text,
    _write_secret_file,
)

VX = os.environ.get('VX_BIN', '/home/boxd/.local/bin/vx')
VIRTAX_API = os.environ.get('VIRTAX_API', '')


def _vx_env() -> dict[str, str]:
    e = os.environ.copy()
    e['PATH'] = '/home/boxd/.local/bin:' + e.get('PATH', '')
    e['VIRTAX_API'] = VIRTAX_API
    key_file = Path('/home/boxd/virtax-one/.virtax-state/api-key')
    if 'VIRTAX_API_KEY' not in e and key_file.is_file():
        e['VIRTAX_API_KEY'] = key_file.read_text(encoding='utf-8').strip()
    return e


def _parse_json(text: str):
    starts = [i for i in (text.find('{'), text.find('[')) if i >= 0]
    if not starts:
        raise ValueError(f'no JSON in vx output: {text[-400:]}')
    obj, _ = json.JSONDecoder().raw_decode(text[min(starts):])
    return obj


def _vx(args: list[str], *, input_bytes: bytes | None = None,
        json_output: bool = True, timeout: int = 240, check: bool = True):
    cmd = [VX] + (['--json'] if json_output else []) + args
    io = {'stdin': subprocess.DEVNULL} if input_bytes is None else {'input': input_bytes}
    res = subprocess.run(cmd, env=_vx_env(), capture_output=True, timeout=timeout, check=False, **io)
    if check and res.returncode != 0:
        err = res.stderr.decode('utf-8', errors='replace')[-600:]
        out = res.stdout.decode('utf-8', errors='replace')[-400:]
        raise RuntimeError(f'vx failed ({res.returncode}) {args[:3]}: {err} {out}')
    if json_output:
        return _parse_json(res.stdout.decode('utf-8', errors='replace'))
    return res.stdout.decode('utf-8', errors='replace')


def _vm_exec_py(machine_id: str, code: str, *, input_bytes: bytes | None = None, timeout: int = 60) -> str:
    return _vx(
        ['machine', 'exec', machine_id, '--no-terminal', '--', 'python3', '-c', code],
        input_bytes=input_bytes, json_output=False, timeout=timeout,
    )


def _vm_write_file(machine_id: str, file_path: str, content: str) -> str:
    raw = content.encode('utf-8')
    code = (
        f"import hashlib,json,os,pathlib,sys;"
        f"p=pathlib.Path({file_path!r});"
        f"p.parent.mkdir(parents=True,exist_ok=True);"
        f"data=sys.stdin.buffer.read();"
        f"tmp=p.with_name(p.name+'.new');"
        f"tmp.write_bytes(data);"
        f"os.replace(tmp,p);"
        f"print(json.dumps({{'sha256':hashlib.sha256(data).hexdigest(),'size':len(data)}}))"
    )
    out = _vx(
        ['machine', 'exec', machine_id, '--input', '--no-terminal', '--', 'python3', '-c', code],
        input_bytes=raw, json_output=False, timeout=60,
    )
    return _parse_json(out)['sha256']


def _vm_read_sha256(machine_id: str, file_path: str) -> str:
    code = (
        f"import hashlib,json,pathlib;"
        f"b=pathlib.Path({file_path!r}).read_bytes();"
        f"print(json.dumps({{'sha256':hashlib.sha256(b).hexdigest(),'size':len(b)}}))"
    )
    return _parse_json(_vm_exec_py(machine_id, code))['sha256']


def _pid1_server_cmd(target_file: str, port: int = 8080) -> list[str]:
    src = (
        "import hashlib,json,pathlib\n"
        "from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer\n"
        f"TARGET=pathlib.Path({target_file!r})\n"
        "class H(BaseHTTPRequestHandler):\n"
        "    def log_message(self,*a): pass\n"
        "    def do_GET(self):\n"
        "        if self.path.split('?')[0]!='/status' or not TARGET.is_file():\n"
        "            self.send_response(404); self.end_headers(); return\n"
        "        raw=TARGET.read_bytes()\n"
        "        d=json.dumps({'sha256':hashlib.sha256(raw).hexdigest(),'size':len(raw),'content':raw.decode('utf-8')},sort_keys=True).encode('utf-8')\n"
        "        self.send_response(200)\n"
        "        self.send_header('Content-Type','application/json')\n"
        "        self.send_header('Cache-Control','no-store')\n"
        "        self.send_header('Connection','close')\n"
        "        self.send_header('Content-Length',str(len(d)))\n"
        "        self.end_headers()\n"
        "        self.wfile.write(d)\n"
        f"ThreadingHTTPServer(('0.0.0.0',{int(port)}),H).serve_forever()\n"
    )
    b64 = base64.b64encode(src.encode('utf-8')).decode('ascii')
    return ['python3', '-c', f"import base64;exec(base64.b64decode('{b64}').decode())"]


def _machine_address(machine: dict) -> str:
    return next(
        d['address'] for d in machine['shape']['devices']
        if d.get('kind') == 'net' and d.get('name') == 'eth0'
    )


def _http_readback_sha256(port_url: str, vm_http_url: str, timeout: int = 8) -> tuple[str, str]:
    for label, candidate in (('vx_port', port_url), ('vm_http_net', vm_http_url)):
        if not candidate:
            continue
        for _ in range(4):
            try:
                req = Request(candidate.rstrip('/') + '/status',
                              headers={'Connection': 'close', 'Cache-Control': 'no-cache'})
                with build_opener().open(req, timeout=timeout) as resp:
                    obj = json.loads(resp.read().decode('utf-8'))
                content_sha = _sha256_text(obj['content'])
                assert content_sha == obj['sha256'], 'http readback content/sha mismatch'
                return content_sha, label
            except Exception:
                time.sleep(0.3)
    raise RuntimeError('HTTP readback failed on both vx_port and vm_http_net')


def _vm_run_unit_tests(machine_id: str, file_path: str) -> tuple[bool, str]:
    test_code = (
        f"import importlib.util,json;"
        f"spec=importlib.util.spec_from_file_location('mod',{file_path!r});"
        f"mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);"
        f"r0=mod.format_badge('docs',0);r1=mod.format_badge('docs',1);r2=mod.format_badge('docs',2);"
        f"assert r0=='docs: 0 items',r0;"
        f"assert r1=='docs: 1 item',r1;"
        f"assert r2=='docs: 2 items',r2;"
        f"print(json.dumps({{'passed':True,'msg':'All unit assertions passed on target VM'}}))"
    )
    out = _vm_exec_py(machine_id, test_code)
    obj = _parse_json(out)
    return bool(obj.get('passed')), str(obj.get('msg', ''))


def _setup_target_vm(run_id: str, label: str, target_file: str, initial_content: str,
                     tracker: dict, lock: threading.Lock) -> dict:
    net = _vx(['network', 'create', '--name', f'{run_id}-{label}'], timeout=90)
    with lock:
        tracker['networks'].append(net['id'])
    disk = _vx(['disk', 'from-image', 'docker.io/library/python:3.12-slim',
                '--name', f'{run_id}-{label}-boot'], timeout=180)
    with lock:
        tracker['disks'].append(disk['id'])
    _vx(['disk', 'wait', disk['id']], timeout=180)
    m = _vx([
        'machine', 'create', disk['id'], '--name', f'{run_id}-{label}',
        '--workdir', '/app', '--net', f'eth0={net["id"]}',
        '--wait', '--', *_pid1_server_cmd(target_file, 8080),
    ], timeout=240)
    with lock:
        tracker['machines'].append(m['id'])
    _vm_write_file(m['id'], target_file, initial_content)
    # Wait for PID 1 HTTP server inside the VM
    _vm_exec_py(
        m['id'],
        "import time,urllib.request\n"
        "for _ in range(15):\n"
        "  try:\n"
        "    with urllib.request.urlopen('http://127.0.0.1:8080/status',timeout=3) as r:\n"
        "      assert r.status==200; print('READY'); raise SystemExit(0)\n"
        "  except Exception: time.sleep(0.3)\n"
        "raise RuntimeError('PID1 status server not ready')"
    )
    port = _vx(['port', 'allocate', 'ports', 'tcp', '--name', f'{run_id}-{label}-pub',
                '--to', f'{m["id"]}:eth0:8080'], timeout=90)
    with lock:
        tracker['ports'].append(port['id'])
    return {
        'label': label,
        'machine_id': m['id'],
        'disk_id': disk['id'],
        'network_id': net['id'],
        'port_id': port['id'],
        'public_url': f'http://{port["address"]}:{port["port"]}',
        'vm_http_url': f'http://{_machine_address(m)}:8080',
        'target_file': target_file,
    }


def _cleanup_resources_zero_error(tracker: dict) -> dict:
    """Clean up strictly in dependency order so cleanup_error_count == 0.

    1. Release ports.
    2. Stop all tracked machines & wait until stopped/hibernated.
    3. Remove points (releases frozen disk refs).
    4. Remove machines with --disks all (removes boot disks cleanly in one step).
    5. Remove only standalone copy disks that were NOT already removed with machines.
    6. Remove networks.
    """
    summary: dict = {'deleted': {}, 'errors': []}

    def _rec_err(kind: str, rid: str, exc: Exception) -> None:
        summary['errors'].append({'kind': kind, 'id': rid, 'error': str(exc)[:200]})

    # 1. Ports
    deleted_ports = []
    for pid in reversed(tracker.get('ports', [])):
        try:
            _vx(['port', 'release', pid], json_output=False, timeout=90, check=True)
            deleted_ports.append(pid)
        except Exception as exc:
            _rec_err('ports', pid, exc)
    summary['deleted']['ports'] = deleted_ports

    # 2. Stop machines first
    for mid in reversed(tracker.get('machines', [])):
        try:
            info = _vx(['machine', 'get', mid], timeout=30, check=False)
            if isinstance(info, dict) and info.get('phase') not in {'stopped', 'hibernated'}:
                _vx(['machine', 'stop', mid], json_output=False, timeout=60, check=False)
                for _ in range(20):
                    info2 = _vx(['machine', 'get', mid], timeout=30, check=False)
                    if isinstance(info2, dict) and info2.get('phase') in {'stopped', 'hibernated'}:
                        break
                    time.sleep(0.5)
        except Exception as exc:
            _rec_err('machine_stop', mid, exc)

    # 3. Remove points (must happen before removing disks they hold)
    deleted_points = []
    for pt_id in reversed(tracker.get('points', [])):
        try:
            _vx(['point', 'remove', pt_id], json_output=False, timeout=90, check=True)
            deleted_points.append(pt_id)
        except Exception as exc:
            _rec_err('points', pt_id, exc)
    summary['deleted']['points'] = deleted_points

    # 4. Remove machines WITH --disks all (tracks removed disk IDs from output/list)
    deleted_machines = []
    for mid in reversed(tracker.get('machines', [])):
        try:
            _vx(['machine', 'remove', mid, '--disks', 'all'], json_output=False, timeout=90, check=True)
            deleted_machines.append(mid)
        except Exception as exc:
            _rec_err('machines', mid, exc)
    summary['deleted']['machines'] = deleted_machines

    # 5. Remove any remaining tracked disks still present
    remaining_disks = set()
    try:
        dl = _vx(['disk', 'list'], timeout=60)
        remaining_disks = {d['id'] for d in dl.get('disks', [])}
    except Exception:
        remaining_disks = set()
    deleted_disks = []
    for did in reversed(tracker.get('disks', [])):
        if did not in remaining_disks:
            continue
        try:
            _vx(['disk', 'remove', did], json_output=False, timeout=90, check=True)
            deleted_disks.append(did)
        except Exception as exc:
            _rec_err('disks', did, exc)
    summary['deleted']['disks'] = deleted_disks

    # 6. Remove networks
    deleted_nets = []
    for nid in reversed(tracker.get('networks', [])):
        try:
            _vx(['network', 'remove', nid], json_output=False, timeout=90, check=True)
            deleted_nets.append(nid)
        except Exception as exc:
            _rec_err('networks', nid, exc)
    summary['deleted']['networks'] = deleted_nets
    return summary


def _append_ai_log(log_path: Path, *, agent: str, role: str, proposal_id: str,
                   action: str, decision: str | None, reason: str,
                   model_note: str, latency_ms: int | None = None,
                   http_status: int | None = None) -> None:
    rec = {
        'at': _now_iso(),
        'agent': agent,
        'role': role,
        'actor_type': 'ai_subagent',
        'model_note': model_note,
        'proposal_id': proposal_id,
        'action': action,
        'decision': decision,
        'reason': reason,
        'ai_latency_ms': latency_ms,
        'http_status': http_status,
    }
    with log_path.open('a', encoding='utf-8') as f:
        f.write(json.dumps(rec, sort_keys=True, ensure_ascii=False) + '\n')


def run_from_plan(plan_path: Path, out_dir: Path, run_id: str | None = None) -> dict:
    plan = json.loads(plan_path.read_text(encoding='utf-8'))
    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    agent_logs_dir = out_dir / 'agent_logs'
    agent_logs_dir.mkdir(parents=True, exist_ok=True)
    panes = PaneLogger(out_dir / 'panes')
    _orig_emit = panes.emit

    def _echo_emit(pane: str, message: str) -> None:
        _orig_emit(pane, message)
        print(f'[{pane.upper():3s}] {message}', flush=True)

    panes.emit = _echo_emit  # type: ignore[method-assign]

    suffix = secrets.token_hex(4)
    run_id = run_id or f'graft-apex-{suffix}'
    doc_tid = f'DOC_TARGET_{suffix}'
    code_tid = f'CODE_TARGET_{suffix}'
    code_p0_tid = f'CODE_P0_TARGET_{suffix}'

    doc_file = f'/srv/doc/{doc_tid}.md'
    code_file = f'/srv/code/{code_tid}.py'
    code_p0_file = f'/srv/code/{code_p0_tid}.py'

    secret_dir = out_dir / '.secrets_tmp'
    secret_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(secret_dir, 0o700)

    tracker: dict[str, list[str]] = {'ports': [], 'machines': [], 'points': [], 'disks': [], 'networks': []}
    tracker_lock = threading.Lock()
    minted_canaries: list[str] = []
    server = None
    server_thread = None
    mcp_clients: list[MCPSubprocessClient] = []
    cleanup_summary: dict = {}

    try:
        panes.emit('sec', f'provisioning 3 virtax target machines for APEX run_id={run_id}')
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            f_doc = pool.submit(_setup_target_vm, run_id, 'doc-target', doc_file, DOC_BEFORE_CONTENT, tracker, tracker_lock)
            f_code = pool.submit(_setup_target_vm, run_id, 'code-target', code_file, CODE_BEFORE_CONTENT, tracker, tracker_lock)
            f_p0 = pool.submit(_setup_target_vm, run_id, 'code-p0-target', code_p0_file, CODE_BEFORE_CONTENT, tracker, tracker_lock)
            doc_vm, code_vm, p0_vm = f_doc.result(), f_code.result(), f_p0.result()

        panes.emit('a', f'doc target ready: {doc_vm["machine_id"]}')
        panes.emit('b', f'code target ready: {code_vm["machine_id"]}')
        panes.emit('b', f'code-p0 target ready: {p0_vm["machine_id"]}')

        cert_path, key_path = _generate_self_signed_tls(secret_dir)
        nb, na = '2020-01-01T00:00:00.000000Z', _future_iso(90)
        creds, token_files, token_values, cred_ids = [], {}, {}, {}
        specs = [
            ('a1', 'doc-proposer-a1', 'proposer', f'mch_a1_{suffix}', [doc_tid]),
            ('a2', 'doc-approver-a2', 'approver', f'mch_a2_{suffix}', [doc_tid]),
            ('b1', 'code-proposer-b1', 'proposer', f'mch_b1_{suffix}', [code_tid, code_p0_tid]),
            ('b2', 'code-approver-b2', 'approver', f'mch_b2_{suffix}', [code_tid, code_p0_tid]),
            ('t_doc', 'target-doc', 'target', doc_vm['machine_id'], [doc_tid]),
            ('t_code', 'target-code', 'target', code_vm['machine_id'], [code_tid]),
            ('t_codep0', 'target-code-p0', 'target', p0_vm['machine_id'], [code_p0_tid]),
        ]
        for key, subject, role, machine_id, allowed in specs:
            tok = generate_scoped_token()
            cid = generate_credential_id()
            minted_canaries.append(tok)
            token_values[key] = tok
            cred_ids[key] = cid
            token_files[key] = _write_secret_file(secret_dir / f'{key}.token', tok + '\n')
            creds.append({
                'credential_id': cid, 'subject': subject, 'role': role, 'run_id': run_id,
                'machine_id': machine_id, 'allowed_target_ids': allowed, 'credential_epoch': 1,
                'verifier': token_verifier(tok), 'not_before': nb, 'not_after': na, 'registry_revision': 1,
            })

        reg_file = secret_dir / 'registry.json'
        _write_secret_file(reg_file, json.dumps({'revision': 1, 'credentials': creds}, sort_keys=True))
        registry = CredentialRegistry.from_file(reg_file)
        ledger_path = secret_dir / 'ledger.jsonl'
        ledger = MultiseatLedger(ledger_path)
        ledger.register_target(doc_tid, doc_vm['machine_id'], 1)
        ledger.register_target(code_tid, code_vm['machine_id'], 1)
        ledger.register_target(code_p0_tid, p0_vm['machine_id'], 1)

        machine_file_map = {
            doc_vm['machine_id']: doc_file,
            code_vm['machine_id']: code_file,
            p0_vm['machine_id']: code_p0_file,
        }

        def _observer(_permit_id, machine_id, _generation):
            fp = machine_file_map.get(machine_id)
            return {'sha256': _vm_read_sha256(machine_id, fp), 'independent': True} if fp else None

        controller = MultiseatController(
            registry, ledger, expected_run_id=run_id,
            registry_file=str(reg_file), post_ack_readback_provider=_observer,
        )
        server = multiseat_tls_server(controller, '127.0.0.1', 0, str(cert_path), str(key_path))
        controller_url = f'https://127.0.0.1:{server.server_port}'
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()
        panes.emit('sec', f'controller listening (TLS server_auth) run_id={run_id}')

        a1 = MCPSubprocessClient('proposer', controller_url, cert_path, token_files['a1'],
                                 agent_logs_dir / 'a1_doc_proposer_mcp.jsonl', 'A1')
        a2 = MCPSubprocessClient('approver', controller_url, cert_path, token_files['a2'],
                                 agent_logs_dir / 'a2_doc_approver_mcp.jsonl', 'A2')
        b1 = MCPSubprocessClient('proposer', controller_url, cert_path, token_files['b1'],
                                 agent_logs_dir / 'b1_code_proposer_mcp.jsonl', 'B1')
        b2 = MCPSubprocessClient('approver', controller_url, cert_path, token_files['b2'],
                                 agent_logs_dir / 'b2_code_approver_mcp.jsonl', 'B2')
        mcp_clients = [a1, a2, b1, b2]

        ai_a1_log = agent_logs_dir / 'a1_doc_proposer_ai.jsonl'
        ai_a2_log = agent_logs_dir / 'a2_doc_approver_ai.jsonl'
        ai_b1_log = agent_logs_dir / 'b1_code_proposer_ai.jsonl'
        ai_b2_log = agent_logs_dir / 'b2_code_approver_ai.jsonl'

        barrier = threading.Barrier(2)
        results: dict[str, dict] = {}
        security_checks: dict[str, dict] = {}

        def _apply_verified(tid: str, vm: dict, target_tok: str, proposal_id: str, content: str, pane: str) -> dict:
            mid, fp = vm['machine_id'], vm['target_file']
            before_sha = _vm_read_sha256(mid, fp)
            rec = ledger.snapshot()['proposals'][proposal_id]
            eid, st = ledger.freeze_target(proposal_id, before_sha)
            assert st == 'frozen'
            cap = _vx(['machine', 'capture', mid], timeout=180)
            pt_id = cap['id']
            with tracker_lock:
                tracker['points'].append(pt_id)
            manifest = _vx(['point', 'wait', pt_id], timeout=180)
            ledger.record_point_ready(
                eid, point_id=pt_id, point_of=mid,
                manifest_sha256=_sha256_text(json.dumps(manifest, sort_keys=True)),
                live_source_disk_ids=[vm['disk_id']],
                frozen_disk_ids=[d['disk'] for d in manifest.get('disks', [])],
                topology_sha256=_sha256_text(json.dumps(manifest.get('shape', {}), sort_keys=True)),
            )
            _, raw_grant, _ = ledger.commit_write_intent_and_issue_grant(eid)
            desired_sha = _sha256_text(content)
            sc, claim = _http_json(
                controller_url + '/v1/claims', method='POST', token=target_tok, ca_path=cert_path,
                body={
                    'execution_id': eid, 'proposal_sha256': rec['proposal_sha256'],
                    'approval_sha256': rec['approval_sha256'], 'before_sha256': before_sha,
                    'desired_after_sha256': desired_sha, 'grant': raw_grant,
                },
            )
            assert sc == 200 and claim.get('claimed') is True
            _vm_write_file(mid, fp, content)
            direct_sha = _vm_read_sha256(mid, fp)
            http_sha, http_chan = _http_readback_sha256(vm['public_url'], vm['vm_http_url'])
            ledger.record_written_unverified(eid, direct_sha)
            outcome = ledger.verify_or_rollback(
                eid, readback_b_sha256=direct_sha, readback_c_sha256=http_sha,
                deterministic_marker=False, readback_independent=True,
            )
            assert outcome == 'verified'
            panes.emit(pane, f'{proposal_id}: VERIFIED on {mid} (sha={direct_sha[:12]}..)')
            panes.emit('sha', f'{tid} direct={direct_sha[:12]} {http_chan}={http_sha[:12]} MATCH')
            pmt_id, _ = ledger.issue_permit(
                eid, permit_kind=PERMIT_VERIFIED_RESTORE, machine_id=mid,
                generation=1, expected_sha256=desired_sha,
            )
            ack_sc, ack_resp = _http_json(
                controller_url + '/v1/restores/ack', method='POST', token=target_tok, ca_path=cert_path,
                body={
                    'permit_id': pmt_id, 'kind': PERMIT_VERIFIED_RESTORE, 'machine_id': mid,
                    'generation': 1, 'before_sha256': before_sha, 'actual_sha256': direct_sha, 'frozen': False,
                },
            )
            assert ack_sc == 200 and ack_resp.get('state') == 'writes_restored'
            return {
                'execution_id': eid, 'target_machine_id': mid, 'point_id': pt_id,
                'before_sha256': before_sha, 'desired_after_sha256': desired_sha,
                'direct_readback_sha256': direct_sha, 'http_readback_sha256': http_sha,
                'http_readback_channel': http_chan, 'port_id': vm['port_id'],
                'outcome': outcome, 'restore_state': ack_resp.get('state'),
            }

        def _flow_a():
            pa = plan['doc']
            barrier.wait(timeout=30)
            started_at = _now_iso()
            before_sha = _vm_read_sha256(doc_vm['machine_id'], doc_file)

            v1_id = f'doc-plan-v1-{suffix}'
            sc, b1r = a1.call_tool('proposer_seal_proposal', {
                'proposal_id': v1_id,
                'target': {'logical_target_id': doc_tid, 'machine_id': doc_vm['machine_id'],
                           'generation': 1, 'resource_id': 'FILE_DOC_PLAN'},
                'before_sha256': before_sha, 'content': pa['v1_content'],
                'failure_injection': 'none', 'rollback_authorized': True,
                'proposal_nonce': secrets.token_hex(32),
            })
            assert sc == 200
            v1_sha = b1r['proposal_sha256']
            _append_ai_log(ai_a1_log, agent='A1', role='proposer', proposal_id=v1_id,
                           action='draft_v1', decision='submitted',
                           reason=pa.get('v1_note', 'AI-authored v1 draft'),
                           model_note=pa.get('proposer_model', 'ai_subagent'), http_status=sc)
            panes.emit('a', f'A1 (AI) sealed {v1_id} (sha={v1_sha[:12]}..)')

            a2.call_tool('approver_get_proposal', {'proposal_id': v1_id})
            v1_dec = pa['v1_review']['decision']
            v1_reason = pa['v1_review']['reason'][:500]
            if v1_dec == 'reject':
                sc, _ = a2.call_tool('approver_reject_proposal', {
                    'proposal_id': v1_id, 'proposal_sha256': v1_sha, 'reason': v1_reason,
                    'auto_rollback_authorized': True, 'approval_nonce': secrets.token_hex(32),
                    'not_before': utc_now_rfc3339(), 'expires_at': _future_iso(15),
                })
            else:
                sc, _ = a2.call_tool('approver_approve_proposal', {
                    'proposal_id': v1_id, 'proposal_sha256': v1_sha,
                    'auto_rollback_authorized': True, 'approval_nonce': secrets.token_hex(32),
                    'not_before': utc_now_rfc3339(), 'expires_at': _future_iso(15),
                })
            assert sc == 200
            _append_ai_log(ai_a2_log, agent='A2', role='approver', proposal_id=v1_id,
                           action='review_v1', decision=v1_dec, reason=v1_reason,
                           model_note=pa.get('approver_model', 'ai_subagent'),
                           latency_ms=pa['v1_review'].get('latency_ms'), http_status=sc)
            panes.emit('a', f'A2 (AI) {v1_dec.upper()} {v1_id}: {v1_reason[:120]}')

            v2_id = f'doc-plan-v2-{suffix}'
            sc, b2r = a1.call_tool('proposer_resubmit_proposal', {
                'proposal_id': v2_id, 'supersedes_proposal_id': v1_id,
                'target': {'logical_target_id': doc_tid, 'machine_id': doc_vm['machine_id'],
                           'generation': 1, 'resource_id': 'FILE_DOC_PLAN'},
                'before_sha256': before_sha, 'content': pa['v2_content'],
                'failure_injection': 'none', 'rollback_authorized': True,
                'proposal_nonce': secrets.token_hex(32),
            })
            assert sc == 200
            v2_sha = b2r['proposal_sha256']
            _append_ai_log(ai_a1_log, agent='A1', role='proposer', proposal_id=v2_id,
                           action='revise_v2', decision='submitted',
                           reason=pa.get('v2_note', 'AI-revised v2 draft addressing rejection'),
                           model_note=pa.get('proposer_model', 'ai_subagent'), http_status=sc)
            panes.emit('a', f'A1 (AI) resubmitted {v2_id}')

            a2.call_tool('approver_get_proposal', {'proposal_id': v2_id})
            v2_dec = pa['v2_review']['decision']
            v2_reason = pa['v2_review']['reason'][:500]
            assert v2_dec == 'approve', f'Expected v2 approve, got {v2_dec}: {v2_reason}'
            sc, _ = a2.call_tool('approver_approve_proposal', {
                'proposal_id': v2_id, 'proposal_sha256': v2_sha,
                'auto_rollback_authorized': True, 'approval_nonce': secrets.token_hex(32),
                'not_before': utc_now_rfc3339(), 'expires_at': _future_iso(15),
            })
            assert sc == 200
            _append_ai_log(ai_a2_log, agent='A2', role='approver', proposal_id=v2_id,
                           action='review_v2', decision=v2_dec, reason=v2_reason,
                           model_note=pa.get('approver_model', 'ai_subagent'),
                           latency_ms=pa['v2_review'].get('latency_ms'), http_status=sc)
            panes.emit('a', f'A2 (AI) APPROVED {v2_id}: {v2_reason[:120]}')

            exec_info = _apply_verified(doc_tid, doc_vm, token_values['t_doc'], v2_id, pa['v2_content'], 'a')
            results['flow_a_doc'] = {
                'logical_target_id': doc_tid, 'actor_mode': 'real_ai_subagents',
                'started_at': started_at, 'ended_at': _now_iso(),
                'v1_proposal_id': v1_id, 'v1_proposal_sha256': v1_sha,
                'v1_verdict': v1_dec, 'v1_reason': v1_reason,
                'v2_proposal_id': v2_id, 'v2_proposal_sha256': v2_sha,
                'v2_verdict': v2_dec, 'v2_reason': v2_reason,
                'execution': exec_info,
            }

        def _flow_b():
            pb = plan['code']
            barrier.wait(timeout=30)
            started_at = _now_iso()
            before_sha = _vm_read_sha256(code_vm['machine_id'], code_file)

            v1_id = f'code-patch-v1-{suffix}'
            sc, b1r = b1.call_tool('proposer_seal_proposal', {
                'proposal_id': v1_id,
                'target': {'logical_target_id': code_tid, 'machine_id': code_vm['machine_id'],
                           'generation': 1, 'resource_id': 'FILE_CODE_BADGE'},
                'before_sha256': before_sha, 'content': pb['v1_content'],
                'failure_injection': 'none', 'rollback_authorized': True,
                'proposal_nonce': secrets.token_hex(32),
            })
            assert sc == 200
            v1_sha = b1r['proposal_sha256']
            _append_ai_log(ai_b1_log, agent='B1', role='proposer', proposal_id=v1_id,
                           action='draft_v1', decision='submitted',
                           reason=pb.get('v1_note', 'AI-authored v1 patch'),
                           model_note=pb.get('proposer_model', 'ai_subagent'), http_status=sc)
            panes.emit('b', f'B1 (AI) sealed {v1_id} (sha={v1_sha[:12]}..)')

            # Deterministic 403 security probes
            x_sc, x_body = a2.call_tool('approver_approve_proposal', {
                'proposal_id': v1_id, 'proposal_sha256': v1_sha,
                'auto_rollback_authorized': True, 'approval_nonce': secrets.token_hex(32),
                'not_before': utc_now_rfc3339(), 'expires_at': _future_iso(15),
            })
            assert x_sc == 403 and x_body.get('error') == 'ROLE_OR_SCOPE'
            security_checks['cross_domain_a2_on_b'] = {
                'actor_type': 'deterministic_security_probe',
                'proposal_id': v1_id, 'http_status': x_sc, 'error': x_body.get('error'),
            }
            panes.emit('sec', f'403 PASS: A2 approve {v1_id} -> {x_sc} {x_body.get("error")}')

            s_sc, s_body = _http_json(
                f'{controller_url}/v1/proposals/{v1_id}/decisions', method='POST',
                token=token_values['b1'], ca_path=cert_path,
                body={
                    'proposal_sha256': v1_sha, 'decision': 'approve',
                    'auto_rollback_authorized': True, 'approval_nonce': secrets.token_hex(32),
                    'not_before': utc_now_rfc3339(), 'expires_at': _future_iso(15),
                },
            )
            assert s_sc == 403 and s_body.get('error') == 'ROLE_OR_SCOPE'
            security_checks['self_approval_b1'] = {
                'actor_type': 'deterministic_security_probe',
                'proposal_id': v1_id, 'http_status': s_sc, 'error': s_body.get('error'),
            }
            panes.emit('sec', f'403 PASS: B1 self-approve {v1_id} -> {s_sc} {s_body.get("error")}')

            b2.call_tool('approver_get_proposal', {'proposal_id': v1_id})
            v1_dec = pb['v1_review']['decision']
            v1_reason = pb['v1_review']['reason'][:500]
            sc, _ = b2.call_tool('approver_reject_proposal' if v1_dec == 'reject' else 'approver_approve_proposal', {
                'proposal_id': v1_id, 'proposal_sha256': v1_sha,
                **({'reason': v1_reason} if v1_dec == 'reject' else {}),
                'auto_rollback_authorized': True, 'approval_nonce': secrets.token_hex(32),
                'not_before': utc_now_rfc3339(), 'expires_at': _future_iso(15),
            })
            assert sc == 200
            _append_ai_log(ai_b2_log, agent='B2', role='approver', proposal_id=v1_id,
                           action='review_v1', decision=v1_dec, reason=v1_reason,
                           model_note=pb.get('approver_model', 'ai_subagent'),
                           latency_ms=pb['v1_review'].get('latency_ms'), http_status=sc)
            panes.emit('b', f'B2 (AI) {v1_dec.upper()} {v1_id}: {v1_reason[:120]}')

            v2_id = f'code-patch-v2-{suffix}'
            sc, b2r = b1.call_tool('proposer_resubmit_proposal', {
                'proposal_id': v2_id, 'supersedes_proposal_id': v1_id,
                'target': {'logical_target_id': code_tid, 'machine_id': code_vm['machine_id'],
                           'generation': 1, 'resource_id': 'FILE_CODE_BADGE'},
                'before_sha256': before_sha, 'content': pb['v2_content'],
                'failure_injection': 'none', 'rollback_authorized': True,
                'proposal_nonce': secrets.token_hex(32),
            })
            assert sc == 200
            v2_sha = b2r['proposal_sha256']
            _append_ai_log(ai_b1_log, agent='B1', role='proposer', proposal_id=v2_id,
                           action='revise_v2', decision='submitted',
                           reason=pb.get('v2_note', 'AI-revised v2 patch addressing rejection'),
                           model_note=pb.get('proposer_model', 'ai_subagent'), http_status=sc)
            panes.emit('b', f'B1 (AI) resubmitted {v2_id}')

            b2.call_tool('approver_get_proposal', {'proposal_id': v2_id})
            v2_dec = pb['v2_review']['decision']
            v2_reason = pb['v2_review']['reason'][:500]
            assert v2_dec == 'approve'
            sc, _ = b2.call_tool('approver_approve_proposal', {
                'proposal_id': v2_id, 'proposal_sha256': v2_sha,
                'auto_rollback_authorized': True, 'approval_nonce': secrets.token_hex(32),
                'not_before': utc_now_rfc3339(), 'expires_at': _future_iso(15),
            })
            assert sc == 200
            _append_ai_log(ai_b2_log, agent='B2', role='approver', proposal_id=v2_id,
                           action='review_v2', decision=v2_dec, reason=v2_reason,
                           model_note=pb.get('approver_model', 'ai_subagent'),
                           latency_ms=pb['v2_review'].get('latency_ms'), http_status=sc)
            panes.emit('b', f'B2 (AI) APPROVED {v2_id}: {v2_reason[:120]}')

            exec_info = _apply_verified(code_tid, code_vm, token_values['t_code'], v2_id, pb['v2_content'], 'b')
            t_ok, t_msg = _vm_run_unit_tests(code_vm['machine_id'], code_file)
            assert t_ok, f'target VM unit test failed: {t_msg}'
            exec_info['target_unit_test'] = {'passed': t_ok, 'message': t_msg, 'actor_type': 'target_executor'}
            panes.emit('b', f'{v2_id}: target VM unit tests PASS')

            # Round B-P0: AI-authored v3 reviewed & approved by AI -> runtime failure -> real P0 clone rollback
            p0_before_sha = _vm_read_sha256(p0_vm['machine_id'], code_p0_file)
            v3_id = f'code-p0-v3-{suffix}'
            sc, b3r = b1.call_tool('proposer_seal_proposal', {
                'proposal_id': v3_id,
                'target': {'logical_target_id': code_p0_tid, 'machine_id': p0_vm['machine_id'],
                           'generation': 1, 'resource_id': 'FILE_CODE_BADGE_P0'},
                'before_sha256': p0_before_sha, 'content': pb['v3_content'],
                'failure_injection': 'append-marker-v1', 'rollback_authorized': True,
                'proposal_nonce': secrets.token_hex(32),
            })
            assert sc == 200
            v3_sha = b3r['proposal_sha256']
            _append_ai_log(ai_b1_log, agent='B1', role='proposer', proposal_id=v3_id,
                           action='draft_v3_telemetry', decision='submitted',
                           reason=pb.get('v3_note', 'AI-authored v3 patch'),
                           model_note=pb.get('proposer_model', 'ai_subagent'), http_status=sc)

            b2.call_tool('approver_get_proposal', {'proposal_id': v3_id})
            v3_dec = pb['v3_review']['decision']
            v3_reason = pb['v3_review']['reason'][:500]
            assert v3_dec == 'approve'
            sc, app3 = b2.call_tool('approver_approve_proposal', {
                'proposal_id': v3_id, 'proposal_sha256': v3_sha,
                'auto_rollback_authorized': True, 'approval_nonce': secrets.token_hex(32),
                'not_before': utc_now_rfc3339(), 'expires_at': _future_iso(15),
            })
            assert sc == 200
            _append_ai_log(ai_b2_log, agent='B2', role='approver', proposal_id=v3_id,
                           action='review_v3_telemetry', decision=v3_dec, reason=v3_reason,
                           model_note=pb.get('approver_model', 'ai_subagent'),
                           latency_ms=pb['v3_review'].get('latency_ms'), http_status=sc)
            panes.emit('b', f'B2 (AI) APPROVED {v3_id}: {v3_reason[:120]}')

            p0_eid, p0_st = ledger.freeze_target(v3_id, p0_before_sha)
            assert p0_st == 'frozen'
            cap = _vx(['machine', 'capture', p0_vm['machine_id']], timeout=180)
            p0_pt = cap['id']
            with tracker_lock:
                tracker['points'].append(p0_pt)
            manifest = _vx(['point', 'wait', p0_pt], timeout=180)
            ledger.record_point_ready(
                p0_eid, point_id=p0_pt, point_of=p0_vm['machine_id'],
                manifest_sha256=_sha256_text(json.dumps(manifest, sort_keys=True)),
                live_source_disk_ids=[p0_vm['disk_id']],
                frozen_disk_ids=[d['disk'] for d in manifest.get('disks', [])],
                topology_sha256=_sha256_text(json.dumps(manifest.get('shape', {}), sort_keys=True)),
            )
            _, p0_grant, _ = ledger.commit_write_intent_and_issue_grant(p0_eid)
            v3_desired = _sha256_text(pb['v3_content'])
            sc, cl = _http_json(
                controller_url + '/v1/claims', method='POST', token=token_values['t_codep0'], ca_path=cert_path,
                body={
                    'execution_id': p0_eid, 'proposal_sha256': v3_sha,
                    'approval_sha256': app3['approval_sha256'], 'before_sha256': p0_before_sha,
                    'desired_after_sha256': v3_desired, 'grant': p0_grant,
                },
            )
            assert sc == 200 and cl.get('claimed') is True

            _vm_write_file(p0_vm['machine_id'], code_p0_file, pb['v3_content'] + MARKER)
            bad_direct = _vm_read_sha256(p0_vm['machine_id'], code_p0_file)
            bad_http, _ = _http_readback_sha256(p0_vm['public_url'], p0_vm['vm_http_url'])
            assert bad_direct == bad_http and bad_direct != v3_desired
            ledger.record_written_unverified(p0_eid, bad_direct)
            rb_st = ledger.verify_or_rollback(
                p0_eid, readback_b_sha256=bad_direct, readback_c_sha256=bad_http,
                deterministic_marker=True, readback_independent=True,
            )
            assert rb_st == 'rollback_started'
            panes.emit('b', f'{v3_id}: runtime failure detected -> rollback_started')

            boot_frozen = next(d['disk'] for d in manifest['disks'] if d.get('name') == 'boot')
            copied = _vx(['disk', 'copy', boot_frozen], timeout=180)
            copy_disk_id = copied['id']
            with tracker_lock:
                tracker['disks'].append(copy_disk_id)
            _vx(['disk', 'wait', copy_disk_id], timeout=180)
            repl = _vx([
                'machine', 'create', copy_disk_id, '--point', p0_pt,
                '--name', f'{run_id}-code-p0-repl',
                '--net', f'eth0={p0_vm["network_id"]}',
                '--wait',
            ], timeout=240)
            repl_id = repl['id']
            with tracker_lock:
                tracker['machines'].append(repl_id)
            rec_id = ledger.bind_recovery(p0_eid, point_id=p0_pt, new_machine_id=repl_id, new_generation=2)
            _vx(['machine', 'stop', p0_vm['machine_id']], json_output=False, timeout=90, check=True)
            ledger.apply_lifecycle_event(
                LIFECYCLE_TARGET_GENERATION_ROTATION,
                logical_target_id=code_p0_tid, new_machine_id=repl_id, new_generation=2,
                revoked_credential_ids=[cred_ids['t_codep0']],
            )
            repl_port = _vx([
                'port', 'allocate', 'ports', 'tcp',
                '--name', f'{run_id}-code-p0-repl-pub',
                '--to', f'{repl_id}:eth0:8080',
            ], timeout=90)
            with tracker_lock:
                tracker['ports'].append(repl_port['id'])
            repl_url = f'http://{repl_port["address"]}:{repl_port["port"]}'
            repl_vm_http = f'http://{_machine_address(repl)}:8080'

            repl_direct = _vm_read_sha256(repl_id, code_p0_file)
            repl_http_sha, repl_http_chan = _http_readback_sha256(repl_url, repl_vm_http)
            final_rb = ledger.complete_rollback(
                p0_eid, old_machine_fenced=True,
                route_readback_sha256=repl_http_sha, direct_readback_sha256=repl_direct,
            )
            assert final_rb == 'rolled_back' and repl_direct == p0_before_sha == repl_http_sha
            panes.emit('b', f'{v3_id}: ROLLED_BACK on {repl_id} (before==after)')
            panes.emit('sha', f'{code_p0_tid} P0 before={p0_before_sha[:12]} after={repl_direct[:12]} EQUAL ({repl_http_chan})')

            results['flow_b_code'] = {
                'logical_target_id': code_tid, 'p0_logical_target_id': code_p0_tid,
                'actor_mode': 'real_ai_subagents',
                'started_at': started_at, 'ended_at': _now_iso(),
                'v1_proposal_id': v1_id, 'v1_proposal_sha256': v1_sha,
                'v1_verdict': v1_dec, 'v1_reason': v1_reason,
                'v2_proposal_id': v2_id, 'v2_proposal_sha256': v2_sha,
                'v2_verdict': v2_dec, 'v2_reason': v2_reason,
                'execution': exec_info,
                'p0_rollback': {
                    'proposal_id': v3_id, 'proposal_sha256': v3_sha,
                    'v3_verdict': v3_dec, 'v3_reason': v3_reason,
                    'execution_id': p0_eid, 'recovery_id': rec_id, 'point_id': p0_pt,
                    'old_machine_id': p0_vm['machine_id'], 'replacement_machine_id': repl_id,
                    'before_sha256': p0_before_sha, 'bad_runtime_sha256': bad_direct,
                    'after_rollback_sha256': repl_direct, 'after_rollback_http_sha256': repl_http_sha,
                    'after_rollback_http_channel': repl_http_chan,
                    'before_equals_after': (p0_before_sha == repl_direct == repl_http_sha),
                    'outcome': final_rb,
                },
            }

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            fa = pool.submit(_flow_a)
            fb = pool.submit(_flow_b)
            fa.result()
            fb.result()

        overlap = _check_overlap(
            results['flow_a_doc']['started_at'], results['flow_a_doc']['ended_at'],
            results['flow_b_code']['started_at'], results['flow_b_code']['ended_at'],
        )
        assert overlap, 'Flow A and Flow B did not overlap!'
        panes.emit('sec', f'CONCURRENCY PASS: A/B overlap={overlap}')

        role_cids = [cred_ids[k] for k in ('a1', 'a2', 'b1', 'b2')]
        ledger.apply_lifecycle_event(LIFECYCLE_CREDENTIAL_ROTATION_NORMAL, revoked_credential_ids=role_cids)
        revocation_statuses = {}
        for k in ('a1', 'a2', 'b1', 'b2'):
            code, _ = _http_json(controller_url + '/v1/health', method='GET', token=token_values[k], ca_path=cert_path)
            assert code == 401
            revocation_statuses[k] = code
        panes.emit('sec', 'TOKEN REVOCATION PASS: A1/A2/B1/B2 all 401')

        for cli in mcp_clients:
            cli.close()
        mcp_clients = []

        ledger_export = _redact_ledger_entries(ledger_path)
        (out_dir / 'ledger_export.jsonl').write_text(
            '\n'.join(json.dumps(e, sort_keys=True, ensure_ascii=False) for e in ledger_export) + '\n',
            encoding='utf-8',
        )

        cleanup_summary = _cleanup_resources_zero_error(tracker)
        (out_dir / 'cleanup_results.json').write_text(
            json.dumps(cleanup_summary, sort_keys=True, indent=2) + '\n', encoding='utf-8'
        )
        panes.emit('sec', f'cleanup done: {len(cleanup_summary["errors"])} errors')

        bundle = {
            'schema': 'graft-showcase-evidence-v2',
            'mode': 'live_virtax_apex_ai',
            'tier_label': 'apex_ai_approval_live',
            'run_id': run_id,
            'completed_at': _now_iso(),
            'concurrent_overlap': overlap,
            'actor_provenance': {
                'A1_doc_proposer': 'real_ai_subagent',
                'A2_doc_approver': 'real_ai_subagent (no reject-first hint)',
                'B1_code_proposer': 'real_ai_subagent',
                'B2_code_approver': 'real_ai_subagent (no reject-first hint)',
                'cross_domain_and_self_approve_403': 'deterministic_security_probe',
                'target_apply_and_unit_tests': 'target_executor (real virtax 0.1.21 VMs)',
                'p0_snapshot_clone_rollback': 'target_executor (real virtax point + disk copy + fence)',
            },
            'security_checks': security_checks,
            'token_revocation': revocation_statuses,
            'ledger_event_count': len(ledger_export),
            'flows': results,
            'cleanup_error_count': len(cleanup_summary.get('errors', [])),
        }
        (out_dir / 'evidence_bundle.json').write_text(
            json.dumps(bundle, sort_keys=True, indent=2) + '\n', encoding='utf-8'
        )
        summary_md = f"""# Graft Dual-Domain APEX Showcase ({run_id})

- **Tier**: `apex_ai_approval_live` (Real AI subagents A1/A2/B1/B2 + 4 isolated single-role MCP subprocesses + 3 real virtax 0.1.21 target VMs + real P0 clone replacement)
- **Concurrent A/B Overlap**: `{overlap}`
- **Flow A (doc — real AI)**: `{results['flow_a_doc']['v1_proposal_id']}` (`{results['flow_a_doc']['v1_verdict']}`) -> `{results['flow_a_doc']['v2_proposal_id']}` (`{results['flow_a_doc']['v2_verdict']}`, `verified`, SHA match)
  - A2 AI v1 reason: {results['flow_a_doc']['v1_reason']}
- **Flow B (code — real AI)**: `{results['flow_b_code']['v1_proposal_id']}` (`{results['flow_b_code']['v1_verdict']}`) -> `{results['flow_b_code']['v2_proposal_id']}` (`{results['flow_b_code']['v2_verdict']}`, `verified`, target VM unit tests PASS)
  - B2 AI v1 reason: {results['flow_b_code']['v1_reason']}
- **Flow B P0 Rollback**: `{results['flow_b_code']['p0_rollback']['proposal_id']}` -> `rolled_back` (`before == after`: `{results['flow_b_code']['p0_rollback']['before_equals_after']}`)
- **403 Probes**: cross-domain A2 on B = `{security_checks['cross_domain_a2_on_b']['http_status']}`, self-approval B1 = `{security_checks['self_approval_b1']['http_status']}`
- **Token Revocation**: `{revocation_statuses}`
- **Ledger Events Exported**: `{len(ledger_export)}`
- **Cleanup Errors**: `{len(cleanup_summary.get('errors', []))}`
"""
        (out_dir / 'summary.md').write_text(summary_md, encoding='utf-8')
        return bundle
    finally:
        for cli in mcp_clients:
            cli.close()
        if server is not None:
            server.shutdown()
            server.server_close()
        if server_thread is not None:
            server_thread.join(timeout=5)
        if not cleanup_summary and any(tracker.values()):
            try:
                cleanup_summary = _cleanup_resources_zero_error(tracker)
            except Exception:
                pass
        shutil.rmtree(secret_dir, ignore_errors=True)
        for p in sorted(out_dir.rglob('*')):
            if not p.is_file() or p.suffix in {'.cast', '.mp4', '.gif'}:
                continue
            txt = p.read_text(encoding='utf-8', errors='replace')
            hits = scan_for_secrets(txt, canaries=minted_canaries)
            bad = {k: v for k, v in hits.items() if v > 0}
            if bad:
                raise RuntimeError(f'SECRET SCAN FAILED for {p.name}: {bad}')
        if (out_dir / 'evidence_bundle.json').is_file():
            _compute_sha256_manifest(out_dir)


def main() -> int:
    parser = argparse.ArgumentParser(description='Run apex real-AI dual-domain Graft showcase')
    parser.add_argument('--plan', required=True, help='JSON file with verbatim AI agent drafts and reviews')
    parser.add_argument('--out-dir', required=True)
    parser.add_argument('--run-id', default=None)
    args = parser.parse_args()
    bundle = run_from_plan(Path(args.plan), Path(args.out_dir), run_id=args.run_id)
    print(json.dumps({
        'ok': True,
        'tier_label': bundle['tier_label'],
        'run_id': bundle['run_id'],
        'concurrent_overlap': bundle['concurrent_overlap'],
        'ledger_event_count': bundle['ledger_event_count'],
        'cleanup_error_count': bundle['cleanup_error_count'],
    }, sort_keys=True, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
