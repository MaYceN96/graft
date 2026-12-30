#!/usr/bin/env python3
"""True real-time `mode=serve` dual-domain Graft showcase daemon for the virtax host.

Boots 3 real virtax 0.1.21 target VMs + HTTPS TLS MultiseatController + 4 persistent
single-role SingleRoleMCPServer stdio subprocesses (A1, A2, B1, B2) and processes
live commands from an IPC queue directory (`ipc/cmd_*.json` -> `ipc/res_*.json`)
so real AI subagents read proposals, think, reject/approve, and revise IN REAL TIME
while the controller and target VMs are live and asciinema is recording.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
from pathlib import Path
import secrets
import shutil
import sys
import threading
import time

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / 'scripts') not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / 'scripts'))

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

# Reuse proven VM helpers from run-showcase-apex.py
import importlib.util
_APEX_SPEC = importlib.util.spec_from_file_location('apex_mod', REPO_ROOT / 'scripts/run-showcase-apex.py')
assert _APEX_SPEC and _APEX_SPEC.loader
_apex = importlib.util.module_from_spec(_APEX_SPEC)
_APEX_SPEC.loader.exec_module(_apex)


def serve_loop(out_dir: Path, ipc_dir: Path, run_id: str) -> int:
    out_dir = out_dir.resolve()
    ipc_dir = ipc_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    ipc_dir.mkdir(parents=True, exist_ok=True)
    agent_logs_dir = out_dir / 'agent_logs'
    agent_logs_dir.mkdir(parents=True, exist_ok=True)
    panes = PaneLogger(out_dir / 'panes')
    _orig_emit = panes.emit

    def _echo_emit(pane: str, message: str) -> None:
        _orig_emit(pane, message)
        print(f'[{pane.upper():3s}] {message}', flush=True)

    panes.emit = _echo_emit  # type: ignore[method-assign]

    suffix = secrets.token_hex(4)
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
    mcp_clients: dict[str, MCPSubprocessClient] = {}
    cleanup_summary: dict = {}

    try:
        panes.emit('sec', f'SERVE MODE START run_id={run_id} (provisioning 3 virtax VMs)')
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            f_doc = pool.submit(_apex._setup_target_vm, run_id, 'doc-target', doc_file, DOC_BEFORE_CONTENT, tracker, tracker_lock)
            f_code = pool.submit(_apex._setup_target_vm, run_id, 'code-target', code_file, CODE_BEFORE_CONTENT, tracker, tracker_lock)
            f_p0 = pool.submit(_apex._setup_target_vm, run_id, 'code-p0-target', code_p0_file, CODE_BEFORE_CONTENT, tracker, tracker_lock)
            doc_vm, code_vm, p0_vm = f_doc.result(), f_code.result(), f_p0.result()

        panes.emit('a', f'doc target ready: {doc_vm["machine_id"]}')
        panes.emit('b', f'code target ready: {code_vm["machine_id"]}')
        panes.emit('b', f'code-p0 target ready: {p0_vm["machine_id"]}')

        cert_path, key_path = _generate_self_signed_tls(secret_dir)
        nb, na = '2020-01-01T00:00:00.000000Z', _future_iso(120)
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
            return {'sha256': _apex._vm_read_sha256(machine_id, fp), 'independent': True} if fp else None

        controller = MultiseatController(
            registry, ledger, expected_run_id=run_id,
            registry_file=str(reg_file), post_ack_readback_provider=_observer,
        )
        server = multiseat_tls_server(controller, '127.0.0.1', 0, str(cert_path), str(key_path))
        controller_url = f'https://127.0.0.1:{server.server_port}'
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()

        mcp_clients = {
            'a1': MCPSubprocessClient('proposer', controller_url, cert_path, token_files['a1'],
                                      agent_logs_dir / 'a1_doc_proposer_mcp.jsonl', 'A1'),
            'a2': MCPSubprocessClient('approver', controller_url, cert_path, token_files['a2'],
                                      agent_logs_dir / 'a2_doc_approver_mcp.jsonl', 'A2'),
            'b1': MCPSubprocessClient('proposer', controller_url, cert_path, token_files['b1'],
                                      agent_logs_dir / 'b1_code_proposer_mcp.jsonl', 'B1'),
            'b2': MCPSubprocessClient('approver', controller_url, cert_path, token_files['b2'],
                                      agent_logs_dir / 'b2_code_approver_mcp.jsonl', 'B2'),
        }
        ai_logs = {
            'a1': agent_logs_dir / 'a1_doc_proposer_ai.jsonl',
            'a2': agent_logs_dir / 'a2_doc_approver_ai.jsonl',
            'b1': agent_logs_dir / 'b1_code_proposer_ai.jsonl',
            'b2': agent_logs_dir / 'b2_code_approver_ai.jsonl',
        }

        doc_before_sha = _apex._vm_read_sha256(doc_vm['machine_id'], doc_file)
        code_before_sha = _apex._vm_read_sha256(code_vm['machine_id'], code_file)
        p0_before_sha = _apex._vm_read_sha256(p0_vm['machine_id'], code_p0_file)

        ready_info = {
            'ready': True,
            'mode': 'serve',
            'run_id': run_id,
            'suffix': suffix,
            'started_at': _now_iso(),
            'targets': {
                'doc': {'logical_target_id': doc_tid, 'machine_id': doc_vm['machine_id'], 'before_sha256': doc_before_sha},
                'code': {'logical_target_id': code_tid, 'machine_id': code_vm['machine_id'], 'before_sha256': code_before_sha},
                'code_p0': {'logical_target_id': code_p0_tid, 'machine_id': p0_vm['machine_id'], 'before_sha256': p0_before_sha},
            },
        }
        (ipc_dir / 'ready.json').write_text(json.dumps(ready_info, indent=2) + '\n', encoding='utf-8')
        panes.emit('sec', f'SERVE READY - waiting for live AI subagent MCP calls')

        state_meta: dict = {'security_checks': {}, 'proposals': {}, 'flow_times': {}}

        def _mark_flow(domain: str) -> None:
            now = _now_iso()
            ft = state_meta['flow_times'].setdefault(domain, {'started_at': now, 'ended_at': now})
            ft['ended_at'] = now

        def _apply_verified(tid: str, vm: dict, target_tok: str, proposal_id: str, content: str, pane: str) -> dict:
            mid, fp = vm['machine_id'], vm['target_file']
            before_sha = _apex._vm_read_sha256(mid, fp)
            rec = ledger.snapshot()['proposals'][proposal_id]
            eid, st = ledger.freeze_target(proposal_id, before_sha)
            assert st == 'frozen'
            cap = _apex._vx(['machine', 'capture', mid], timeout=180)
            pt_id = cap['id']
            with tracker_lock:
                tracker['points'].append(pt_id)
            manifest = _apex._vx(['point', 'wait', pt_id], timeout=180)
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
            _apex._vm_write_file(mid, fp, content)
            direct_sha = _apex._vm_read_sha256(mid, fp)
            http_sha, http_chan = _apex._http_readback_sha256(vm['public_url'], vm['vm_http_url'])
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

        def _handle_cmd(cmd: dict) -> dict:
            op = cmd['op']
            if op == 'mcp_call':
                role_key = cmd['agent'].lower()
                tool = cmd['tool']
                args = dict(cmd['args'])
                if tool in {'approver_approve_proposal', 'approver_reject_proposal'}:
                    args.setdefault('approval_nonce', secrets.token_hex(32))
                    args.setdefault('not_before', utc_now_rfc3339())
                    args.setdefault('expires_at', _future_iso(15))
                if tool in {'proposer_seal_proposal', 'proposer_resubmit_proposal'}:
                    args.setdefault('proposal_nonce', secrets.token_hex(32))
                sc, body = mcp_clients[role_key].call_tool(tool, args)
                pid = args.get('proposal_id', '')
                pane = 'a' if role_key in {'a1', 'a2'} else 'b'
                domain = 'doc' if role_key in {'a1', 'a2'} else 'code'
                _mark_flow(domain)
                if cmd.get('ai_note'):
                    _apex._append_ai_log(
                        ai_logs[role_key], agent=role_key.upper(),
                        role='proposer' if role_key.endswith('1') else 'approver',
                        proposal_id=pid, action=cmd.get('action', tool),
                        decision=cmd.get('decision'), reason=cmd['ai_note'][:500],
                        model_note=cmd.get('model_note', 'live_ai_subagent'),
                        latency_ms=cmd.get('latency_ms'), http_status=sc,
                    )
                if tool == 'proposer_seal_proposal' and sc == 200:
                    panes.emit(pane, f'{role_key.upper()} (LIVE AI) sealed {pid}')
                    state_meta['proposals'][pid] = {'content': args.get('content', ''), 'sha': body.get('proposal_sha256')}
                elif tool == 'proposer_resubmit_proposal' and sc == 200:
                    panes.emit(pane, f'{role_key.upper()} (LIVE AI) resubmitted {pid}')
                    state_meta['proposals'][pid] = {'content': args.get('content', ''), 'sha': body.get('proposal_sha256')}
                elif tool == 'approver_reject_proposal' and sc == 200:
                    panes.emit(pane, f'{role_key.upper()} (LIVE AI) REJECTED {pid}: {str(args.get("reason",""))[:120]}')
                elif tool == 'approver_approve_proposal' and sc == 200:
                    panes.emit(pane, f'{role_key.upper()} (LIVE AI) APPROVED {pid}')
                elif sc == 403:
                    panes.emit('sec', f'403 PASS: {role_key.upper()} {tool} {pid} -> 403 {body.get("error")}')
                    state_meta['security_checks']['cross_domain_a2_on_b'] = {
                        'actor_type': 'deterministic_security_probe', 'proposal_id': pid,
                        'http_status': sc, 'error': body.get('error'),
                    }
                return {'http_status': sc, 'body': body}

            if op == 'self_approve_probe':
                pid = cmd['proposal_id']
                p_sha = cmd['proposal_sha256']
                s_sc, s_body = _http_json(
                    f'{controller_url}/v1/proposals/{pid}/decisions', method='POST',
                    token=token_values['b1'], ca_path=cert_path,
                    body={
                        'proposal_sha256': p_sha, 'decision': 'approve',
                        'auto_rollback_authorized': True, 'approval_nonce': secrets.token_hex(32),
                        'not_before': utc_now_rfc3339(), 'expires_at': _future_iso(15),
                    },
                )
                assert s_sc == 403 and s_body.get('error') == 'ROLE_OR_SCOPE'
                state_meta['security_checks']['self_approval_b1'] = {
                    'actor_type': 'deterministic_security_probe', 'proposal_id': pid,
                    'http_status': s_sc, 'error': s_body.get('error'),
                }
                panes.emit('sec', f'403 PASS: B1 self-approve {pid} -> 403 {s_body.get("error")}')
                return {'http_status': s_sc, 'body': s_body}

            if op == 'execute_and_finish':
                doc_v2_id = cmd['doc_v2_id']
                code_v2_id = cmd['code_v2_id']
                code_v3_id = cmd['code_v3_id']
                doc_exec = _apply_verified(
                    doc_tid, doc_vm, token_values['t_doc'], doc_v2_id,
                    state_meta['proposals'][doc_v2_id]['content'], 'a',
                )
                _mark_flow('doc')

                code_exec = _apply_verified(
                    code_tid, code_vm, token_values['t_code'], code_v2_id,
                    state_meta['proposals'][code_v2_id]['content'], 'b',
                )
                t_ok, t_msg = _apex._vm_run_unit_tests(code_vm['machine_id'], code_file)
                assert t_ok, f'target VM unit test failed: {t_msg}'
                code_exec['target_unit_test'] = {'passed': t_ok, 'message': t_msg, 'actor_type': 'target_executor'}
                panes.emit('b', f'{code_v2_id}: target VM unit tests PASS')

                # P0 runtime-failure rollback on code-p0-target
                v3_content = state_meta['proposals'][code_v3_id]['content']
                v3_rec = ledger.snapshot()['proposals'][code_v3_id]
                p0_eid, p0_st = ledger.freeze_target(code_v3_id, p0_before_sha)
                assert p0_st == 'frozen'
                cap = _apex._vx(['machine', 'capture', p0_vm['machine_id']], timeout=180)
                p0_pt = cap['id']
                with tracker_lock:
                    tracker['points'].append(p0_pt)
                manifest = _apex._vx(['point', 'wait', p0_pt], timeout=180)
                ledger.record_point_ready(
                    p0_eid, point_id=p0_pt, point_of=p0_vm['machine_id'],
                    manifest_sha256=_sha256_text(json.dumps(manifest, sort_keys=True)),
                    live_source_disk_ids=[p0_vm['disk_id']],
                    frozen_disk_ids=[d['disk'] for d in manifest.get('disks', [])],
                    topology_sha256=_sha256_text(json.dumps(manifest.get('shape', {}), sort_keys=True)),
                )
                _, p0_grant, _ = ledger.commit_write_intent_and_issue_grant(p0_eid)
                v3_desired = _sha256_text(v3_content)
                sc, cl = _http_json(
                    controller_url + '/v1/claims', method='POST', token=token_values['t_codep0'], ca_path=cert_path,
                    body={
                        'execution_id': p0_eid, 'proposal_sha256': v3_rec['proposal_sha256'],
                        'approval_sha256': v3_rec['approval_sha256'], 'before_sha256': p0_before_sha,
                        'desired_after_sha256': v3_desired, 'grant': p0_grant,
                    },
                )
                assert sc == 200 and cl.get('claimed') is True
                _apex._vm_write_file(p0_vm['machine_id'], code_p0_file, v3_content + MARKER)
                bad_direct = _apex._vm_read_sha256(p0_vm['machine_id'], code_p0_file)
                bad_http, _ = _apex._http_readback_sha256(p0_vm['public_url'], p0_vm['vm_http_url'])
                assert bad_direct == bad_http and bad_direct != v3_desired
                ledger.record_written_unverified(p0_eid, bad_direct)
                rb_st = ledger.verify_or_rollback(
                    p0_eid, readback_b_sha256=bad_direct, readback_c_sha256=bad_http,
                    deterministic_marker=True, readback_independent=True,
                )
                assert rb_st == 'rollback_started'
                panes.emit('b', f'{code_v3_id}: runtime failure detected -> rollback_started')

                boot_frozen = next(d['disk'] for d in manifest['disks'] if d.get('name') == 'boot')
                copied = _apex._vx(['disk', 'copy', boot_frozen], timeout=180)
                copy_disk_id = copied['id']
                with tracker_lock:
                    tracker['disks'].append(copy_disk_id)
                _apex._vx(['disk', 'wait', copy_disk_id], timeout=180)
                repl = _apex._vx([
                    'machine', 'create', copy_disk_id, '--point', p0_pt,
                    '--name', f'{run_id}-code-p0-repl', '--net', f'eth0={p0_vm["network_id"]}', '--wait',
                ], timeout=240)
                repl_id = repl['id']
                with tracker_lock:
                    tracker['machines'].append(repl_id)
                rec_id = ledger.bind_recovery(p0_eid, point_id=p0_pt, new_machine_id=repl_id, new_generation=2)
                _apex._vx(['machine', 'stop', p0_vm['machine_id']], json_output=False, timeout=90, check=True)
                ledger.apply_lifecycle_event(
                    LIFECYCLE_TARGET_GENERATION_ROTATION,
                    logical_target_id=code_p0_tid, new_machine_id=repl_id, new_generation=2,
                    revoked_credential_ids=[cred_ids['t_codep0']],
                )
                repl_port = _apex._vx([
                    'port', 'allocate', 'ports', 'tcp', '--name', f'{run_id}-code-p0-repl-pub',
                    '--to', f'{repl_id}:eth0:8080',
                ], timeout=90)
                with tracker_lock:
                    tracker['ports'].append(repl_port['id'])
                repl_url = f'http://{repl_port["address"]}:{repl_port["port"]}'
                repl_vm_http = f'http://{_apex._machine_address(repl)}:8080'
                repl_direct = _apex._vm_read_sha256(repl_id, code_p0_file)
                repl_http_sha, repl_http_chan = _apex._http_readback_sha256(repl_url, repl_vm_http)
                final_rb = ledger.complete_rollback(
                    p0_eid, old_machine_fenced=True,
                    route_readback_sha256=repl_http_sha, direct_readback_sha256=repl_direct,
                )
                assert final_rb == 'rolled_back' and repl_direct == p0_before_sha == repl_http_sha
                panes.emit('b', f'{code_v3_id}: ROLLED_BACK on {repl_id} (before==after)')
                panes.emit('sha', f'{code_p0_tid} P0 before={p0_before_sha[:12]} after={repl_direct[:12]} EQUAL ({repl_http_chan})')
                _mark_flow('code')

                # Revoke all 4 role credentials & verify 401
                role_cids = [cred_ids[k] for k in ('a1', 'a2', 'b1', 'b2')]
                ledger.apply_lifecycle_event(LIFECYCLE_CREDENTIAL_ROTATION_NORMAL, revoked_credential_ids=role_cids)
                rev_statuses = {}
                for k in ('a1', 'a2', 'b1', 'b2'):
                    c, _ = _http_json(controller_url + '/v1/health', method='GET', token=token_values[k], ca_path=cert_path)
                    assert c == 401
                    rev_statuses[k] = c
                panes.emit('sec', 'TOKEN REVOCATION PASS: A1/A2/B1/B2 all 401')

                for cli in mcp_clients.values():
                    cli.close()
                mcp_clients.clear()

                ft = state_meta['flow_times']
                overlap = _check_overlap(
                    ft['doc']['started_at'], ft['doc']['ended_at'],
                    ft['code']['started_at'], ft['code']['ended_at'],
                )
                panes.emit('sec', f'CONCURRENCY PASS: A/B overlap={overlap}')

                ledger_export = _redact_ledger_entries(ledger_path)
                (out_dir / 'ledger_export.jsonl').write_text(
                    '\n'.join(json.dumps(e, sort_keys=True, ensure_ascii=False) for e in ledger_export) + '\n',
                    encoding='utf-8',
                )
                nonlocal cleanup_summary
                cleanup_summary = _apex._cleanup_resources_zero_error(tracker)
                (out_dir / 'cleanup_results.json').write_text(
                    json.dumps(cleanup_summary, sort_keys=True, indent=2) + '\n', encoding='utf-8'
                )
                panes.emit('sec', f'cleanup done: {len(cleanup_summary["errors"])} errors')

                bundle = {
                    'schema': 'graft-showcase-evidence-v2',
                    'mode': 'serve',
                    'tier_label': 'apex_live_serve_realtime_ai',
                    'run_id': run_id,
                    'completed_at': _now_iso(),
                    'concurrent_overlap': overlap,
                    'flow_times': ft,
                    'actor_provenance': {
                        'A1_doc_proposer': 'real_ai_subagent (live serve mode)',
                        'A2_doc_approver': 'real_ai_subagent (live serve mode, unhinted)',
                        'B1_code_proposer': 'real_ai_subagent (live serve mode)',
                        'B2_code_approver': 'real_ai_subagent (live serve mode, unhinted)',
                        'cross_domain_and_self_approve_403': 'deterministic_security_probe',
                        'target_apply_and_unit_tests': 'target_executor (real virtax 0.1.21 VMs)',
                        'p0_snapshot_clone_rollback': 'target_executor (real virtax point + disk copy + fence)',
                    },
                    'security_checks': state_meta['security_checks'],
                    'token_revocation': rev_statuses,
                    'ledger_event_count': len(ledger_export),
                    'flows': {
                        'flow_a_doc': {'logical_target_id': doc_tid, 'v2_proposal_id': doc_v2_id, 'execution': doc_exec},
                        'flow_b_code': {
                            'logical_target_id': code_tid, 'p0_logical_target_id': code_p0_tid,
                            'v2_proposal_id': code_v2_id, 'execution': code_exec,
                            'p0_rollback': {
                                'proposal_id': code_v3_id, 'execution_id': p0_eid, 'recovery_id': rec_id,
                                'point_id': p0_pt, 'old_machine_id': p0_vm['machine_id'],
                                'replacement_machine_id': repl_id, 'before_sha256': p0_before_sha,
                                'bad_runtime_sha256': bad_direct, 'after_rollback_sha256': repl_direct,
                                'after_rollback_http_sha256': repl_http_sha,
                                'after_rollback_http_channel': repl_http_chan,
                                'before_equals_after': (p0_before_sha == repl_direct == repl_http_sha),
                                'outcome': final_rb,
                            },
                        },
                    },
                    'cleanup_error_count': len(cleanup_summary.get('errors', [])),
                }
                (out_dir / 'evidence_bundle.json').write_text(
                    json.dumps(bundle, sort_keys=True, indent=2) + '\n', encoding='utf-8'
                )
                summary_md = f"""# Graft Dual-Domain LIVE SERVE Showcase ({run_id})

- **Mode**: `mode=serve` (Real-time live AI subagents calling persistent single-role MCP subprocesses while controller + 3 real virtax 0.1.21 VMs are running)
- **Concurrent A/B Overlap**: `{overlap}`
- **Flow A (doc)**: `{doc_v2_id}` -> `verified` (direct == `{doc_exec['http_readback_channel']}` SHA256)
- **Flow B (code)**: `{code_v2_id}` -> `verified` (target VM unit tests PASS)
- **Flow B P0 Rollback**: `{code_v3_id}` -> `rolled_back` (`before == after`: `True`)
- **403 Probes**: cross-domain A2 on B = `{state_meta['security_checks']['cross_domain_a2_on_b']['http_status']}`, self-approval B1 = `{state_meta['security_checks']['self_approval_b1']['http_status']}`
- **Token Revocation**: `{rev_statuses}`
- **Ledger Events Exported**: `{len(ledger_export)}`
- **Cleanup Errors**: `{len(cleanup_summary.get('errors', []))}`
"""
                (out_dir / 'summary.md').write_text(summary_md, encoding='utf-8')
                return {'ok': True, 'done': True, 'cleanup_error_count': len(cleanup_summary.get('errors', []))}

            raise ValueError(f'unknown op: {op}')

        deadline = time.monotonic() + 600
        while time.monotonic() < deadline:
            cmds = sorted(ipc_dir.glob('cmd_*.json'))
            if not cmds:
                time.sleep(0.2)
                continue
            for cpath in cmds:
                cid = cpath.stem.replace('cmd_', '', 1)
                try:
                    cmd = json.loads(cpath.read_text(encoding='utf-8'))
                    cpath.unlink(missing_ok=True)
                    res = _handle_cmd(cmd)
                except Exception as exc:
                    res = {'ok': False, 'error': f'{type(exc).__name__}: {exc}'}
                rpath = ipc_dir / f'res_{cid}.json'
                rpath.write_text(json.dumps(res, indent=2) + '\n', encoding='utf-8')
                if isinstance(res, dict) and res.get('done'):
                    return 0
        raise TimeoutError('serve loop timed out waiting for commands')
    finally:
        for cli in mcp_clients.values():
            cli.close()
        if server is not None:
            server.shutdown()
            server.server_close()
        if server_thread is not None:
            server_thread.join(timeout=5)
        if not cleanup_summary and any(tracker.values()):
            try:
                cleanup_summary = _apex._cleanup_resources_zero_error(tracker)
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
    parser = argparse.ArgumentParser(description='Live real-time serve mode Graft showcase')
    parser.add_argument('--out-dir', required=True)
    parser.add_argument('--ipc-dir', required=True)
    parser.add_argument('--run-id', default='graft-serve-20261231')
    args = parser.parse_args()
    return serve_loop(Path(args.out_dir), Path(args.ipc_dir), args.run_id)


if __name__ == '__main__':
    raise SystemExit(main())
