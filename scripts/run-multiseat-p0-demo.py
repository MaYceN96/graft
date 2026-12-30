#!/usr/bin/env python3
"""Operator-run Item 1 orchestrator for multiseat claim + real write + P0 rollback.

Runs strictly on the operator host (the virtax host) with explicit `vx` binary and
minimal env allowlist. Raw tokens and one-time grants never enter argv, ledger,
or results JSON. Does NOT touch F33 or Item 2 (same-network 8080/status control).

Usage: python3 scripts/run-multiseat-p0-demo.py --config /PRIVATE/p0-demo.json
"""
import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError
from urllib.parse import urlparse
from urllib.request import Request, build_opener, HTTPSHandler

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from contractdemo.core import canonical, digest, require
from contractdemo.multiseat_auth import (
    CredentialRegistry,
    MultiseatError,
    check_private_path,
    generate_credential_id,
    read_scoped_token_file,
    token_verifier,
)
from contractdemo.multiseat_ledger import MultiseatLedger
from contractdemo.multiseat_role_service import MARKER
from contractdemo.multiseat_states import (
    LIFECYCLE_TARGET_GENERATION_ROTATION,
    EXEC_ROLLED_BACK,
    EXEC_ROLLBACK_STARTED,
)
from contractdemo.real_protocol import LIMIT, NoRedirect
from contractdemo.real_runner import stable_device_topology
from contractdemo.vx_adapter import minimal_env, resource, word


def _now_iso():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _vx_call(vx_path, args, *, input_bytes=None, json_flag=True, expect_json=True, timeout=30, env=None):
    argv = [str(vx_path), *args] + (['--json'] if json_flag else [])
    io = {'stdin': subprocess.DEVNULL} if input_bytes is None else {'input': input_bytes}
    res = subprocess.run(
        argv, shell=False, capture_output=True, timeout=timeout, env=env, check=False, **io
    )
    meta = {
        'argv': argv,
        'returncode': res.returncode,
        'stdout_sha256': hashlib.sha256(res.stdout).hexdigest(),
        'stderr_sha256': hashlib.sha256(res.stderr).hexdigest(),
        'at': _now_iso(),
    }
    if res.returncode != 0:
        raise RuntimeError(f'vx command failed ({res.returncode}): {args[:2]}')
    if not expect_json:
        return res.stdout.decode('utf-8', errors='replace'), meta
    return json.loads(res.stdout.decode('utf-8')), meta


def _role_exec(vx_path, machine, path, body=None, *, timeout=30, env=None):
    payload = canonical({'path': path, 'body': body})
    raw, meta = _vx_call(
        vx_path,
        ['machine', 'exec', resource(machine, 'mch'), '--input', '--no-terminal',
         '--cwd', '/app', '--', 'python3', '-m',
         'contractdemo.multiseat_role_service', 'request',
         '--config', '/run/multiseat/config.json'],
        input_bytes=payload,
        json_flag=False,
        timeout=timeout,
        env=env,
    )
    require(isinstance(raw, dict) and 'status' in raw and 'body' in raw, 'invalid role exec response')
    return raw['status'], raw['body'], meta


def _direct_file_sha256(vx_path, machine, file_path='/srv/contract/current.txt', *, env=None):
    obj, meta = _vx_call(
        vx_path,
        ['machine', 'exec', resource(machine, 'mch'), '--no-terminal', '--',
         'python3', '-c',
         f"import hashlib,json,pathlib;b=pathlib.Path({file_path!r}).read_bytes();"
         "print(json.dumps({'sha256':hashlib.sha256(b).hexdigest(),'size':len(b)}))"],
        json_flag=False,
        env=env,
    )
    return obj['sha256'], meta


def _public_read_status(url, expected_sha256, timeout=8):
    parsed = urlparse(url)
    require(parsed.scheme in {'http', 'https'} and not parsed.username and not parsed.password,
            'invalid public read URL')
    req = Request(
        url,
        headers={'Connection': 'close', 'Cache-Control': 'no-cache',
                 'X-Probe-Nonce': secrets.token_hex(16)},
    )
    with build_opener(NoRedirect()).open(req, timeout=timeout) as resp:
        raw = resp.read(LIMIT + 1)
        require(len(raw) <= LIMIT, 'public response too large')
        obj = json.loads(raw.decode('utf-8'))
    require(digest(obj['content'].encode('utf-8')) == obj['sha256'] == expected_sha256,
            'public readback SHA256 mismatch')
    return {
        'url': url,
        'sha256': obj['sha256'],
        'response_sha256': digest(raw),
        'connection_close': True,
        'at': _now_iso(),
    }


class ReplacementReadinessError(RuntimeError):
    """Raised when replacement readiness polling fails or times out before fence/route."""

    def __init__(self, reason, detail):
        self.reason = reason
        self.detail = dict(detail)
        super().__init__(
            f'{reason} after {detail.get("attempts", 0)} attempts; '
            f'last_status={detail.get("http_status")}; stop before fence/route'
        )


def _poll_replacement_health_from_inside(vx_path, replacement, *, expected_credential_id,
                                         expected_min_revision, env=None, max_wait_seconds=15.0,
                                         poll_interval=0.5):
    """Bounded readiness poll calling /health FROM INSIDE the replacement machine.

    Proves:
    - replacement can reach the controller over its own network,
    - replacement's role service actually restarted and loaded the NEW token from disk,
    - NOT a stale old token still cached in memory (checks credential_id == expected_credential_id).
    """
    deadline = time.monotonic() + max_wait_seconds
    last_detail = None
    attempts = 0
    while True:
        attempts += 1
        try:
            st, body, meta = _role_exec(vx_path, replacement, '/health', None, env=env)
            body_sha = digest(canonical(body))
            last_detail = {
                'source_machine': replacement,
                'command': 'vx machine exec <replacement> --input --no-terminal ... request /health',
                'at': meta['at'],
                'http_status': st,
                'body_sha256': body_sha,
                'credential_id': body.get('credential_id'),
                'machine_id': body.get('machine_id'),
                'registry_revision': body.get('registry_revision'),
                'attempts': attempts,
            }
            if (
                st == 200
                and body.get('role') == 'target'
                and body.get('credential_id') == expected_credential_id
                and body.get('machine_id') == replacement
                and (body.get('registry_revision') or 0) >= expected_min_revision
            ):
                return last_detail
        except Exception as err:
            last_detail = {
                'source_machine': replacement,
                'command': 'vx machine exec <replacement> --input --no-terminal ... request /health',
                'at': _now_iso(),
                'error_type': type(err).__name__,
                'attempts': attempts,
            }
        if time.monotonic() >= deadline:
            raise ReplacementReadinessError('replacement_readiness_timeout', last_detail)
        time.sleep(poll_interval)


def _controller_health_http(controller_url, token, ca_path, timeout=8):
    """Make a real HTTPS TLS GET /v1/health request to the running controller."""
    req = Request(
        controller_url.rstrip('/') + '/v1/health',
        method='GET',
        headers={'Connection': 'close', 'Authorization': 'Bearer ' + token},
    )
    ctx = ssl.create_default_context(cafile=str(ca_path))
    opener = build_opener(NoRedirect(), HTTPSHandler(context=ctx))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read(LIMIT).decode('utf-8'))
    except HTTPError as err:
        raw = err.read(LIMIT)
        err.close()
        try:
            body = json.loads(raw.decode('utf-8'))
        except Exception:
            body = {'error': 'HTTP_ERROR'}
        return err.code, body


def _register_new_target_in_registry(registry_file, *, new_machine_id, new_token,
                                     logical_target_id, run_id, subject, new_epoch,
                                     not_before, not_after):
    """Atomically append the replacement target credential into the live registry file."""
    reg_path = Path(registry_file)
    data = json.loads(reg_path.read_text(encoding='utf-8'))
    new_rev = int(data['revision']) + 1
    new_cid = generate_credential_id()
    entry = {
        'credential_id': new_cid,
        'subject': subject,
        'role': 'target',
        'run_id': run_id,
        'machine_id': new_machine_id,
        'allowed_target_ids': [logical_target_id],
        'credential_epoch': new_epoch,
        'verifier': token_verifier(new_token),
        'not_before': not_before,
        'not_after': not_after,
        'registry_revision': new_rev,
    }
    data['revision'] = new_rev
    data['credentials'].append(entry)
    tmp = reg_path.with_name(reg_path.name + '.new')
    with tmp.open('w', encoding='utf-8') as f:
        json.dump(data, f, sort_keys=True, indent=2)
        f.flush()
        os.fsync(f.fileno())
    tmp.chmod(0o600)
    os.replace(tmp, reg_path)
    fd = os.open(reg_path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return new_cid, new_rev


def _replacement_args(point_id, copies, networks, mounts, controller_url):
    args = ['machine', 'create', copies['boot'], '--point', resource(point_id, 'pnt')]
    for name in sorted(set(copies) - {'boot'}):
        mount = mounts.get(name)
        args += ['--block', name + '=' + copies[name] + (':' + mount if mount else '')]
    endpoint = urlparse(controller_url)
    ipaddress.IPv4Address(endpoint.hostname)
    require(endpoint.scheme == 'https' and endpoint.port, 'numeric IPv4 HTTPS callback required')
    for name, network in sorted(networks.items()):
        word(name)
        resource(network, 'net')
        args += [
            '--net', f'{name}={network}',
            '--egress', f'{name}=allow {endpoint.hostname}/32 tcp {endpoint.port}',
            '--egress', f'{name}=deny 0.0.0.0/0',
        ]
    return args + ['--wait']


def run_p0_demo(cfg, *, ledger, registry, vx_env=None, public_read_fn=None,
                new_target_token_file=None, registry_file=None, controller_ca=None,
                restart_replacement_fn=None):
    """Execute Item 1 end-to-end against off-machine ledger, live controller, and vx."""
    vx = Path(cfg['vx'])
    require(vx.is_absolute() and vx.is_file(), 'absolute vx binary required')
    env = minimal_env() if vx_env is None else dict(vx_env)
    read_public = _public_read_status if public_read_fn is None else public_read_fn

    source = resource(cfg['source_machine'], 'mch')
    route_id = resource(cfg['route'], 'prt')
    logical_target = cfg['logical_target_id']
    target_file = cfg.get('target_file', '/srv/contract/current.txt')
    before_content = cfg['before_content']
    before_sha = digest(before_content.encode('utf-8'))
    after_content = cfg['after_content']
    after_sha = digest(after_content.encode('utf-8'))
    injection = cfg.get('injection', 'append-marker-v1')
    require(injection == 'append-marker-v1', 'Item 1 expects deterministic append-marker-v1')
    route_port = int(cfg.get('route_port', 8080))
    now_utc = ledger._now_utc()
    exp_dt = dt.datetime.strptime(now_utc, '%Y-%m-%dT%H:%M:%S.%fZ').replace(
        tzinfo=dt.timezone.utc
    ) + dt.timedelta(minutes=10)
    exp_utc = exp_dt.strftime('%Y-%m-%dT%H:%M:%S.') + f'{exp_dt.microsecond:06d}Z'

    steps = []
    def step(name, **info):
        steps.append(dict(step=name, at=_now_iso(), **info))

    # 1. Authenticate roles from registry (no raw tokens stored in results)
    p_tok = read_scoped_token_file(cfg['proposer_token_file'])
    a_tok = read_scoped_token_file(cfg['approver_token_file'])
    old_t_tok = read_scoped_token_file(cfg['target_token_file'])
    proposer = registry.authenticate_bearer('Bearer ' + p_tok, now_utc=now_utc, expected_run_id=cfg['run_id'])
    approver = registry.authenticate_bearer('Bearer ' + a_tok, now_utc=now_utc, expected_run_id=cfg['run_id'])
    old_target = registry.authenticate_bearer('Bearer ' + old_t_tok, now_utc=now_utc, expected_run_id=cfg['run_id'])

    # 2a. Seal v1 -> approver rejects with fixed deterministic reason -> attempt to execute v1 denied.
    fixed_reject_reason = 'Review rejected v1: content requires revision before approval.'
    v1_pid = cfg.get('proposal_v1_id', cfg['proposal_id'] + '-v1')
    v1_content = cfg.get('rejected_content', 'draft-v1-needs-revision\n')
    prop_v1, p_v1_sha, seal_v1_rcpt = ledger.seal_proposal(proposer, {
        'proposal_id': v1_pid,
        'target': {
            'logical_target_id': logical_target,
            'machine_id': source,
            'generation': 1,
            'resource_id': cfg.get('resource_id', 'FILE_CONTRACT'),
        },
        'before_sha256': before_sha,
        'content': v1_content,
        'failure_injection': 'none',
        'rollback_authorized': True,
        'proposal_nonce': secrets.token_hex(32),
    })
    rej_v1, rej_v1_sha, rej_v1_rcpt = ledger.decide_proposal(approver, v1_pid, {
        'proposal_sha256': p_v1_sha,
        'decision': 'reject',
        'reason': fixed_reject_reason,
        'auto_rollback_authorized': True,
        'approval_nonce': secrets.token_hex(32),
        'not_before': now_utc,
        'expires_at': exp_utc,
    })
    require(rej_v1['decision'] == 'reject', 'v1 decision must be reject')
    step('seal_v1_and_reject', proposal_id=v1_pid, proposal_sha256=p_v1_sha,
         rejection_sha256=rej_v1_sha, reason=fixed_reject_reason,
         seal_receipt=seal_v1_rcpt, reject_receipt=rej_v1_rcpt)

    v1_denied_code = None
    try:
        ledger.freeze_target(v1_pid, before_sha)
    except MultiseatError as err:
        v1_denied_code = err.code
    require(v1_denied_code == 'STATE_CONFLICT',
            f'rejected v1 must be refused by freeze_target, got {v1_denied_code!r}')
    step('rejected_v1_execute_denied', proposal_id=v1_pid, error_code=v1_denied_code)

    # 2b. Resubmit v2 linked to rejected v1 -> approve v2.
    prop, p_sha, seal_rcpt = ledger.seal_proposal(proposer, {
        'proposal_id': cfg['proposal_id'],
        'supersedes_proposal_id': v1_pid,
        'target': {
            'logical_target_id': logical_target,
            'machine_id': source,
            'generation': 1,
            'resource_id': cfg.get('resource_id', 'FILE_CONTRACT'),
        },
        'before_sha256': before_sha,
        'content': after_content,
        'failure_injection': injection,
        'rollback_authorized': True,
        'proposal_nonce': secrets.token_hex(32),
    })
    app, a_sha, app_rcpt = ledger.decide_proposal(approver, cfg['proposal_id'], {
        'proposal_sha256': p_sha,
        'decision': 'approve',
        'auto_rollback_authorized': True,
        'approval_nonce': secrets.token_hex(32),
        'not_before': now_utc,
        'expires_at': exp_utc,
    })
    step('seal_and_approve', proposal_id=cfg['proposal_id'], supersedes_proposal_id=v1_pid,
         proposal_sha256=p_sha, approval_sha256=a_sha,
         seal_receipt=seal_rcpt, approval_receipt=app_rcpt)

    # 3. Source info + freeze
    src_info, _ = _vx_call(vx, ['machine', 'get', source], env=env)
    require(src_info.get('phase') == 'running', 'source machine not running')
    st, frozen, _ = _role_exec(vx, source, '/freeze', {}, env=env)
    require(st == 200 and frozen.get('frozen') is True and frozen.get('sha256') == before_sha,
            'target freeze failed or before_sha256 mismatch')
    eid, fst = ledger.freeze_target(cfg['proposal_id'], frozen['sha256'])
    require(fst == 'frozen', 'ledger freeze failed')
    step('freeze', execution_id=eid, source_machine=source, before_sha256=before_sha)

    # 4. P0 capture + manifest + stable topology check
    cap, _ = _vx_call(vx, ['machine', 'capture', source], env=env)
    point_id = resource(cap['id'], 'pnt')
    manifest, _ = _vx_call(vx, ['point', 'wait', point_id], env=env)
    require(manifest.get('ready') is True and manifest.get('of') == source, 'point not ready or wrong source')
    require(
        stable_device_topology(manifest['shape']['devices'])
        == stable_device_topology(src_info['shape']['devices']),
        'device topology changed during capture',
    )
    live_disk_ids = [d['disk'] for d in src_info['shape']['devices'] if d.get('kind') == 'block']
    frozen_disk_ids = [d['disk'] for d in manifest['disks']]
    topo_sha = digest(canonical(stable_device_topology(manifest['shape']['devices'])))
    ledger.record_point_ready(
        eid,
        point_id=point_id,
        point_of=source,
        manifest_sha256=digest(canonical(manifest)),
        live_source_disk_ids=live_disk_ids,
        frozen_disk_ids=frozen_disk_ids,
        topology_sha256=topo_sha,
    )
    step('point_ready', point_id=point_id, frozen_disk_ids=frozen_disk_ids,
         live_disk_ids=live_disk_ids, topology_sha256=topo_sha)

    # 5. Durable write_intent -> grant_issued (raw grant transient only)
    grant_rcpt, raw_grant, grant_exp = ledger.commit_write_intent_and_issue_grant(eid)
    step('write_intent_and_grant', grant_receipt=grant_rcpt, grant_expires_at=grant_exp)

    # 6. Target apply (claims write_attempted -> writes real file with deterministic marker)
    st, applied, _ = _role_exec(vx, source, '/apply', {
        'execution_id': eid,
        'proposal_sha256': p_sha,
        'approval_sha256': a_sha,
        'target': logical_target,
        'before_sha256': before_sha,
        'content': after_content,
        'injection': injection,
        'grant': raw_grant,
    }, env=env)
    require(st == 200 and applied.get('applied') is True, 'target apply failed')
    expected_injected_sha = digest((after_content + MARKER).encode('utf-8'))
    require(applied['sha256'] == expected_injected_sha, 'deterministic marker mismatch')
    ledger.record_written_unverified(eid, applied['sha256'])
    step('applied', after_sha256=applied['sha256'], desired_sha256=after_sha,
         injection=injection, attempt_receipt_id=applied.get('attempt_receipt_id'))

    # 7. Independent readbacks from TWO DISTINCT channels:
    #    Channel B: direct vx machine exec file read + local SHA256
    #    Channel C: fresh public HTTP connection (Connection: close)
    readback_b_sha, rb_meta = _direct_file_sha256(vx, source, target_file, env=env)
    readback_c = read_public(cfg['public_url'].rstrip('/') + '/status', expected_injected_sha)
    readback_c_sha = readback_c['sha256']
    require(readback_b_sha == expected_injected_sha, 'independent readback B != injected SHA')
    require(readback_c_sha == expected_injected_sha, 'independent readback C != injected SHA')
    vst = ledger.verify_or_rollback(
        eid,
        readback_b_sha256=readback_b_sha,
        readback_c_sha256=readback_c_sha,
        deterministic_marker=True,
    )
    require(vst == EXEC_ROLLBACK_STARTED, 'expected deterministic rollback_started')
    step('verify_failed_deterministic',
         readback_b={'channel': 'direct_exec', 'sha256': readback_b_sha, 'stdout_sha256': rb_meta['stdout_sha256']},
         readback_c=readback_c,
         state=vst)

    # 8. Copy all P0 disks and launch replacement machine (isolated egress from creation)
    copies = {}
    for disk in manifest['disks']:
        copied, _ = _vx_call(vx, ['disk', 'copy', disk['disk']], env=env)
        copy_id = resource(copied['id'], 'dsk')
        require(copy_id not in frozen_disk_ids, 'disk copy reused frozen disk ID')
        _vx_call(vx, ['disk', 'wait', copy_id], env=env)
        copies[disk['name']] = copy_id
    blocks = {d['name']: d for d in manifest['shape']['devices'] if d.get('kind') == 'block'}
    nets = {d['name']: d['network'] for d in manifest['shape']['devices'] if d.get('kind') == 'net'}
    mounts = {n: d['mountAt'] for n, d in blocks.items() if n != 'boot' and d.get('mountAt')}
    create_args = _replacement_args(point_id, copies, nets, mounts, cfg['controller_url'])
    created, _ = _vx_call(vx, create_args, env=env)
    replacement = resource(created['id'], 'mch')
    require(replacement != source, 'replacement must be a new machine ID')
    rep_info, _ = _vx_call(vx, ['machine', 'get', replacement], env=env)
    require(rep_info.get('phase') == 'running', 'replacement not running')
    recovery_id = ledger.bind_recovery(
        eid, point_id=point_id, new_machine_id=replacement, new_generation=2
    )
    rep_sha, _ = _direct_file_sha256(vx, replacement, target_file, env=env)
    require(rep_sha == before_sha, 'replacement file SHA != before_sha256')
    step('replacement_ready', replacement_machine=replacement, recovery_id=recovery_id,
         disk_copies=copies, replacement_sha256=rep_sha)

    # 9. Provision new target token on replacement, register in LIVE controller registry,
    #    restart replacement role service so memory drops old token, and verify real HTTP 200.
    require(new_target_token_file is not None, 'new_target_token_file required for replacement')
    require(registry_file is not None, 'registry_file required to register new target credential')
    require(controller_ca is not None, 'controller_ca required for real TLS verification')
    new_t_tok = read_scoped_token_file(new_target_token_file)
    _vx_call(vx, ['machine', 'fs', 'write', replacement, '/run/multiseat/token',
                  '--input', str(new_target_token_file), '--mode', '600'], env=env)
    new_cid, new_rev = _register_new_target_in_registry(
        registry_file,
        new_machine_id=replacement,
        new_token=new_t_tok,
        logical_target_id=logical_target,
        run_id=cfg['run_id'],
        subject=old_target.subject,
        new_epoch=old_target.credential_epoch + 1,
        not_before=now_utc,
        not_after=exp_utc,
    )
    if restart_replacement_fn is not None:
        restart_replacement_fn(replacement)
    else:
        _vx_call(vx, ['machine', 'exec', replacement, '--no-terminal', '--cwd', '/app', '--',
                      'python3', '-c',
                      "import os,signal,subprocess,sys,pathlib;"
                      "[os.kill(int(p.name),signal.SIGTERM) for p in pathlib.Path('/proc').iterdir() "
                      "if p.name.isdigit() and int(p.name)!=os.getpid() and "
                      "b'multiseat_role_service' in (p/'cmdline').read_bytes()];"
                      "subprocess.Popen([sys.executable,'-m','contractdemo.multiseat_role_service',"
                      "'launch','--config','/run/multiseat/config.json'])"],
                 json_flag=False, expect_json=False, env=env)
    # Bounded readiness polling FROM INSIDE the replacement machine (must see NEW credential_id).
    try:
        rep_inside_proof = _poll_replacement_health_from_inside(
            vx,
            replacement,
            expected_credential_id=new_cid,
            expected_min_revision=new_rev,
            env=env,
            max_wait_seconds=float(cfg.get('replacement_ready_timeout', 15.0)),
            poll_interval=float(cfg.get('replacement_ready_poll_interval', 0.3)),
        )
    except ReplacementReadinessError as err:
        step('replacement_readiness_failed', reason=err.reason, detail=err.detail)
        # Fail closed: append pending_review through MultiseatLedger transaction before re-raising.
        # Never retry mutations and never proceed to fence/route.
        ledger.mark_pending_review(eid, err.reason)
        raise
    step('replacement_credential_registered_and_verified',
         replacement_machine=replacement,
         new_credential_id=new_cid,
         registry_revision=new_rev,
         replacement_inside_proof=rep_inside_proof)

    # 10. Fence old machine BEFORE switching route
    _vx_call(vx, ['machine', 'stop', source, '--wait'], env=env)
    old_after, _ = _vx_call(vx, ['machine', 'get', source], env=env)
    require(old_after.get('phase') == 'stopped', 'old machine failed to stop')
    step('old_machine_fenced', source_machine=source, phase='stopped')

    # 11. Rotate target generation -> G=2 and revoke old target credential in ledger,
    #     then verify via a REAL HTTPS TLS request to the live controller that old token gets 401.
    ledger.apply_lifecycle_event(
        LIFECYCLE_TARGET_GENERATION_ROTATION,
        logical_target_id=logical_target,
        new_machine_id=replacement,
        new_generation=2,
        revoked_credential_ids=[old_target.credential_id],
    )
    old_http_code, old_http_body = _controller_health_http(cfg['controller_url'], old_t_tok, controller_ca)
    require(old_http_code == 401 and old_http_body.get('error') == 'AUTH_INVALID',
            f'old target credential NOT rejected by live controller: {old_http_code} {old_http_body}')
    step('old_credential_revoked', revoked_credential_id=old_target.credential_id,
         old_rejected_http_status=old_http_code, old_rejected_error=old_http_body.get('error'))

    # 12. Switch route + verify route get + fresh public readback C
    _vx_call(vx, ['port', 'route', route_id, '--to', f'{replacement}:eth0:{route_port}'], env=env)
    route_info, _ = _vx_call(vx, ['port', 'get', route_id], env=env)
    require(route_info.get('to') == {'machine': replacement, 'net': 'eth0', 'port': route_port},
            'route readback mismatch')
    pub = read_public(cfg['public_url'].rstrip('/') + '/status', before_sha)
    final_old, _ = _vx_call(vx, ['machine', 'get', source], env=env)
    require(final_old.get('phase') == 'stopped', 'old machine no longer stopped')
    final_state = ledger.complete_rollback(
        eid,
        old_machine_fenced=True,
        route_readback_sha256=pub['sha256'],
        direct_readback_sha256=rep_sha,
    )
    require(final_state == EXEC_ROLLED_BACK, 'complete_rollback did not reach rolled_back')
    step('route_switched_and_rolled_back', route_id=route_id, route_to=route_info['to'],
         public_readback=pub, final_state=final_state)

    return {
        'proposal_id': cfg['proposal_id'],
        'execution_id': eid,
        'point_id': point_id,
        'recovery_id': recovery_id,
        'source_machine': source,
        'replacement_machine': replacement,
        'before_sha256': before_sha,
        'injected_after_sha256': applied['sha256'],
        'final_public_sha256': pub['sha256'],
        'final_state': final_state,
        'old_machine_stopped': True,
        'old_credential_rejected_401': True,
        'steps': steps,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True)
    parser.add_argument('--mcp-role', choices=('proposer', 'approver'), default=None,
                        help='Run a single-role stdio MCP server instead of the P0 demo orchestrator.')
    args = parser.parse_args()
    os.umask(0o077)
    cfg = json.loads(check_private_path(args.config).read_text(encoding='utf-8'))
    if args.mcp_role is not None:
        from contractdemo.multiseat_mcp import SingleRoleMCPServer, validate_single_role_mcp_config
        validate_single_role_mcp_config(cfg, args.mcp_role)
        SingleRoleMCPServer(
            args.mcp_role,
            controller_url=cfg['controller_url'],
            controller_ca=cfg['controller_ca'],
            token_file=cfg['token_file'],
        ).serve_stdio()
        return
    ledger = MultiseatLedger(cfg['ledger_file'])
    registry = CredentialRegistry.from_file(cfg['registry_file'])
    result = run_p0_demo(
        cfg,
        ledger=ledger,
        registry=registry,
        new_target_token_file=cfg.get('new_target_token_file'),
        registry_file=cfg['registry_file'],
        controller_ca=cfg['controller_ca'],
    )
    if 'results_out' in cfg:
        out_path = Path(cfg['results_out'])
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
