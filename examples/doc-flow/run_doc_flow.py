#!/usr/bin/env python3
"""Doc-flow demo: a research/plan document goes through the same multiseat flow.

proposer seals doc v1 -> approver(DOC_X) rejects -> executing v1 is refused (STATE_CONFLICT)
-> proposer resubmits v2 (supersedes v1) -> approver scoped to another domain (DOC_Y) tries to
decide v2 over real HTTPS against the live controller -> 403 ROLE_OR_SCOPE
-> approver(DOC_X) approves v2 -> target frozen, point captured, grant issued
-> target writes the approved doc to disk -> two independent readbacks (direct exec + virtax port)
-> ledger verify -> verified.

Core contractdemo code is used unchanged (HEAD c0e24c1). Raw tokens never go to argv or results.
"""
import argparse, datetime as dt, json, os, secrets, ssl, sys
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, build_opener, HTTPSHandler

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO)); sys.path.insert(0, str(REPO / 'scripts'))
import importlib.util
spec = importlib.util.spec_from_file_location('p0demo', REPO / 'scripts' / 'run-multiseat-p0-demo.py')
p0 = importlib.util.module_from_spec(spec); spec.loader.exec_module(p0)

from contractdemo.core import canonical, digest, require
from contractdemo.multiseat_auth import CredentialRegistry, MultiseatError, check_private_path, read_scoped_token_file
from contractdemo.multiseat_ledger import MultiseatLedger
from contractdemo.multiseat_states import EXEC_VERIFIED
from contractdemo.real_protocol import LIMIT, NoRedirect
from contractdemo.vx_adapter import minimal_env, resource


def https_post(url, token, ca, body):
    req = Request(url, method='POST', data=canonical(body),
                  headers={'Connection': 'close', 'Content-Type': 'application/json',
                           'Authorization': 'Bearer ' + token})
    ctx = ssl.create_default_context(cafile=str(ca))
    try:
        with build_opener(NoRedirect(), HTTPSHandler(context=ctx)).open(req, timeout=10) as r:
            return r.status, json.loads(r.read(LIMIT).decode())
    except HTTPError as e:
        raw = e.read(LIMIT); e.close()
        try:
            return e.code, json.loads(raw.decode())
        except Exception:
            return e.code, {'error': 'HTTP_ERROR'}


def run(cfg):
    vx = Path(cfg['vx']); env = minimal_env()
    ledger = MultiseatLedger(cfg['ledger_file'])
    registry = CredentialRegistry.from_file(cfg['registry_file'])
    source = resource(cfg['source_machine'], 'mch')
    tid = cfg['logical_target_id']
    before = cfg['before_content']; before_sha = digest(before.encode())
    v1 = Path(cfg['doc_v1_file']).read_text(encoding='utf-8')
    v2 = Path(cfg['doc_v2_file']).read_text(encoding='utf-8')
    v2_sha = digest(v2.encode('utf-8'))
    now_utc = ledger._now_utc()
    exp = dt.datetime.strptime(now_utc, '%Y-%m-%dT%H:%M:%S.%fZ').replace(tzinfo=dt.timezone.utc) + dt.timedelta(minutes=10)
    exp_utc = exp.strftime('%Y-%m-%dT%H:%M:%S.') + f'{exp.microsecond:06d}Z'
    steps = []
    def step(name, **kw):
        steps.append(dict(step=name, at=p0._now_iso(), **kw))
        print('STEP ' + json.dumps(steps[-1], sort_keys=True), flush=True)

    prop = registry.authenticate_bearer('Bearer ' + read_scoped_token_file(cfg['proposer_token_file']), now_utc=now_utc, expected_run_id=cfg['run_id'])
    appx = registry.authenticate_bearer('Bearer ' + read_scoped_token_file(cfg['approver_token_file']), now_utc=now_utc, expected_run_id=cfg['run_id'])
    y_tok = read_scoped_token_file(cfg['approver_y_token_file'])
    tgt = {'logical_target_id': tid, 'machine_id': source, 'generation': 1, 'resource_id': cfg['resource_id']}

    v1_pid = cfg['proposal_id'] + '-v1'
    _, v1_sha, v1_rcpt = ledger.seal_proposal(prop, {'proposal_id': v1_pid, 'target': tgt, 'before_sha256': before_sha,
        'content': v1, 'failure_injection': 'none', 'rollback_authorized': True, 'proposal_nonce': secrets.token_hex(32)})
    step('doc_v1_sealed', proposal_id=v1_pid, proposal_sha256=v1_sha, doc_sha256=digest(v1.encode()), receipt=v1_rcpt)
    reason = cfg['reject_reason']
    _, rej_sha, rej_rcpt = ledger.decide_proposal(appx, v1_pid, {'proposal_sha256': v1_sha, 'decision': 'reject', 'reason': reason,
        'auto_rollback_authorized': True, 'approval_nonce': secrets.token_hex(32), 'not_before': now_utc, 'expires_at': exp_utc})
    step('doc_v1_rejected', reason=reason, rejection_sha256=rej_sha, receipt=rej_rcpt)
    code = None
    try:
        ledger.freeze_target(v1_pid, before_sha)
    except MultiseatError as e:
        code = e.code
    require(code == 'STATE_CONFLICT', f'v1 execute must be refused, got {code!r}')
    step('doc_v1_execute_refused', error_code=code)

    pid = cfg['proposal_id']
    _, v2p_sha, v2_rcpt = ledger.seal_proposal(prop, {'proposal_id': pid, 'supersedes_proposal_id': v1_pid, 'target': tgt,
        'before_sha256': before_sha, 'content': v2, 'failure_injection': 'none', 'rollback_authorized': True,
        'proposal_nonce': secrets.token_hex(32)})
    step('doc_v2_resubmitted', proposal_id=pid, supersedes=v1_pid, proposal_sha256=v2p_sha, doc_sha256=v2_sha, receipt=v2_rcpt)

    st, body = https_post(cfg['controller_url'].rstrip('/') + f'/v1/proposals/{pid}/decisions', y_tok, cfg['controller_ca'],
        {'proposal_sha256': v2p_sha, 'decision': 'approve', 'auto_rollback_authorized': True,
         'approval_nonce': secrets.token_hex(32), 'not_before': now_utc, 'expires_at': exp_utc})
    require(st == 403 and body.get('error') == 'ROLE_OR_SCOPE', f'cross-domain approve must be 403 ROLE_OR_SCOPE, got {st} {body}')
    step('cross_domain_approve_denied', approver_scope=cfg['approver_y_scope'], http_status=st, error=body.get('error'))

    _, a_sha, a_rcpt = ledger.decide_proposal(appx, pid, {'proposal_sha256': v2p_sha, 'decision': 'approve',
        'auto_rollback_authorized': True, 'approval_nonce': secrets.token_hex(32), 'not_before': now_utc, 'expires_at': exp_utc})
    step('doc_v2_approved', approval_sha256=a_sha, receipt=a_rcpt)

    src_info, _ = p0._vx_call(vx, ['machine', 'get', source], env=env)
    st, frozen, _ = p0._role_exec(vx, source, '/freeze', {}, env=env)
    require(st == 200 and frozen.get('sha256') == before_sha, 'freeze failed')
    eid, _ = ledger.freeze_target(pid, frozen['sha256'])
    step('target_frozen', execution_id=eid, before_sha256=before_sha)
    cap, _ = p0._vx_call(vx, ['machine', 'capture', source], env=env)
    point_id = resource(cap['id'], 'pnt')
    man, _ = p0._vx_call(vx, ['point', 'wait', point_id], env=env)
    require(man.get('ready') is True and man.get('of') == source, 'point not ready')
    topo = p0.stable_device_topology
    require(topo(man['shape']['devices']) == topo(src_info['shape']['devices']), 'topology changed')
    ledger.record_point_ready(eid, point_id=point_id, point_of=source, manifest_sha256=digest(canonical(man)),
        live_source_disk_ids=[d['disk'] for d in src_info['shape']['devices'] if d.get('kind') == 'block'],
        frozen_disk_ids=[d['disk'] for d in man['disks']], topology_sha256=digest(canonical(topo(man['shape']['devices']))))
    step('point_ready', point_id=point_id)
    g_rcpt, grant, _ = ledger.commit_write_intent_and_issue_grant(eid)
    step('grant_issued', receipt=g_rcpt)
    st, applied, _ = p0._role_exec(vx, source, '/apply', {'execution_id': eid, 'proposal_sha256': v2p_sha, 'approval_sha256': a_sha,
        'target': tid, 'before_sha256': before_sha, 'content': v2, 'injection': 'none', 'grant': grant}, env=env)
    del grant
    require(st == 200 and applied.get('applied') is True and applied['sha256'] == v2_sha, f'apply failed {st}')
    ledger.record_written_unverified(eid, applied['sha256'])
    step('doc_written', sha256=applied['sha256'])
    b_sha, _ = p0._direct_file_sha256(vx, source, '/srv/contract/current.txt', env=env)
    c = p0._public_read_status(cfg['route_url'].rstrip('/') + '/status', v2_sha)
    state = ledger.verify_or_rollback(eid, readback_b_sha256=b_sha, readback_c_sha256=c['sha256'])
    require(state == EXEC_VERIFIED, f'expected verified, got {state}')
    step('readback_verified', direct_exec_sha256=b_sha, virtax_port_sha256=c['sha256'], approved_doc_sha256=v2_sha, state=state)
    return {'run_id': cfg['run_id'], 'proposal_id': pid, 'execution_id': eid, 'point_id': point_id, 'source_machine': source,
            'doc_v1_sha256': digest(v1.encode()), 'doc_v2_sha256': v2_sha, 'final_state': state, 'steps': steps}


if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('--config', required=True); a = ap.parse_args()
    os.umask(0o077)
    cfg = json.loads(check_private_path(a.config).read_text(encoding='utf-8'))
    res = run(cfg)
    Path(cfg['results_out']).write_text(json.dumps(res, indent=2, sort_keys=True) + '\n')
    print('RESULT ' + json.dumps({k: res[k] for k in res if k != 'steps'}, sort_keys=True))
