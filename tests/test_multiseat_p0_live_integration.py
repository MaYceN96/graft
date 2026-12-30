"""Focused tests for the live-integration fixes:
1. Replacement machine new credential check FROM INSIDE replacement after real restart
   (distinguishing stale in-memory old token vs reloaded new token).
2. Restore ACK server-side observer wiring in controller.main() (missing, exception,
   mismatch, spoofed request body, direct POST /restore 403, valid independent match).

NOTE: All tests are local/FAKE_VX_ONLY/fake-observer tests, NOT real Virtax proofs.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import threading
import unittest

from contractdemo.core import digest
from contractdemo.multiseat_auth import (
    CredentialRegistry,
    generate_credential_id,
    generate_scoped_token,
    scan_for_secrets,
    token_verifier,
)
from contractdemo.multiseat_controller import MultiseatController, multiseat_tls_server
from contractdemo.multiseat_ledger import MultiseatLedger
from contractdemo.multiseat_role_service import MARKER, RoleService, _loopback_request, make_role_handler
from contractdemo.multiseat_states import (
    EXEC_PENDING_REVIEW,
    EXEC_ROLLED_BACK,
    EXEC_WRITES_RESTORED,
    PERMIT_VERIFIED_RESTORE,
)

_SCRIPT_PATH = Path(__file__).resolve().parents[1] / 'scripts' / 'run-multiseat-p0-demo.py'
_SPEC = importlib.util.spec_from_file_location('run_multiseat_p0_demo', _SCRIPT_PATH)
_DEMO = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_DEMO)

FAKE_VX = r'''#!/usr/bin/env python3
import hashlib, json, os, sys
from pathlib import Path
from urllib.request import Request, build_opener
from contractdemo.real_protocol import NoRedirect

state_path = Path(os.environ['FAKE_STATE'])
s = json.loads(state_path.read_text())
a = sys.argv[1:]
with open(os.environ['FAKE_ARGV'], 'a') as f:
    f.write(json.dumps(a) + '\n')
key = ' '.join(a[:2])
shape = s['shape']
manifest = s['manifest']

if key == 'machine get':
    phase = 'stopped' if a[2] == 'mch_TESTold' and s['stopped'] else 'running'
    print(json.dumps({'id': a[2], 'phase': phase, 'shape': shape}))
elif key == 'machine capture':
    print(json.dumps({'id': 'pnt_TESTp0', 'ready': False}))
elif key == 'point wait':
    print(json.dumps(manifest))
elif key == 'disk copy':
    print(json.dumps({'id': 'dsk_TESTcopyboot'}))
elif key == 'disk wait':
    print(json.dumps({'id': a[2], 'ready': True}))
elif key == 'machine create':
    print(json.dumps({'id': 'mch_TESTnew'}))
elif key == 'machine stop':
    s['stopped'] = True
    state_path.write_text(json.dumps(s))
    print(json.dumps({'id': a[2], 'phase': 'stopped'}))
elif key == 'machine fs':
    print(json.dumps({'ok': True}))
elif key == 'port route':
    s['to'] = 'mch_TESTnew'
    state_path.write_text(json.dumps(s))
    print(json.dumps({'id': a[2]}))
elif key == 'port get':
    print(json.dumps({'id': a[2], 'to': {'machine': s['to'], 'net': 'eth0', 'port': 8080}}))
elif key == 'machine exec' and '--input' in a:
    msg = json.load(sys.stdin)
    port = s['old_port'] if a[2] == 'mch_TESTold' else s['new_port']
    data = None if msg.get('body') is None else json.dumps(msg['body']).encode()
    req = Request(f'http://127.0.0.1:{port}' + msg['path'], data=data,
                  method='GET' if data is None else 'POST',
                  headers={'Content-Type': 'application/json', 'Connection': 'close'})
    with build_opener(NoRedirect()).open(req, timeout=8) as resp:
        print(json.dumps({'status': resp.status, 'body': json.loads(resp.read().decode())}))
elif key == 'machine exec':
    target_file = Path(s['old_file'] if a[2] == 'mch_TESTold' else s['new_file'])
    b = target_file.read_bytes()
    print(json.dumps({'sha256': hashlib.sha256(b).hexdigest(), 'size': len(b)}))
else:
    print(json.dumps({'error': 'unrecognized', 'argv': a}), file=sys.stderr)
    sys.exit(2)
'''


class P0LiveIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cert_tmp = tempfile.TemporaryDirectory(prefix='FAKE_VX_ONLY-live-tls-')
        root = Path(cls.cert_tmp.name)
        cls.cert, cls.key = root / 'cert.pem', root / 'tls.key'
        subprocess.run(
            ['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
             '-keyout', str(cls.key), '-out', str(cls.cert), '-days', '1',
             '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1'],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )

    @classmethod
    def tearDownClass(cls):
        cls.cert_tmp.cleanup()

    def test_item1_replacement_starts_with_old_token_reloads_new_token_on_restart(self):
        with tempfile.TemporaryDirectory(prefix='FAKE_VX_ONLY-rep-reload-') as name:
            root = Path(name)
            os.chmod(root, 0o700)
            nb = '2020-01-01T00:00:00.000000Z'
            na = '2035-01-01T00:00:00.000000Z'
            tokens = {r: generate_scoped_token() for r in ('p', 'a', 't', 't_new')}
            tok_files = {}
            for k, v in tokens.items():
                fp = root / f'{k}.tok'; fp.write_text(v); fp.chmod(0o600)
                tok_files[k] = fp
            old_t_cid = generate_credential_id()
            reg_path = root / 'registry.json'
            reg_path.write_text(json.dumps({
                'revision': 1,
                'credentials': [
                    {
                        'credential_id': generate_credential_id(), 'subject': 'subj-p', 'role': 'proposer',
                        'run_id': 'run-live', 'machine_id': 'mch_TESTp', 'allowed_target_ids': ['CONTRACT'],
                        'credential_epoch': 1, 'verifier': token_verifier(tokens['p']),
                        'not_before': nb, 'not_after': na, 'registry_revision': 1,
                    },
                    {
                        'credential_id': generate_credential_id(), 'subject': 'subj-a', 'role': 'approver',
                        'run_id': 'run-live', 'machine_id': 'mch_TESTa', 'allowed_target_ids': ['CONTRACT'],
                        'credential_epoch': 1, 'verifier': token_verifier(tokens['a']),
                        'not_before': nb, 'not_after': na, 'registry_revision': 1,
                    },
                    {
                        'credential_id': old_t_cid, 'subject': 'subj-t', 'role': 'target',
                        'run_id': 'run-live', 'machine_id': 'mch_TESTold', 'allowed_target_ids': ['CONTRACT'],
                        'credential_epoch': 1, 'verifier': token_verifier(tokens['t']),
                        'not_before': nb, 'not_after': na, 'registry_revision': 1,
                    },
                ],
            }))
            reg_path.chmod(0o600)
            reg = CredentialRegistry.from_file(reg_path)
            ledger = MultiseatLedger(root / 'ledger.jsonl')
            ledger.register_target('CONTRACT', 'mch_TESTold', 1)
            ctrl = MultiseatController(reg, ledger, expected_run_id='run-live', registry_file=str(reg_path))
            ctrl_srv = multiseat_tls_server(ctrl, '127.0.0.1', 0, str(self.cert), str(self.key))
            ctrl_url = f'https://127.0.0.1:{ctrl_srv.server_port}'
            ctrl_th = threading.Thread(target=ctrl_srv.serve_forever, daemon=True)
            ctrl_th.start()

            old_file = root / 'old.txt'; old_file.write_text('before\n')
            new_file = root / 'new.txt'; new_file.write_text('before\n')
            old_svc = RoleService({
                'role': 'target', 'token_file': str(tok_files['t']),
                'controller_url': ctrl_url, 'controller_ca': str(self.cert),
                'file': str(old_file), 'logical_target_id': 'CONTRACT',
            })
            # Fake replacement deliberately BOOTS holding the OLD token in memory!
            rep_svc = RoleService({
                'role': 'target', 'token_file': str(tok_files['t']),
                'controller_url': ctrl_url, 'controller_ca': str(self.cert),
                'file': str(new_file), 'logical_target_id': 'CONTRACT',
            })
            old_srv = ThreadingHTTPServer(('127.0.0.1', 0), make_role_handler(old_svc))
            old_th = threading.Thread(target=old_srv.serve_forever, daemon=True); old_th.start()
            rep_holder = {}
            rep_srv = ThreadingHTTPServer(('127.0.0.1', 0), make_role_handler(rep_svc))
            rep_th = threading.Thread(target=rep_srv.serve_forever, daemon=True); rep_th.start()
            rep_holder['srv'] = rep_srv; rep_holder['th'] = rep_th
            rep_port = rep_srv.server_port

            # Prove BEFORE restart: replacement holds OLD credential_id in memory
            pre_health = _loopback_request(rep_port, '/health')
            self.assertEqual(pre_health['status'], 200)
            self.assertEqual(pre_health['body']['credential_id'], old_t_cid)

            state_file = root / 'state.json'
            argv_file = root / 'argv.jsonl'
            state_file.write_text(json.dumps({
                'stopped': False, 'to': 'mch_TESTold',
                'old_port': old_srv.server_port, 'new_port': rep_port,
                'old_file': str(old_file), 'new_file': str(new_file),
                'shape': {'kind': 'oci', 'devices': [
                    {'kind': 'block', 'name': 'boot', 'disk': 'dsk_TESTliveboot'},
                    {'kind': 'net', 'name': 'eth0', 'network': 'net_TESTt'},
                ]},
                'manifest': {'id': 'pnt_TESTp0', 'of': 'mch_TESTold', 'ready': True, 'shape': {
                    'kind': 'oci', 'devices': [
                        {'kind': 'block', 'name': 'boot', 'disk': 'dsk_TESTfrozenboot'},
                        {'kind': 'net', 'name': 'eth0', 'network': 'net_TESTt'},
                    ],
                }, 'disks': [{'name': 'boot', 'disk': 'dsk_TESTfrozenboot'}]},
            }))

            class FakePublicRoute(BaseHTTPRequestHandler):
                def log_message(self, *args): pass
                def do_GET(self):
                    st = json.loads(state_file.read_text())
                    obj = rep_svc.snapshot() if st['to'] == 'mch_TESTnew' else old_svc.snapshot()
                    raw = json.dumps(obj).encode()
                    self.send_response(200)
                    self.send_header('Content-Length', str(len(raw)))
                    self.send_header('Connection', 'close')
                    self.end_headers()
                    self.wfile.write(raw)

            pub_srv = ThreadingHTTPServer(('127.0.0.1', 0), FakePublicRoute)
            pub_th = threading.Thread(target=pub_srv.serve_forever, daemon=True); pub_th.start()

            def real_restart_replacement(machine_id):
                self.assertEqual(machine_id, 'mch_TESTnew')
                # Shut down stale-token server and boot a NEW RoleService loading t_new.tok
                rep_holder['srv'].shutdown()
                rep_holder['th'].join(timeout=5)
                rep_holder['srv'].server_close()
                new_svc = RoleService({
                    'role': 'target', 'token_file': str(tok_files['t_new']),
                    'controller_url': ctrl_url, 'controller_ca': str(self.cert),
                    'file': str(new_file), 'logical_target_id': 'CONTRACT',
                })
                ns = ThreadingHTTPServer(('127.0.0.1', rep_port), make_role_handler(new_svc))
                nt = threading.Thread(target=ns.serve_forever, daemon=True); nt.start()
                rep_holder['srv'] = ns; rep_holder['th'] = nt

            vx = root / 'vx'; vx.write_text(FAKE_VX); vx.chmod(0o700)
            vx_env = {
                'PATH': os.environ['PATH'],
                'PYTHONPATH': str(Path(__file__).resolve().parents[1]),
                'FAKE_STATE': str(state_file),
                'FAKE_ARGV': str(argv_file),
            }
            cfg = {
                'vx': str(vx), 'run_id': 'run-live', 'proposal_id': 'prop-live-1',
                'source_machine': 'mch_TESTold', 'route': 'prt_TESTpub',
                'logical_target_id': 'CONTRACT',
                'before_content': 'before\n', 'after_content': 'after\n',
                'injection': 'append-marker-v1',
                'controller_url': ctrl_url,
                'public_url': f'http://127.0.0.1:{pub_srv.server_port}',
                'proposer_token_file': str(tok_files['p']),
                'approver_token_file': str(tok_files['a']),
                'target_token_file': str(tok_files['t']),
            }
            try:
                res = _DEMO.run_p0_demo(
                    cfg, ledger=ledger, registry=reg, vx_env=vx_env,
                    new_target_token_file=tok_files['t_new'],
                    registry_file=str(reg_path),
                    controller_ca=str(self.cert),
                    restart_replacement_fn=real_restart_replacement,
                )
                self.assertEqual(res['final_state'], EXEC_ROLLED_BACK)
                rep_step = next(s for s in res['steps'] if s['step'] == 'replacement_credential_registered_and_verified')
                proof = rep_step['replacement_inside_proof']
                self.assertEqual(proof['source_machine'], 'mch_TESTnew')
                self.assertEqual(proof['http_status'], 200)
                self.assertEqual(proof['credential_id'], rep_step['new_credential_id'])
                self.assertNotEqual(proof['credential_id'], old_t_cid)
                self.assertEqual(proof['registry_revision'], 2)
                self.assertEqual(len(proof['body_sha256']), 64)
            finally:
                for s, t in (
                    (pub_srv, pub_th),
                    (rep_holder['srv'], rep_holder['th']),
                    (old_srv, old_th),
                    (ctrl_srv, ctrl_th),
                ):
                    s.shutdown(); t.join(timeout=5); s.server_close()

    def test_item2_restore_ack_observer_cases_and_main_wiring(self):
        with tempfile.TemporaryDirectory(prefix='FAKE_VX_ONLY-ack-obs-') as name:
            root = Path(name)
            os.chmod(root, 0o700)
            nb = '2020-01-01T00:00:00.000000Z'
            na = '2035-01-01T00:00:00.000000Z'
            before_sha = digest(b'before\n')
            after_sha = digest(b'after\n')
            tokens = {r: generate_scoped_token() for r in ('p', 'a', 't')}
            tf_t = root / 't.tok'; tf_t.write_text(tokens['t']); tf_t.chmod(0o600)
            reg_path = root / 'registry.json'
            reg_path.write_text(json.dumps({
                'revision': 1,
                'credentials': [
                    {'credential_id': generate_credential_id(), 'subject': 'subj-p', 'role': 'proposer',
                     'run_id': 'run-ack', 'machine_id': 'mch_P', 'allowed_target_ids': ['CONTRACT'],
                     'credential_epoch': 1, 'verifier': token_verifier(tokens['p']),
                     'not_before': nb, 'not_after': na, 'registry_revision': 1},
                    {'credential_id': generate_credential_id(), 'subject': 'subj-a', 'role': 'approver',
                     'run_id': 'run-ack', 'machine_id': 'mch_A', 'allowed_target_ids': ['CONTRACT'],
                     'credential_epoch': 1, 'verifier': token_verifier(tokens['a']),
                     'not_before': nb, 'not_after': na, 'registry_revision': 1},
                    {'credential_id': generate_credential_id(), 'subject': 'subj-t', 'role': 'target',
                     'run_id': 'run-ack', 'machine_id': 'mch_T', 'allowed_target_ids': ['CONTRACT'],
                     'credential_epoch': 1, 'verifier': token_verifier(tokens['t']),
                     'not_before': nb, 'not_after': na, 'registry_revision': 1},
                ],
            }))
            reg_path.chmod(0o600)

            def prepare_verified(ledger_path):
                reg = CredentialRegistry.from_file(reg_path)
                lg = MultiseatLedger(ledger_path)
                lg.register_target('CONTRACT', 'mch_T', 1)
                pr = reg.authenticate_bearer('Bearer ' + tokens['p'])
                ap = reg.authenticate_bearer('Bearer ' + tokens['a'])
                tg = reg.authenticate_bearer('Bearer ' + tokens['t'])
                _, p_sha, _ = lg.seal_proposal(pr, {
                    'proposal_id': 'p-ack', 'target': {'logical_target_id': 'CONTRACT',
                    'machine_id': 'mch_T', 'generation': 1, 'resource_id': 'FILE'},
                    'before_sha256': before_sha, 'content': 'after\n',
                    'proposal_nonce': secrets.token_hex(32),
                })
                _, a_sha, _ = lg.decide_proposal(ap, 'p-ack', {
                    'proposal_sha256': p_sha, 'decision': 'approve',
                    'auto_rollback_authorized': False, 'approval_nonce': secrets.token_hex(32),
                    'not_before': nb, 'expires_at': na,
                })
                eid, _ = lg.freeze_target('p-ack', before_sha)
                lg.record_point_ready(eid, point_id='pnt_ack', point_of='mch_T',
                                      manifest_sha256=digest(b'm'), live_source_disk_ids=['dsk_l'],
                                      frozen_disk_ids=['dsk_f'], topology_sha256=digest(b't'))
                _, raw_g, _ = lg.commit_write_intent_and_issue_grant(eid)
                lg.claim_grant(tg, {'execution_id': eid, 'proposal_sha256': p_sha,
                                    'approval_sha256': a_sha, 'before_sha256': before_sha,
                                    'desired_after_sha256': after_sha, 'grant': raw_g})
                lg.record_written_unverified(eid, after_sha)
                lg.verify_or_rollback(eid, readback_b_sha256=after_sha, readback_c_sha256=after_sha)
                pm_id, _ = lg.issue_permit(eid, permit_kind=PERMIT_VERIFIED_RESTORE,
                                           machine_id='mch_T', generation=1, expected_sha256=after_sha)
                return reg, lg, pm_id

            # Sub-cases: missing, exception, mismatch -> pending_review & frozen stays True
            def boom(_p, _m, _g):
                raise RuntimeError('observer down')

            for label, obs in (
                ('missing', None),
                ('exception', boom),
                ('mismatch', lambda _p, _m, _g: {'sha256': before_sha, 'independent': True}),
            ):
                reg, lg, pm_id = prepare_verified(root / f'lg-{label}.jsonl')
                ctrl = MultiseatController(reg, lg, expected_run_id='run-ack', post_ack_readback_provider=obs)
                cs = multiseat_tls_server(ctrl, '127.0.0.1', 0, str(self.cert), str(self.key))
                ct = threading.Thread(target=cs.serve_forever, daemon=True); ct.start()
                cf = root / f'f-{label}.txt'; cf.write_text('after\n')
                svc = RoleService({
                    'role': 'target', 'token_file': str(tf_t),
                    'controller_url': f'https://127.0.0.1:{cs.server_port}',
                    'controller_ca': str(self.cert), 'file': str(cf), 'logical_target_id': 'CONTRACT',
                })
                ts = ThreadingHTTPServer(('127.0.0.1', 0), make_role_handler(svc))
                tt = threading.Thread(target=ts.serve_forever, daemon=True); tt.start()
                try:
                    # Direct POST /restore remains 403 and frozen=True
                    r_dir = _loopback_request(ts.server_port, '/restore', {})
                    self.assertEqual(r_dir['status'], 403, label)
                    self.assertTrue(svc.frozen, label)
                    # Body-spoofed second_readback_sha256 is ignored -> pending_review & frozen=True
                    r_ack = _loopback_request(ts.server_port, '/restore/ack', {
                        'permit_id': pm_id, 'kind': PERMIT_VERIFIED_RESTORE,
                        'machine_id': 'mch_T', 'generation': 1,
                        'before_sha256': before_sha, 'actual_sha256': after_sha,
                        'frozen': False, 'second_readback_sha256': after_sha,
                    })
                    self.assertEqual((r_ack['status'], r_ack['body']['state']), (200, EXEC_PENDING_REVIEW), label)
                    self.assertTrue(svc.frozen, label)
                finally:
                    ts.shutdown(); tt.join(timeout=5); ts.server_close()
                    cs.shutdown(); ct.join(timeout=5); cs.server_close()

            # Positive case via real controller.main() + post_ack_observer command config
            lg_ok_path = root / 'lg-ok.jsonl'
            _, _, pm_ok = prepare_verified(lg_ok_path)
            obs_script = root / 'obs.py'
            obs_script.write_text(
                'import json,sys\n'
                'sys.stdin.read()\n'
                f'print(json.dumps({{"sha256":{after_sha!r},"independent":True}}))\n'
            )
            obs_script.chmod(0o700)
            ctrl_cfg = root / 'ctrl.json'
            ctrl_cfg.write_text(json.dumps({
                'bind': '127.0.0.1', 'port': 0,
                'registry_file': str(reg_path), 'ledger_file': str(lg_ok_path),
                'tls_cert': str(self.cert), 'tls_key': str(self.key), 'run_id': 'run-ack',
                'post_ack_observer': {'type': 'command', 'argv': [sys.executable, str(obs_script)]},
            }))
            ctrl_cfg.chmod(0o600)
            proc = subprocess.Popen(
                [sys.executable, '-m', 'contractdemo.multiseat_controller', '--config', str(ctrl_cfg)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                ready = json.loads(proc.stdout.readline())
                cf_ok = root / 'f-ok.txt'; cf_ok.write_text('after\n')
                svc_ok = RoleService({
                    'role': 'target', 'token_file': str(tf_t),
                    'controller_url': f"https://127.0.0.1:{ready['port']}",
                    'controller_ca': str(self.cert), 'file': str(cf_ok), 'logical_target_id': 'CONTRACT',
                })
                r_ok_code, r_ok_body = svc_ok.unfreeze_via_ack({
                    'permit_id': pm_ok, 'kind': PERMIT_VERIFIED_RESTORE,
                    'machine_id': 'mch_T', 'generation': 1,
                    'before_sha256': before_sha, 'actual_sha256': after_sha, 'frozen': False,
                })
                self.assertEqual((r_ok_code, r_ok_body['state']), (200, EXEC_WRITES_RESTORED))
                self.assertFalse(svc_ok.frozen)
            finally:
                proc.terminate(); proc.wait(timeout=5)
                if proc.stdout: proc.stdout.close()
                if proc.stderr: proc.stderr.close()

    def test_runbook_uses_port_release_not_remove(self):
        runbook = (Path(__file__).resolve().parents[1] / 'docs' / 'multiseat-p0-runbook.md').read_text(encoding='utf-8')
        self.assertNotIn('vx port remove', runbook)
        self.assertIn('vx port release', runbook)
        self.assertIn('vx port route <new_prt_id>', runbook)

    def test_replacement_stale_credential_timeout_records_pending_review_no_fence_or_route(self):
        with tempfile.TemporaryDirectory(prefix='FAKE_VX_ONLY-rep-timeout-') as name:
            root = Path(name)
            os.chmod(root, 0o700)
            nb = '2020-01-01T00:00:00.000000Z'
            na = '2035-01-01T00:00:00.000000Z'
            tokens = {r: generate_scoped_token() for r in ('p', 'a', 't', 't_new')}
            tok_files = {}
            for k, v in tokens.items():
                fp = root / f'{k}.tok'; fp.write_text(v); fp.chmod(0o600)
                tok_files[k] = fp
            old_t_cid = generate_credential_id()
            reg_path = root / 'registry.json'
            reg_path.write_text(json.dumps({
                'revision': 1,
                'credentials': [
                    {'credential_id': generate_credential_id(), 'subject': 'subj-p', 'role': 'proposer',
                     'run_id': 'run-to', 'machine_id': 'mch_TESTp', 'allowed_target_ids': ['CONTRACT'],
                     'credential_epoch': 1, 'verifier': token_verifier(tokens['p']),
                     'not_before': nb, 'not_after': na, 'registry_revision': 1},
                    {'credential_id': generate_credential_id(), 'subject': 'subj-a', 'role': 'approver',
                     'run_id': 'run-to', 'machine_id': 'mch_TESTa', 'allowed_target_ids': ['CONTRACT'],
                     'credential_epoch': 1, 'verifier': token_verifier(tokens['a']),
                     'not_before': nb, 'not_after': na, 'registry_revision': 1},
                    {'credential_id': old_t_cid, 'subject': 'subj-t', 'role': 'target',
                     'run_id': 'run-to', 'machine_id': 'mch_TESTold', 'allowed_target_ids': ['CONTRACT'],
                     'credential_epoch': 1, 'verifier': token_verifier(tokens['t']),
                     'not_before': nb, 'not_after': na, 'registry_revision': 1},
                ],
            }))
            reg_path.chmod(0o600)
            reg = CredentialRegistry.from_file(reg_path)
            ledger = MultiseatLedger(root / 'ledger.jsonl')
            ledger.register_target('CONTRACT', 'mch_TESTold', 1)
            ctrl = MultiseatController(reg, ledger, expected_run_id='run-to', registry_file=str(reg_path))
            ctrl_srv = multiseat_tls_server(ctrl, '127.0.0.1', 0, str(self.cert), str(self.key))
            ctrl_url = f'https://127.0.0.1:{ctrl_srv.server_port}'
            ctrl_th = threading.Thread(target=ctrl_srv.serve_forever, daemon=True); ctrl_th.start()

            old_file = root / 'old.txt'; old_file.write_text('before\n')
            new_file = root / 'new.txt'; new_file.write_text('before\n')
            old_svc = RoleService({
                'role': 'target', 'token_file': str(tok_files['t']),
                'controller_url': ctrl_url, 'controller_ca': str(self.cert),
                'file': str(old_file), 'logical_target_id': 'CONTRACT',
            })
            # Replacement deliberately keeps the STALE old token even after restart call
            rep_svc = RoleService({
                'role': 'target', 'token_file': str(tok_files['t']),
                'controller_url': ctrl_url, 'controller_ca': str(self.cert),
                'file': str(new_file), 'logical_target_id': 'CONTRACT',
            })
            old_srv = ThreadingHTTPServer(('127.0.0.1', 0), make_role_handler(old_svc))
            old_th = threading.Thread(target=old_srv.serve_forever, daemon=True); old_th.start()
            rep_srv = ThreadingHTTPServer(('127.0.0.1', 0), make_role_handler(rep_svc))
            rep_th = threading.Thread(target=rep_srv.serve_forever, daemon=True); rep_th.start()

            state_file = root / 'state.json'
            argv_file = root / 'argv.jsonl'
            state_file.write_text(json.dumps({
                'stopped': False, 'to': 'mch_TESTold',
                'old_port': old_srv.server_port, 'new_port': rep_srv.server_port,
                'old_file': str(old_file), 'new_file': str(new_file),
                'shape': {'kind': 'oci', 'devices': [
                    {'kind': 'block', 'name': 'boot', 'disk': 'dsk_TESTliveboot'},
                    {'kind': 'net', 'name': 'eth0', 'network': 'net_TESTt'},
                ]},
                'manifest': {'id': 'pnt_TESTp0', 'of': 'mch_TESTold', 'ready': True, 'shape': {
                    'kind': 'oci', 'devices': [
                        {'kind': 'block', 'name': 'boot', 'disk': 'dsk_TESTfrozenboot'},
                        {'kind': 'net', 'name': 'eth0', 'network': 'net_TESTt'},
                    ],
                }, 'disks': [{'name': 'boot', 'disk': 'dsk_TESTfrozenboot'}]},
            }))

            class FakePublicRoute(BaseHTTPRequestHandler):
                def log_message(self, *args): pass
                def do_GET(self):
                    raw = json.dumps(old_svc.snapshot()).encode()
                    self.send_response(200)
                    self.send_header('Content-Length', str(len(raw)))
                    self.send_header('Connection', 'close')
                    self.end_headers()
                    self.wfile.write(raw)

            pub_srv = ThreadingHTTPServer(('127.0.0.1', 0), FakePublicRoute)
            pub_th = threading.Thread(target=pub_srv.serve_forever, daemon=True); pub_th.start()
            vx = root / 'vx'; vx.write_text(FAKE_VX); vx.chmod(0o700)
            vx_env = {
                'PATH': os.environ['PATH'],
                'PYTHONPATH': str(Path(__file__).resolve().parents[1]),
                'FAKE_STATE': str(state_file),
                'FAKE_ARGV': str(argv_file),
            }
            cfg = {
                'vx': str(vx), 'run_id': 'run-to', 'proposal_id': 'prop-to-1',
                'source_machine': 'mch_TESTold', 'route': 'prt_TESTpub',
                'logical_target_id': 'CONTRACT',
                'before_content': 'before\n', 'after_content': 'after\n',
                'injection': 'append-marker-v1',
                'controller_url': ctrl_url,
                'public_url': f'http://127.0.0.1:{pub_srv.server_port}',
                'proposer_token_file': str(tok_files['p']),
                'approver_token_file': str(tok_files['a']),
                'target_token_file': str(tok_files['t']),
                'replacement_ready_timeout': 0.8,
                'replacement_ready_poll_interval': 0.2,
            }
            try:
                with self.assertRaises(_DEMO.ReplacementReadinessError) as ctx:
                    _DEMO.run_p0_demo(
                        cfg, ledger=ledger, registry=reg, vx_env=vx_env,
                        new_target_token_file=tok_files['t_new'],
                        registry_file=str(reg_path),
                        controller_ca=str(self.cert),
                        restart_replacement_fn=lambda _m: None,
                    )
                self.assertEqual(ctx.exception.reason, 'replacement_readiness_timeout')
                self.assertEqual(ctx.exception.detail['credential_id'], old_t_cid)
                self.assertGreaterEqual(ctx.exception.detail['attempts'], 1)
                snap = ledger.snapshot()
                eid = snap['proposals']['prop-to-1']['execution_id']
                ex = snap['executions'][eid]
                self.assertEqual(ex['state'], EXEC_PENDING_REVIEW)
                self.assertEqual(ex['pending_reason'], 'replacement_readiness_timeout')
                self.assertTrue(ex['grant_revoked'])
                calls = [json.loads(line) for line in argv_file.read_text().splitlines()]
                self.assertFalse(any(c[:2] == ['machine', 'stop'] for c in calls))
                self.assertFalse(any(c[:2] == ['port', 'route'] for c in calls))
            finally:
                for s, t in ((pub_srv, pub_th), (rep_srv, rep_th), (old_srv, old_th), (ctrl_srv, ctrl_th)):
                    s.shutdown(); t.join(timeout=5); s.server_close()


if __name__ == '__main__':
    unittest.main()
