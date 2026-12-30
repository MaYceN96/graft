"""Local FAKE_VX_ONLY development self-tests for Item 1 (claim + real write + P0 rollback).

NOTE: Local tests are developer self-tests ONLY and do NOT attest real Virtax P0 execution.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import secrets
import subprocess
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
from contractdemo.multiseat_states import EXEC_PENDING_REVIEW, EXEC_ROLLED_BACK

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


class MultiseatP0DemoLocalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cert_tmp = tempfile.TemporaryDirectory(prefix='FAKE_VX_ONLY-p0-tls-')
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

    def test_FAKE_VX_ONLY_apply_refuses_write_when_claim_rejected(self):
        with tempfile.TemporaryDirectory(prefix='FAKE_VX_ONLY-apply-deny-') as name:
            root = Path(name)
            tok_t = generate_scoped_token()
            nb = '2020-01-01T00:00:00.000000Z'
            na = '2035-01-01T00:00:00.000000Z'
            reg = CredentialRegistry([{
                'credential_id': generate_credential_id(), 'subject': 'subj-t', 'role': 'target',
                'run_id': 'run-deny', 'machine_id': 'mch_TESTold', 'allowed_target_ids': ['CONTRACT'],
                'credential_epoch': 1, 'verifier': token_verifier(tok_t),
                'not_before': nb, 'not_after': na, 'registry_revision': 1,
            }], revision=1)
            ledger = MultiseatLedger(root / 'ledger.jsonl')
            ctrl = MultiseatController(reg, ledger, expected_run_id='run-deny')
            srv = multiseat_tls_server(ctrl, '127.0.0.1', 0, str(self.cert), str(self.key))
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                tf = root / 't.tok'; tf.write_text(tok_t); tf.chmod(0o600)
                cfile = root / 'current.txt'; cfile.write_text('before\n')
                svc = RoleService({
                    'role': 'target', 'token_file': str(tf),
                    'controller_url': f'https://127.0.0.1:{srv.server_port}',
                    'controller_ca': str(self.cert),
                    'file': str(cfile), 'logical_target_id': 'CONTRACT',
                })
                code, resp = svc.apply({
                    'execution_id': 'exec_missing',
                    'proposal_sha256': '0' * 64,
                    'approval_sha256': '0' * 64,
                    'target': 'CONTRACT',
                    'before_sha256': digest(b'before\n'),
                    'content': 'after\n',
                    'injection': 'append-marker-v1',
                    'grant': 'invalid-grant',
                })
                self.assertEqual(code, 409)
                self.assertFalse(resp['applied'])
                # File MUST remain completely untouched
                self.assertEqual(cfile.read_text(), 'before\n')
            finally:
                srv.shutdown(); th.join(timeout=5); srv.server_close()

    def test_FAKE_VX_ONLY_full_claim_write_p0_rollback_flow(self):
        with tempfile.TemporaryDirectory(prefix='FAKE_VX_ONLY-p0-flow-') as name:
            root = Path(name)
            nb = '2020-01-01T00:00:00.000000Z'
            na = '2035-01-01T00:00:00.000000Z'
            tokens = {r: generate_scoped_token() for r in ('p', 'a', 't', 't_new')}
            tok_files = {}
            for k, v in tokens.items():
                fp = root / f'{k}.tok'; fp.write_text(v); fp.chmod(0o600)
                tok_files[k] = fp

            reg_path = root / 'registry.json'
            reg_data = {
                'revision': 1,
                'credentials': [
                    {
                        'credential_id': generate_credential_id(), 'subject': 'subj-p', 'role': 'proposer',
                        'run_id': 'run-p0', 'machine_id': 'mch_TESTp', 'allowed_target_ids': ['CONTRACT'],
                        'credential_epoch': 1, 'verifier': token_verifier(tokens['p']),
                        'not_before': nb, 'not_after': na, 'registry_revision': 1,
                    },
                    {
                        'credential_id': generate_credential_id(), 'subject': 'subj-a', 'role': 'approver',
                        'run_id': 'run-p0', 'machine_id': 'mch_TESTa', 'allowed_target_ids': ['CONTRACT'],
                        'credential_epoch': 1, 'verifier': token_verifier(tokens['a']),
                        'not_before': nb, 'not_after': na, 'registry_revision': 1,
                    },
                    {
                        'credential_id': generate_credential_id(), 'subject': 'subj-t', 'role': 'target',
                        'run_id': 'run-p0', 'machine_id': 'mch_TESTold', 'allowed_target_ids': ['CONTRACT'],
                        'credential_epoch': 1, 'verifier': token_verifier(tokens['t']),
                        'not_before': nb, 'not_after': na, 'registry_revision': 1,
                    },
                ],
            }
            reg_path.write_text(json.dumps(reg_data))
            reg_path.chmod(0o600)
            os.chmod(root, 0o700)
            reg = CredentialRegistry.from_file(reg_path)
            ledger = MultiseatLedger(root / 'ledger.jsonl')
            ledger.register_target('CONTRACT', 'mch_TESTold', 1)
            ctrl = MultiseatController(
                reg, ledger, expected_run_id='run-p0', registry_file=str(reg_path)
            )
            ctrl_srv = multiseat_tls_server(ctrl, '127.0.0.1', 0, str(self.cert), str(self.key))
            ctrl_url = f'https://127.0.0.1:{ctrl_srv.server_port}'
            servers = [(ctrl_srv, threading.Thread(target=ctrl_srv.serve_forever, daemon=True))]
            servers[0][1].start()

            old_file = root / 'old.txt'; old_file.write_text('before\n')
            new_file = root / 'new.txt'; new_file.write_text('before\n')
            old_svc = RoleService({
                'role': 'target', 'token_file': str(tok_files['t']),
                'controller_url': ctrl_url, 'controller_ca': str(self.cert),
                'file': str(old_file), 'logical_target_id': 'CONTRACT',
            })
            new_svc = RoleService({
                'role': 'target', 'token_file': str(tok_files['t_new']),
                'controller_url': ctrl_url, 'controller_ca': str(self.cert),
                'file': str(new_file), 'logical_target_id': 'CONTRACT',
            })
            for svc in (old_svc, new_svc):
                s = ThreadingHTTPServer(('127.0.0.1', 0), make_role_handler(svc))
                t = threading.Thread(target=s.serve_forever, daemon=True)
                t.start()
                servers.append((s, t))
            old_port, new_port = servers[1][0].server_port, servers[2][0].server_port

            state_file = root / 'state.json'
            argv_file = root / 'argv.jsonl'
            shape = {
                'kind': 'oci',
                'devices': [
                    {'kind': 'block', 'name': 'boot', 'disk': 'dsk_TESTliveboot'},
                    {'kind': 'net', 'name': 'eth0', 'network': 'net_TESTt'},
                ],
            }
            manifest = {
                'id': 'pnt_TESTp0', 'of': 'mch_TESTold', 'ready': True, 'shape': {
                    'kind': 'oci',
                    'devices': [
                        {'kind': 'block', 'name': 'boot', 'disk': 'dsk_TESTfrozenboot'},
                        {'kind': 'net', 'name': 'eth0', 'network': 'net_TESTt'},
                    ],
                },
                'disks': [{'name': 'boot', 'disk': 'dsk_TESTfrozenboot'}],
            }
            state_file.write_text(json.dumps({
                'stopped': False, 'to': 'mch_TESTold',
                'old_port': old_port, 'new_port': new_port,
                'old_file': str(old_file), 'new_file': str(new_file),
                'shape': shape, 'manifest': manifest,
            }))

            class FakePublicRoute(BaseHTTPRequestHandler):
                def log_message(self, *args): pass
                def do_GET(self):
                    st = json.loads(state_file.read_text())
                    obj = new_svc.snapshot() if st['to'] == 'mch_TESTnew' else old_svc.snapshot()
                    raw = json.dumps(obj).encode()
                    self.send_response(200)
                    self.send_header('Content-Length', str(len(raw)))
                    self.send_header('Connection', 'close')
                    self.end_headers()
                    self.wfile.write(raw)

            pub_srv = ThreadingHTTPServer(('127.0.0.1', 0), FakePublicRoute)
            pub_th = threading.Thread(target=pub_srv.serve_forever, daemon=True)
            pub_th.start()
            servers.append((pub_srv, pub_th))

            vx = root / 'vx'; vx.write_text(FAKE_VX); vx.chmod(0o700)
            vx_env = {
                'PATH': os.environ['PATH'],
                'PYTHONPATH': str(Path(__file__).resolve().parents[1]),
                'FAKE_STATE': str(state_file),
                'FAKE_ARGV': str(argv_file),
            }
            cfg = {
                'vx': str(vx),
                'run_id': 'run-p0',
                'proposal_id': 'prop-p0-1',
                'source_machine': 'mch_TESTold',
                'route': 'prt_TESTpub',
                'logical_target_id': 'CONTRACT',
                'before_content': 'before\n',
                'after_content': 'after\n',
                'injection': 'append-marker-v1',
                'controller_url': ctrl_url,
                'public_url': f'http://127.0.0.1:{pub_srv.server_port}',
                'proposer_token_file': str(tok_files['p']),
                'approver_token_file': str(tok_files['a']),
                'target_token_file': str(tok_files['t']),
            }
            restarted = []
            try:
                # Direct unguarded POST /restore shortcut must be rejected (403) and keep frozen=True.
                denied = _loopback_request(old_port, '/restore', {'expected_sha256': digest(b'before\n')})
                self.assertEqual(denied['status'], 403)
                self.assertTrue(old_svc.frozen)

                result = _DEMO.run_p0_demo(
                    cfg, ledger=ledger, registry=reg, vx_env=vx_env,
                    new_target_token_file=tok_files['t_new'],
                    registry_file=str(reg_path),
                    controller_ca=str(self.cert),
                    restart_replacement_fn=lambda m: restarted.append(m),
                )
                self.assertEqual(restarted, ['mch_TESTnew'])
                self.assertEqual(result['final_state'], EXEC_ROLLED_BACK)
                self.assertTrue(result['old_machine_stopped'])
                self.assertTrue(result['old_credential_rejected_401'])
                self.assertEqual(result['final_public_sha256'], digest(b'before\n'))
                self.assertEqual(old_file.read_text(), 'after\n' + MARKER)
                self.assertEqual(new_file.read_text(), 'before\n')

                # Verify v1 reject -> denied -> v2 resubmit & approve cycle
                rej_step = next(s for s in result['steps'] if s['step'] == 'seal_v1_and_reject')
                self.assertEqual(rej_step['proposal_id'], 'prop-p0-1-v1')
                self.assertIn('revision', rej_step['reason'])
                denied_step = next(s for s in result['steps'] if s['step'] == 'rejected_v1_execute_denied')
                self.assertEqual(denied_step['error_code'], 'STATE_CONFLICT')
                app_step = next(s for s in result['steps'] if s['step'] == 'seal_and_approve')
                self.assertEqual(app_step['supersedes_proposal_id'], 'prop-p0-1-v1')

                # Verify B (direct exec) and C (fresh HTTP) were both recorded separately
                verify_step = next(s for s in result['steps'] if s['step'] == 'verify_failed_deterministic')
                self.assertEqual(verify_step['readback_b']['channel'], 'direct_exec')
                self.assertTrue(verify_step['readback_c']['connection_close'])
                self.assertEqual(verify_step['readback_b']['sha256'], verify_step['readback_c']['sha256'])

                # Verify replacement credential registration & live controller HTTP 200 FROM INSIDE replacement
                rep_step = next(s for s in result['steps'] if s['step'] == 'replacement_credential_registered_and_verified')
                self.assertEqual(rep_step['replacement_inside_proof']['http_status'], 200)
                self.assertEqual(rep_step['replacement_inside_proof']['source_machine'], 'mch_TESTnew')
                self.assertEqual(rep_step['replacement_inside_proof']['credential_id'], rep_step['new_credential_id'])
                self.assertEqual(rep_step['registry_revision'], 2)

                # Verify old credential rejected with real HTTP 401 AUTH_INVALID
                rev_step = next(s for s in result['steps'] if s['step'] == 'old_credential_revoked')
                self.assertEqual(rev_step['old_rejected_http_status'], 401)
                self.assertEqual(rev_step['old_rejected_error'], 'AUTH_INVALID')

                calls = [json.loads(line) for line in argv_file.read_text().splitlines()]
                stop_i = next(i for i, c in enumerate(calls) if c[:2] == ['machine', 'stop'])
                route_i = next(i for i, c in enumerate(calls) if c[:2] == ['port', 'route'])
                self.assertLess(stop_i, route_i)

                # Ensure zero raw tokens appear in ledger, results, or argv log
                canaries = tuple(tokens.values())
                for blob in (ledger.path.read_text(), json.dumps(result), argv_file.read_text()):
                    scan = scan_for_secrets(blob, canaries=canaries)
                    self.assertEqual(scan['canary_hits'], 0)
                    self.assertEqual(scan['bearer_header_hits'], 0)
            finally:
                for s, t in reversed(servers):
                    s.shutdown(); t.join(timeout=5); s.server_close()

    def test_restart_exec_empty_stdout_and_poll_retries_then_succeeds(self):
        """Empty stdout from restart exec does not crash; transient empty/non-JSON /health retries and succeeds."""
        with tempfile.TemporaryDirectory() as td:
            vx = Path(td) / 'fake_vx'
            attempts_file = Path(td) / 'attempts'
            vx.write_text(
                '#!/usr/bin/env python3\n'
                'import json, sys\n'
                'from pathlib import Path\n'
                'a = sys.argv[1:]\n'
                'if "multiseat_role_service" in " ".join(a) and "--input" not in a:\n'
                '    sys.exit(0)\n'
                'p = Path(' + repr(str(attempts_file)) + ')\n'
                'n = int(p.read_text()) + 1 if p.exists() else 1\n'
                'p.write_text(str(n))\n'
                'if n == 1:\n'
                '    sys.exit(0)\n'
                'if n == 2:\n'
                '    print("not-json")\n'
                '    sys.exit(0)\n'
                'print(json.dumps({"status": 200, "body": {\n'
                '    "role": "target", "credential_id": "cid_new",\n'
                '    "machine_id": "mch_TESTnew", "registry_revision": 2\n'
                '}}))\n'
            )
            vx.chmod(0o700)

            out, meta = _DEMO._vx_call(
                vx,
                ['machine', 'exec', 'mch_TESTnew', '--no-terminal', '--cwd', '/app', '--',
                 'python3', '-c', 'multiseat_role_service'],
                json_flag=False, expect_json=False,
            )
            self.assertEqual(out, '')
            self.assertEqual(meta['returncode'], 0)

            proof = _DEMO._poll_replacement_health_from_inside(
                vx, 'mch_TESTnew',
                expected_credential_id='cid_new',
                expected_min_revision=2,
                max_wait_seconds=2.0,
                poll_interval=0.01,
            )
            self.assertEqual(proof['attempts'], 3)
            self.assertEqual(proof['credential_id'], 'cid_new')
            self.assertEqual(proof['http_status'], 200)

    def test_restart_exec_empty_stdout_always_empty_fails_closed_with_breakpoint(self):
        """When restart exec and /health keep returning empty stdout, stop before fence/route with pending_review."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            toks = {k: generate_scoped_token() for k in ('p', 'a', 't', 't_new')}
            tok_files = {}
            for k, v in toks.items():
                p = root / f'tok_{k}'
                p.write_text(v + '\n'); p.chmod(0o600)
                tok_files[k] = p
            now_utc = '2026-12-27T00:00:00.000000Z'
            exp_utc = '2027-12-27T00:00:00.000000Z'
            reg_data = {
                'schema_version': 1, 'revision': 1,
                'credentials': [
                    {'credential_id': generate_credential_id(), 'subject': 'p1', 'role': 'proposer',
                     'run_id': 'run-p0-empty', 'machine_id': None, 'allowed_target_ids': ['CONTRACT'],
                     'credential_epoch': 1, 'verifier': token_verifier(toks['p']),
                     'not_before': now_utc, 'not_after': exp_utc, 'registry_revision': 1},
                    {'credential_id': generate_credential_id(), 'subject': 'a1', 'role': 'approver',
                     'run_id': 'run-p0-empty', 'machine_id': None, 'allowed_target_ids': ['CONTRACT'],
                     'credential_epoch': 1, 'verifier': token_verifier(toks['a']),
                     'not_before': now_utc, 'not_after': exp_utc, 'registry_revision': 1},
                    {'credential_id': generate_credential_id(), 'subject': 't1', 'role': 'target',
                     'run_id': 'run-p0-empty', 'machine_id': 'mch_TESTold', 'allowed_target_ids': ['CONTRACT'],
                     'credential_epoch': 1, 'verifier': token_verifier(toks['t']),
                     'not_before': now_utc, 'not_after': exp_utc, 'registry_revision': 1},
                ],
            }
            reg_path = root / 'registry.json'
            reg_path.write_text(json.dumps(reg_data)); reg_path.chmod(0o600)
            os.chmod(root, 0o700)
            reg = CredentialRegistry.from_file(reg_path)
            ledger = MultiseatLedger(root / 'ledger.jsonl')
            ledger.register_target('CONTRACT', 'mch_TESTold', 1)
            ctrl = MultiseatController(
                reg, ledger, expected_run_id='run-p0-empty', registry_file=str(reg_path)
            )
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
            old_srv = ThreadingHTTPServer(('127.0.0.1', 0), make_role_handler(old_svc))
            old_port = old_srv.server_port
            old_th = threading.Thread(target=old_srv.serve_forever, daemon=True)
            old_th.start()
            new_svc = RoleService({
                'role': 'target', 'token_file': str(tok_files['t_new']),
                'controller_url': ctrl_url, 'controller_ca': str(self.cert),
                'file': str(new_file), 'logical_target_id': 'CONTRACT',
            })
            new_srv = ThreadingHTTPServer(('127.0.0.1', 0), make_role_handler(new_svc))
            new_port = new_srv.server_port
            new_th = threading.Thread(target=new_srv.serve_forever, daemon=True)
            new_th.start()
            class FakePublicRoute(BaseHTTPRequestHandler):
                def log_message(self, *args): pass
                def do_GET(self):
                    st = json.loads(state_file.read_text())
                    obj = new_svc.snapshot() if st['to'] == 'mch_TESTnew' else old_svc.snapshot()
                    raw = json.dumps(obj).encode()
                    self.send_response(200)
                    self.send_header('Content-Length', str(len(raw)))
                    self.send_header('Connection', 'close')
                    self.end_headers()
                    self.wfile.write(raw)

            pub_srv = ThreadingHTTPServer(('127.0.0.1', 0), FakePublicRoute)
            pub_th = threading.Thread(target=pub_srv.serve_forever, daemon=True)
            pub_th.start()
            servers = [(ctrl_srv, ctrl_th), (old_srv, old_th), (new_srv, new_th), (pub_srv, pub_th)]

            state_file = root / 'state.json'
            argv_file = root / 'argv.jsonl'
            shape = {
                'kind': 'oci',
                'devices': [
                    {'kind': 'block', 'name': 'boot', 'disk': 'dsk_TESTliveboot'},
                    {'kind': 'net', 'name': 'eth0', 'network': 'net_TESTt'},
                ],
            }
            manifest = {
                'id': 'pnt_TESTp0', 'of': 'mch_TESTold', 'ready': True, 'shape': {
                    'kind': 'oci',
                    'devices': [
                        {'kind': 'block', 'name': 'boot', 'disk': 'dsk_TESTfrozenboot'},
                        {'kind': 'net', 'name': 'eth0', 'network': 'net_TESTt'},
                    ],
                },
                'disks': [{'name': 'boot', 'disk': 'dsk_TESTfrozenboot'}],
            }
            state_file.write_text(json.dumps({
                'stopped': False, 'to': 'mch_TESTold',
                'old_port': old_port, 'new_port': new_port,
                'old_file': str(old_file), 'new_file': str(new_file),
                'shape': shape, 'manifest': manifest,
            }))
            empty_restart_vx = FAKE_VX.replace(
                "elif key == 'machine exec' and '--input' in a:",
                "elif key == 'machine exec' and a[2] == 'mch_TESTnew' and 'multiseat_role_service' in ' '.join(a):\n"
                "    pass\n"
                "elif key == 'machine exec' and '--input' in a:",
            )
            vx = root / 'vx'; vx.write_text(empty_restart_vx); vx.chmod(0o700)
            vx_env = {
                'PATH': os.environ['PATH'],
                'PYTHONPATH': str(Path(__file__).resolve().parents[1]),
                'FAKE_STATE': str(state_file),
                'FAKE_ARGV': str(argv_file),
            }
            cfg = {
                'vx': str(vx), 'run_id': 'run-p0-empty', 'proposal_id': 'prop-p0-empty',
                'source_machine': 'mch_TESTold', 'route': 'prt_TESTpub', 'logical_target_id': 'CONTRACT',
                'before_content': 'before\n', 'after_content': 'after\n', 'injection': 'append-marker-v1',
                'controller_url': ctrl_url, 'public_url': f'http://127.0.0.1:{pub_srv.server_port}',
                'proposer_token_file': str(tok_files['p']), 'approver_token_file': str(tok_files['a']),
                'target_token_file': str(tok_files['t']),
                'replacement_ready_timeout': 1.5,
                'replacement_ready_poll_interval': 0.05,
            }
            try:
                with self.assertRaises(_DEMO.ReplacementReadinessError) as ctx:
                    _DEMO.run_p0_demo(
                        cfg, ledger=ledger, registry=reg, vx_env=vx_env,
                        new_target_token_file=tok_files['t_new'],
                        registry_file=str(reg_path),
                        controller_ca=str(self.cert),
                    )
                self.assertEqual(ctx.exception.reason, 'replacement_readiness_timeout')
                self.assertEqual(ctx.exception.detail['error_type'], 'JSONDecodeError')
                self.assertGreaterEqual(ctx.exception.detail['attempts'], 2)

                snap = ledger.snapshot()
                ex = next(iter(snap['executions'].values()))
                self.assertEqual(ex['state'], EXEC_PENDING_REVIEW)
                self.assertEqual(ex['recovery_id'], next(iter(snap['recoveries'].keys())))

                calls = [json.loads(line) for line in argv_file.read_text().splitlines()]
                self.assertFalse(any(c[:2] == ['machine', 'stop'] for c in calls))
                self.assertFalse(any(c[:2] == ['port', 'route'] for c in calls))
            finally:
                for s, t in reversed(servers):
                    s.shutdown(); t.join(timeout=5); s.server_close()

    def test_reject_denies_execute_and_reapprove_and_resubmit_links_v1(self):
        """Rejected proposal cannot be frozen/executed or re-approved; resubmitted v2 links to v1."""
        from contractdemo.multiseat_auth import MultiseatError
        from contractdemo.multiseat_states import PROPOSAL_APPROVED, PROPOSAL_REJECTED
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            nb = '2026-01-01T00:00:00.000000Z'
            na = '2099-01-01T00:00:00.000000Z'
            p_tok, a_tok = generate_scoped_token(), generate_scoped_token()
            reg_path = root / 'registry.json'
            reg_path.write_text(json.dumps({
                'revision': 1,
                'credentials': [
                    {
                        'credential_id': generate_credential_id(), 'subject': 'subj-p', 'role': 'proposer',
                        'run_id': 'run-rej', 'machine_id': 'mch_TESTp', 'allowed_target_ids': ['CONTRACT'],
                        'credential_epoch': 1, 'verifier': token_verifier(p_tok),
                        'not_before': nb, 'not_after': na, 'registry_revision': 1,
                    },
                    {
                        'credential_id': generate_credential_id(), 'subject': 'subj-a', 'role': 'approver',
                        'run_id': 'run-rej', 'machine_id': 'mch_TESTa', 'allowed_target_ids': ['CONTRACT'],
                        'credential_epoch': 1, 'verifier': token_verifier(a_tok),
                        'not_before': nb, 'not_after': na, 'registry_revision': 1,
                    },
                ],
            }))
            reg_path.chmod(0o600)
            os.chmod(root, 0o700)
            reg = CredentialRegistry.from_file(reg_path)
            ledger = MultiseatLedger(root / 'ledger.jsonl')
            ledger.register_target('CONTRACT', 'mch_TESTold', 1)
            now_utc = ledger._now_utc()
            proposer = reg.authenticate_bearer('Bearer ' + p_tok, now_utc=now_utc, expected_run_id='run-rej')
            approver = reg.authenticate_bearer('Bearer ' + a_tok, now_utc=now_utc, expected_run_id='run-rej')
            before_sha = digest(b'before\n')

            # Seal v1 and reject with reason
            _, p1_sha, _ = ledger.seal_proposal(proposer, {
                'proposal_id': 'prop-v1',
                'target': {'logical_target_id': 'CONTRACT', 'machine_id': 'mch_TESTold',
                           'generation': 1, 'resource_id': 'FILE_CONTRACT'},
                'before_sha256': before_sha, 'content': 'bad-v1\n',
                'rollback_authorized': True, 'proposal_nonce': secrets.token_hex(32),
            })
            ledger.decide_proposal(approver, 'prop-v1', {
                'proposal_sha256': p1_sha, 'decision': 'reject', 'reason': 'Needs revision',
                'auto_rollback_authorized': True, 'approval_nonce': secrets.token_hex(32),
                'not_before': nb, 'expires_at': na,
            })
            v1_view = ledger.get_proposal_view(proposer, 'prop-v1')
            self.assertEqual(v1_view['proposal_state'], PROPOSAL_REJECTED)
            self.assertEqual(v1_view['decision_reason'], 'Needs revision')

            # Rejected v1 cannot be frozen/executed (nor claimed)
            with self.assertRaises(MultiseatError) as ctx_freeze:
                ledger.freeze_target('prop-v1', before_sha)
            self.assertEqual(ctx_freeze.exception.code, 'STATE_CONFLICT')

            # Approver cannot reject and then approve the same rejected v1
            with self.assertRaises(MultiseatError) as ctx_reapp:
                ledger.decide_proposal(approver, 'prop-v1', {
                    'proposal_sha256': p1_sha, 'decision': 'approve',
                    'auto_rollback_authorized': True, 'approval_nonce': secrets.token_hex(32),
                    'not_before': nb, 'expires_at': na,
                })
            self.assertEqual(ctx_reapp.exception.code, 'REPLAY')

            # Resubmit v2 linked to rejected v1 -> approve v2 -> freeze succeeds
            p2, p2_sha, _ = ledger.seal_proposal(proposer, {
                'proposal_id': 'prop-v2', 'supersedes_proposal_id': 'prop-v1',
                'target': {'logical_target_id': 'CONTRACT', 'machine_id': 'mch_TESTold',
                           'generation': 1, 'resource_id': 'FILE_CONTRACT'},
                'before_sha256': before_sha, 'content': 'good-v2\n',
                'rollback_authorized': True, 'proposal_nonce': secrets.token_hex(32),
            })
            v2_view = ledger.get_proposal_view(approver, 'prop-v2')
            self.assertEqual(v2_view['supersedes_proposal_id'], 'prop-v1')
            self.assertEqual(p2['desired_after_sha256'], digest(b'good-v2\n'))

            # Approve v2 (wrong v1 hash rejected, right v2 hash succeeds)
            with self.assertRaises(MultiseatError) as ctx_bad_hash:
                ledger.decide_proposal(approver, 'prop-v2', {
                    'proposal_sha256': p1_sha, 'decision': 'approve',
                    'auto_rollback_authorized': True, 'approval_nonce': secrets.token_hex(32),
                    'not_before': nb, 'expires_at': na,
                })
            self.assertEqual(ctx_bad_hash.exception.code, 'SEALED_MISMATCH')

            ledger.decide_proposal(approver, 'prop-v2', {
                'proposal_sha256': p2_sha, 'decision': 'approve',
                'auto_rollback_authorized': True, 'approval_nonce': secrets.token_hex(32),
                'not_before': nb, 'expires_at': na,
            })
            self.assertEqual(ledger.get_proposal_view(approver, 'prop-v2')['proposal_state'], PROPOSAL_APPROVED)
            _, fst = ledger.freeze_target('prop-v2', before_sha)
            self.assertEqual(fst, 'frozen')


if __name__ == '__main__':
    unittest.main()
