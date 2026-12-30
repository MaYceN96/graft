"""FAKE_VX_ONLY runner tests. Synthetic machines, no VM/disk/snapshot is real.

Fixture route/stop/copy only mutate a JSON fixture. HTTP and pinned TLS callbacks
use actual localhost sockets; no Virtax API, real ID, account or key is contacted.
"""
import datetime as dt
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from contractdemo.core import Rejected, digest
from contractdemo.real_guest import RealGuest, handler, MARKER
from contractdemo.real_protocol import read_token, tls_server, request
from contractdemo.real_runner import Runner, RealVx
from contractdemo.real_workflow import RealWorkflow, controller_handler
from contractdemo.vx_adapter import VxFailure

FAKE_VX = '''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
from contractdemo.real_protocol import request
p=Path(os.environ['FAKE_STATE']); s=json.loads(p.read_text()); a=sys.argv[1:]
with open(os.environ['FAKE_ARGV'], 'a') as f: f.write(json.dumps(a)+'\\n')
key=' '.join(a[:2])
if s.get('sleep_key') == key:
    import time; time.sleep(s.get('sleep_seconds', 3))
if s.get('fail') == key:
    print('FAKE_VX_ONLY injected command failure', file=sys.stderr); sys.exit(7)
if s.get('bad_json') == key: print('not JSON'); sys.exit(0)
shape=s['shape']; manifest=s['manifest']
if a[0]=='version': result={'release':'FAKE_VX_ONLY-fixture'}
elif key=='cluster version': result={'build':'FAKE_VX_ONLY-fixture'}
elif key=='machine exec':
    body=json.load(sys.stdin)
    port=s['old_port'] if a[2]=='mch_TESTold' else s['new_port']
    try:
        result=request('http://127.0.0.1:'+str(port), body['path'], body.get('body'),
                       token=Path(s['token_file']).read_text().strip(), loopback=True)
    except Exception as e:
        print(type(e).__name__, file=sys.stderr); sys.exit(9)
elif key=='machine get':
    phase='stopped' if a[2]=='mch_TESTold' and s['stopped'] and not s.get('bad_fence') else 'running'
    result={'id':a[2], 'phase':phase, 'shape':shape}
elif key=='machine capture': result={'id':'pnt_TESTp0', 'ready':False}
elif key=='point wait': result=manifest
elif key=='disk copy': result={'id':'dsk_TESTcopyboot'}
elif key=='disk wait': result={'id':a[2], 'ready':True}
elif key=='machine create': result={'id':'mch_TESTnew'}
elif key=='machine stop':
    s['stopped']=True; p.write_text(json.dumps(s)); result={'id':a[2], 'phase':'stopped'}
elif key=='port route':
    s['to']='mch_TESTold' if s.get('bad_route') else 'mch_TESTnew'
    p.write_text(json.dumps(s)); result={'id':a[2]}
elif key=='port get': result={'id':'prt_TESTpublic', 'to':{'machine':s['to'],'net':'eth0','port':8080}}
elif key=='port list': result={'ports':[{'id':'prt_TESTpublic'}]}
elif key=='host list': result={'hosts':[]}
else: print('FAKE_VX_ONLY unrecognized argv',file=sys.stderr); sys.exit(2)
if key=='machine exec' and body['path']=='/restore' and s.get('lose_restore_ack'):
    print('FAKE_VX_ONLY lost acknowledgement'); sys.exit(0)
print(json.dumps(result))
'''


class FAKE_VX_ONLY_RealRunner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cert_temp = tempfile.TemporaryDirectory(prefix='FAKE_VX_ONLY-TLS-')
        root = Path(cls.cert_temp.name)
        cls.cert, cls.key = root / 'cert.pem', root / 'tls.key'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                        '-keyout', str(cls.key), '-out', str(cls.cert), '-days', '1',
                        '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1'],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    @classmethod
    def tearDownClass(cls):
        cls.cert_temp.cleanup()

    def add_server(self, server):
        thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
        def close():
            server.shutdown(); thread.join(timeout=10); server.server_close()
        self.addCleanup(close)
        return server

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='FAKE_VX_ONLY-runner-')
        self.addCleanup(temp.cleanup); self.root = Path(temp.name)
        self.token_file = self.root / 'scoped-token'
        self.token_file.write_text(secrets.token_urlsafe(48)); self.token_file.chmod(0o600)
        self.w = RealWorkflow(self.root / 'external' / 'ledger.jsonl')
        control = self.add_server(tls_server(controller_handler(self.w), '127.0.0.1', 0,
                   read_token(self.token_file), str(self.cert), str(self.key)))
        self.control_url = 'https://127.0.0.1:' + str(control.server_port)
        self.old_path, self.new_path = self.root / 'old.txt', self.root / 'new.txt'
        self.old_path.write_text('before'); self.new_path.write_text('before')
        guest_config = dict(target='/contract', controller_url=self.control_url,
                            controller_ca=str(self.cert), token_file=str(self.token_file))
        self.old = RealGuest(dict(guest_config, file=str(self.old_path)))
        self.new = RealGuest(dict(guest_config, file=str(self.new_path)))
        old_server = ThreadingHTTPServer(('127.0.0.1', 0), handler(self.old)); old_server.token = self.old.token
        new_server = ThreadingHTTPServer(('127.0.0.1', 0), handler(self.new)); new_server.token = self.new.token
        self.add_server(old_server); self.add_server(new_server)
        self.state_file, self.argv_file = self.root / 'state.json', self.root / 'argv.jsonl'
        shape = dict(kind='oci', devices=[dict(kind='block', name='boot', disk='dsk_TESTboot'),
                    dict(kind='net', name='eth0', network='net_TESTonly', egress=True)])
        self.state = dict(old_port=old_server.server_port, new_port=new_server.server_port,
                    token_file=str(self.token_file), stopped=False, to='mch_TESTold', shape=shape,
                    manifest=dict(id='pnt_TESTp0', of='mch_TESTold', ready=True, shape=shape,
                                  disks=[dict(name='boot', disk='dsk_TESTfrozen')]))
        self.state_file.write_text(json.dumps(self.state))
        old, new, state_file = self.old, self.new, self.state_file
        class FakePublicRoute(BaseHTTPRequestHandler):
            def log_message(self, *args): pass
            def do_GET(self):
                state = json.loads(state_file.read_text())
                obj = new.snapshot() if state['to'] == 'mch_TESTnew' else old.snapshot()
                raw = json.dumps(obj).encode()
                self.send_response(200); self.send_header('Content-Length', str(len(raw)))
                self.send_header('Connection', 'close'); self.end_headers(); self.wfile.write(raw)
        route = self.add_server(ThreadingHTTPServer(('127.0.0.1', 0), FakePublicRoute))
        self.vx_path = self.root / 'vx'; self.vx_path.write_text(FAKE_VX); self.vx_path.chmod(0o700)
        self.vx = RealVx(self.vx_path, self.w.ledger, timeout=3, provenance='FAKE_VX_ONLY',
                    env={'PATH': os.environ['PATH'], 'PYTHONPATH': str(Path.cwd()),
                         'FAKE_STATE': str(self.state_file), 'FAKE_ARGV': str(self.argv_file)})
        self.config = dict(machine='mch_TESTold', route='prt_TESTpublic', proposal_id='test-proposal',
                target='/contract', content='after', before_sha256=digest(b'before'), approver='op-fixture',
                approval_nonce=secrets.token_hex(24), approval_expiry=(dt.datetime.now(dt.timezone.utc) +
                    dt.timedelta(minutes=5)).isoformat(), controller_url=self.control_url,
                public_url='http://127.0.0.1:' + str(route.server_port), injection='none')

    def run_flow(self):
        return Runner(self.config, self.w, self.vx).execute()

    def argv(self):
        return [json.loads(line) for line in self.argv_file.read_text().splitlines()]

    def fail(self, **changes):
        self.state.update(changes); self.state_file.write_text(json.dumps(self.state))

    def test_FAKE_VX_ONLY_success_real_protocol_and_hash_binding(self):
        result = self.run_flow()
        self.assertEqual((result['state'], result['outcome']), ('writes_restored', 'verified'))
        self.assertFalse(result['virtax_executed'])
        self.assertEqual(self.old_path.read_text(), 'after')
        self.assertFalse(self.old.frozen)
        record = self.w.ledger.get('test-proposal')
        self.assertFalse(record['demo'])
        self.assertTrue(record['grant_used'])
        self.assertIsNone(record['grant'])
        self.assertNotIn('FAKE-GRANT', self.w.ledger.path.read_text())
        events = record['vx_events']
        self.assertTrue(any(e['kind'] == 'public_read_result' for e in events))
        self.assertTrue(all(e['provenance'] == 'FAKE_VX_ONLY' for e in events))
        execs = [a for a in self.argv() if a[:2] == ['machine', 'exec']]
        self.assertTrue(all('--input' in a and '--no-terminal' in a and '--json' not in a for a in execs))
        self.assertFalse(any('grant' in ' '.join(a).lower() for a in self.argv()))

    def test_FAKE_VX_ONLY_injected_bytes_rollback_fence_before_route(self):
        self.config['injection'] = 'append-marker-v1'
        result = self.run_flow()
        self.assertEqual((result['outcome'], result['active_machine']), ('rolled_back', 'mch_TESTnew'))
        self.assertEqual(self.old_path.read_text(), 'after' + MARKER)
        self.assertEqual(self.new_path.read_text(), 'before')
        self.assertFalse(self.new.frozen)
        args = self.argv()
        stop = next(i for i, a in enumerate(args) if a[:2] == ['machine', 'stop'])
        route = next(i for i, a in enumerate(args) if a[:2] == ['port', 'route'])
        self.assertLess(stop, route)
        create = next(a for a in args if a[:2] == ['machine', 'create'])
        endpoint_port = self.control_url.rsplit(':', 1)[1]
        self.assertIn('eth0=allow 127.0.0.1/32 tcp ' + endpoint_port, create)
        self.assertIn('eth0=deny 0.0.0.0/0', create)
        self.assertIn('--point', create)
        record = self.w.ledger.get('test-proposal')
        self.assertEqual(record['rollback_sha256'], digest(b'before'))
        self.assertTrue(record['old_machine_stopped'])
        self.assertTrue(any(e.get('injection_observed') is True for e in record['vx_events']))

    def test_FAKE_VX_ONLY_nonzero_capture_pending_no_retry_no_grant(self):
        self.fail(fail='machine capture')
        with self.assertRaises(VxFailure): self.run_flow()
        record = self.w.ledger.get('test-proposal')
        self.assertEqual(record['state'], 'pending_review')
        self.assertIsNone(record['approval_consumed_at'])
        self.assertEqual(sum(a[:2] == ['machine', 'capture'] for a in self.argv()), 1)

    def test_FAKE_VX_ONLY_invalid_json_goes_pending(self):
        self.fail(bad_json='point wait')
        with self.assertRaises(VxFailure): self.run_flow()
        self.assertEqual(self.w.ledger.get('test-proposal')['state'], 'pending_review')
        self.assertFalse(any(a[:2] == ['disk', 'copy'] for a in self.argv()))

    def test_FAKE_VX_ONLY_callback_tls_preflight_failure_before_capture(self):
        self.old.config['controller_ca'] = str(self.root / 'nonexistent.pem')
        with self.assertRaises(VxFailure): self.run_flow()
        self.assertEqual(self.w.ledger.get('test-proposal')['state'], 'pending_review')
        self.assertFalse(any(a[:2] == ['machine', 'capture'] for a in self.argv()))

    def test_FAKE_VX_ONLY_old_not_stopped_prevents_route_and_thaw(self):
        self.config['injection'] = 'append-marker-v1'; self.fail(bad_fence=True)
        with self.assertRaises(Rejected): self.run_flow()
        self.assertTrue(self.new.frozen)
        self.assertFalse(any(a[:2] == ['port', 'route'] for a in self.argv()))
        self.assertEqual(self.w.ledger.get('test-proposal')['state'], 'pending_review')

    def test_FAKE_VX_ONLY_route_mismatch_keeps_replacement_frozen(self):
        self.config['injection'] = 'append-marker-v1'; self.fail(bad_route=True)
        with self.assertRaises(Rejected): self.run_flow()
        self.assertTrue(self.new.frozen)
        self.assertEqual(self.w.ledger.get('test-proposal')['state'], 'pending_review')

    def test_FAKE_VX_ONLY_controller_auth_and_redacted_status(self):
        with self.assertRaises(Exception): request(self.control_url, '/health', ca=str(self.cert))
        self.assertEqual(request(self.control_url, '/health', token=self.old.token, ca=str(self.cert))['ok'], True)
        self.run_flow()
        status = request(self.control_url, '/status?id=test-proposal', token=self.old.token, ca=str(self.cert))
        self.assertNotIn('grant', status); self.assertNotIn('grant_sha256', status)

    def test_FAKE_VX_ONLY_grant_binding_and_claim_replay(self):
        self.w.propose('p', '/contract', 'after', digest(b'before'), 'mch_TESTold', 'append-marker-v1')
        self.w.approve('p', 'nonce', self.config['approval_expiry'], 'op-fixture', True)
        self.w.freeze('p', digest(b'before'), True)
        self.w.point('p', 'pnt_TESTp0', True, ['dsk_TESTfrozen'], [], 'fixture')
        record, capability = self.w.authorize('p')
        self.assertFalse(capability.startswith('FAKE'))
        self.assertNotIn(capability, self.w.ledger.path.read_text())
        with self.assertRaises(Rejected):
            self.w.claim('p', capability, '/contract', 'after', digest(b'before'), 'none')
        self.w.claim('p', capability, '/contract', 'after', digest(b'before'), 'append-marker-v1')
        with self.assertRaises(Rejected):
            self.w.claim('p', capability, '/contract', 'after', digest(b'before'), 'append-marker-v1')

    def test_FAKE_VX_ONLY_restart_marks_frozen_pending_and_refuses_reuse(self):
        self.w.propose('p', '/contract', 'after', digest(b'before'), 'mch_TESTold')
        self.w.approve('p', 'nonce', self.config['approval_expiry'], 'op-fixture')
        self.w.freeze('p', digest(b'before'), True)
        self.w.recover()
        self.assertEqual(self.w.ledger.get('p')['state'], 'pending_review')
        with self.assertRaises(Rejected):
            self.w.propose('p', '/contract', 'after', digest(b'before'), 'mch_TESTold')

    def test_FAKE_VX_ONLY_token_modes_and_public_http_policy(self):
        self.token_file.chmod(0o644)
        with self.assertRaises(Rejected): read_token(self.token_file)
        with self.assertRaises(Rejected): request('http://example.test', '/claim', {})
        with self.assertRaises(Rejected):
            self.w.propose('p', '/contract', 'after', digest(b'before'), 'FAKE-SOURCE')


    def test_FAKE_VX_ONLY_timeout_runner_pending_without_mutation_retry(self):
        self.fail(sleep_key='machine capture', sleep_seconds=5); self.vx.timeout = 2.5
        with self.assertRaises(VxFailure) as ctx: self.run_flow()
        self.assertEqual(ctx.exception.kind, 'timeout_unknown_effect')
        self.assertEqual(self.w.ledger.get('test-proposal')['state'], 'pending_review')
        self.assertEqual(sum(a[:2] == ['machine', 'capture'] for a in self.argv()), 1)

    def test_FAKE_VX_ONLY_lost_thaw_ack_is_pending_not_writes_restored(self):
        self.fail(lose_restore_ack=True)
        with self.assertRaises(VxFailure): self.run_flow()
        self.assertFalse(self.old.frozen)
        record = self.w.ledger.get('test-proposal')
        self.assertEqual(record['state'], 'pending_review')
        self.assertFalse(record['restore_authorized'])
        self.assertEqual(sum(a[:2] == ['machine', 'exec'] and '--input' in a for a in self.argv()), 7)

    def test_FAKE_VX_ONLY_malformed_manifest_has_durable_parse_failure(self):
        manifest = json.loads(json.dumps(self.state['manifest']))
        manifest['shape']['devices'] = [None]
        self.fail(manifest=manifest)
        with self.assertRaises(VxFailure): self.run_flow()
        record = self.w.ledger.get('test-proposal')
        self.assertEqual(record['state'], 'pending_review')
        result = record['vx_events'][-1]
        self.assertEqual(result['status'], 'parse_or_contract_failure_unknown_effect')
        self.assertEqual(result['returncode'], 0)
        self.assertIn('stdout_sha256', result)

    def test_FAKE_VX_ONLY_real_workflow_rejects_fake_attestations_and_ledger(self):
        from contractdemo.core import Workflow
        self.w.propose('p', '/contract', 'after', digest(b'before'), 'mch_TESTold')
        with self.assertRaises(Rejected):
            self.w.point('p', 'pnt_FAKEpoint', True, ['dsk_TESTfrozen'], [], 'fixture')
        fake_path = self.root / 'fake-ledger.jsonl'
        Workflow(fake_path).propose('fake', '/contract', 'new', digest(b'before'))
        with self.assertRaises(Rejected): RealWorkflow(fake_path)


class FAKE_VX_ONLY_Setup(unittest.TestCase):
    def test_FAKE_VX_ONLY_setup_script_prepared_argv_no_secret_output(self):
        import sys
        with tempfile.TemporaryDirectory(prefix='FAKE_VX_ONLY-setup-') as name:
            root = Path(name); vx = root / 'vx'; argv_log = root / 'argv.jsonl'
            vx.write_text("#!/usr/bin/env python3\nimport json,sys\nwith open(" + repr(str(argv_log)) + ", 'a') as f: f.write(json.dumps(sys.argv[1:])+'\\n')\nprint('{}')\n")
            vx.chmod(0o700)
            token = root / 'scoped-token'; token.write_text(secrets.token_urlsafe(48)); token.chmod(0o600)
            config = root / 'setup.json'
            config.write_text(json.dumps(dict(vx=str(vx), machine='mch_TESTonly',
                controller_url='https://93.184.216.34:4443', controller_ca=str(root / 'fake-ca.pem'),
                token_file=str(token), setup_log=str(root / 'setup-events.jsonl'),
                target='/contract', before_content='before')))
            config.chmod(0o600)
            result = subprocess.run([sys.executable, 'scripts/prepare-real-guest.py', '--config', str(config)],
                                    capture_output=True, check=True, timeout=15)
            self.assertEqual(json.loads(result.stdout)['readiness'], 'RUNNER_PREFLIGHT_REQUIRED')
            args = [json.loads(line) for line in argv_log.read_text().splitlines()]
            self.assertTrue(any(a[:2] == ['machine', 'fs'] and '--input' in a and '600' in a for a in args))
            self.assertIn('--cwd', args[-1])
            self.assertNotIn(token.read_text(), (root / 'setup-events.jsonl').read_text())


if __name__ == '__main__':
    unittest.main()
