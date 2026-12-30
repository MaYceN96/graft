"""FAKE_VX_ONLY subprocess contracts. No installed vx or real credentials."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from contractdemo.core import Workflow, Rejected, digest
from contractdemo.vx_adapter import VxAdapter, VxFailure

FAKE = '''#!/usr/bin/env python3
import json, os, sys, time
from pathlib import Path
config=json.loads(Path(os.environ['FAKE_CONFIG']).read_text())
with open(os.environ['FAKE_LOG'], 'a') as f: f.write(json.dumps(sys.argv[1:])+'\\n')
time.sleep(config.get('sleep', 0))
sys.stderr.write('FAKE_VX_ONLY status\\n')
if 'raw' in config: sys.stdout.write(config['raw'])
else: print(json.dumps(config.get('answer', {})))
sys.exit(config.get('exit', 0))
'''


class FAKE_VX_ONLY_Contracts(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='FAKE_VX_ONLY-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.vx = self.root / 'vx'
        self.vx.write_text(FAKE)
        self.vx.chmod(0o700)
        self.config, self.log = self.root / 'config.json', self.root / 'argv.jsonl'
        self.workflow = Workflow(self.root / 'external' / 'ledger.jsonl')
        self.workflow.propose('p', '/contract', 'after', digest(b'before'), 'mch_FAKEold')
        self.adapter = VxAdapter(self.vx, self.workflow.ledger, timeout=1,
                    env={'PATH': os.environ['PATH'], 'FAKE_CONFIG': str(self.config),
                         'FAKE_LOG': str(self.log)})
        self.answer({'id': 'pnt_FAKEpoint'})

    def answer(self, value=None, **extra):
        self.config.write_text(json.dumps(dict(answer=value, **extra)))

    def args(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def events(self):
        return self.workflow.ledger.get('p')['vx_events']

    def manifest(self):
        return dict(id='pnt_FAKEpoint', of='mch_FAKEold', ready=True,
                    disks=[dict(name='boot', disk='dsk_FAKEboot'),
                           dict(name='data', disk='dsk_FAKEdata')])

    def test_FAKE_VX_ONLY_capture_argv_and_bound_ledger(self):
        result = self.adapter.capture('p')
        self.assertEqual(self.args(), [['machine', 'capture', 'mch_FAKEold', '--json']])
        self.assertFalse(result['virtax_executed'])
        self.assertEqual(result['provenance'], 'FAKE_VX_ONLY')
        intent, outcome = self.events()
        self.assertEqual(intent['event_id'], outcome['event_id'])
        self.assertEqual(outcome['binding']['expected_before_sha256'], digest(b'before'))
        self.assertEqual(outcome['binding']['desired_after_sha256'], digest(b'after'))
        self.assertEqual(self.workflow.ledger.get('p')['state'], 'proposed')
        self.assertIsNone(self.workflow.ledger.get('p')['point_id'])

    def test_FAKE_VX_ONLY_point_wait_and_read(self):
        self.answer(self.manifest())
        self.assertEqual(self.adapter.point('p', 'pnt_FAKEpoint', wait=True)['value']['disks'],
                         self.manifest()['disks'])
        self.adapter.point('p', 'pnt_FAKEpoint')
        self.assertEqual(self.args(), [['point', 'wait', 'pnt_FAKEpoint', '--json'],
                                     ['point', 'get', 'pnt_FAKEpoint', '--json']])

    def test_FAKE_VX_ONLY_point_contract_rejects_unready_failed_doubtful(self):
        for change in ({'ready': False}, {'failed': 'lost'}, {'doubtful': 'cannot vouch'},
                       {'of': 'mch_FAKEother'}, {'id': 'pnt_FAKEother'},
                       {'disks': []}, {'disks': [{'name': 'data', 'disk': 'dsk_FAKEdata'}]}):
            with self.subTest(change=change):
                manifest = self.manifest(); manifest.update(change)
                self.answer(manifest)
                with self.assertRaises(VxFailure): self.adapter.point('p', 'pnt_FAKEpoint')

    def test_FAKE_VX_ONLY_copy_and_wait(self):
        self.answer({'id': 'dsk_FAKEcopy'})
        self.adapter.copy_disk('p', 'dsk_FAKEboot')
        self.answer({'id': 'dsk_FAKEcopy', 'ready': True})
        self.adapter.wait_disk('p', 'dsk_FAKEcopy')
        self.assertEqual(self.args(), [['disk', 'copy', 'dsk_FAKEboot', '--json'],
                                      ['disk', 'wait', 'dsk_FAKEcopy', '--json']])

    def test_FAKE_VX_ONLY_wait_rejects_doubtful_disk(self):
        self.answer({'id': 'dsk_FAKEcopy', 'ready': True, 'doubtful': 'unknown'})
        with self.assertRaises(VxFailure): self.adapter.wait_disk('p', 'dsk_FAKEcopy')

    def test_FAKE_VX_ONLY_replacement_all_args_isolated_from_start(self):
        self.answer({'id': 'mch_FAKEnew'})
        self.adapter.create_replacement('p', 'pnt_FAKEpoint',
              {'boot': 'dsk_FAKEcopyboot', 'data': 'dsk_FAKEcopydata'},
              {'eth0': 'net_FAKEisolated'}, {'data': '/data'})
        self.assertEqual(self.args(), [['machine', 'create', 'dsk_FAKEcopyboot', '--point',
            'pnt_FAKEpoint', '--block', 'data=dsk_FAKEcopydata:/data', '--net',
            'eth0=net_FAKEisolated', '--egress', 'eth0=none', '--wait', '--json']])

    def test_FAKE_VX_ONLY_route_port_readback(self):
        to = dict(machine='mch_FAKEnew', net='eth0', port=8080)
        self.answer(dict(id='prt_FAKEroute', to=to))
        self.assertEqual(self.adapter.route_target('p', 'port', 'prt_FAKEroute')['value']['to'], to)
        self.assertEqual(self.args(), [['port', 'get', 'prt_FAKEroute', '--json']])

    def test_FAKE_VX_ONLY_route_host_and_nowhere(self):
        self.answer(dict(id='hst_FAKEhost', to=dict(machine='mch_FAKEnew', port=8080)))
        self.adapter.route_target('p', 'host', 'hst_FAKEhost')
        self.answer(dict(id='hst_FAKEhost'))
        self.assertIsNone(self.adapter.route_target('p', 'host', 'hst_FAKEhost')['value']['to'])

    def test_FAKE_VX_ONLY_route_unknown_shape_rejected(self):
        self.answer(dict(id='prt_FAKEroute', to='mch_FAKEnew:eth0:8080'))
        with self.assertRaises(VxFailure): self.adapter.route_target('p', 'port', 'prt_FAKEroute')

    def test_FAKE_VX_ONLY_nonzero_no_retry(self):
        self.answer({'id': 'pnt_FAKEpoint'}, exit=7)
        with self.assertRaises(VxFailure) as error: self.adapter.capture('p')
        self.assertEqual(error.exception.kind, 'nonzero_unknown_effect')
        self.assertEqual(len(self.args()), 1)
        self.assertEqual(self.events()[-1]['returncode'], 7)

    def test_FAKE_VX_ONLY_timeout_no_retry(self):
        self.adapter.timeout = 1  # Allow interpreter startup on a loaded VPS; fixture sleeps 3s.
        self.answer(sleep=3)
        with self.assertRaises(VxFailure) as error: self.adapter.capture('p')
        self.assertEqual(error.exception.kind, 'timeout_unknown_effect')
        self.assertEqual(len(self.args()), 1)

    def test_FAKE_VX_ONLY_invalid_json_and_wrong_type(self):
        for raw in ('not JSON', '[]', '{}', '{"id":"mch_FAKEwrong"}'):
            with self.subTest(raw=raw):
                self.answer(raw=raw)
                with self.assertRaises(VxFailure): self.adapter.capture('p')

    def test_FAKE_VX_ONLY_no_shell_or_user_argv(self):
        for bad in ('--help', 'mch_FAKEold;touch x', '$(touch x)'):
            with self.subTest(bad=bad):
                with self.assertRaises(Rejected): self.adapter.copy_disk('p', bad)
        self.assertFalse(self.log.exists())

    def test_FAKE_VX_ONLY_before_after_hashes_bound_not_attested(self):
        self.adapter.observe_hash('p', 'before', digest(b'before'))
        self.adapter.observe_hash('p', 'after', digest(b'wrong'))
        before, after = self.events()
        self.assertEqual(before['binding'], after['binding'])
        self.assertEqual(after['origin'], 'CALLER_SUPPLIED_UNVERIFIED')
        self.assertNotEqual(after['actual_sha256'], after['binding']['desired_after_sha256'])
        with self.assertRaises(Rejected): self.adapter.observe_hash('p', 'before', digest(b'wrong'))
        self.assertEqual(self.workflow.ledger.get('p')['state'], 'proposed')

    def test_FAKE_VX_ONLY_plan_does_not_run_rollback(self):
        result = self.adapter.rollback_proposal('p', self.manifest())
        self.assertEqual(result['status'], 'PLAN_ONLY_UNVERIFIED')
        self.assertEqual(len(result['copy_commands']), 2)
        self.assertFalse(self.log.exists())
        self.assertFalse(result['virtax_executed'])

    def test_FAKE_VX_ONLY_ledger_intent_failure_prevents_command(self):
        with patch.object(self.workflow.ledger, '_append', side_effect=OSError('disk full')):
            with self.assertRaises(OSError): self.adapter.capture('p')
        self.assertFalse(self.log.exists())

    def test_FAKE_VX_ONLY_result_append_failure_leaves_intent(self):
        original = self.workflow.ledger._append
        def fail_result(rows, record):
            if record.get('vx_events', [{}])[-1].get('kind') == 'command_result':
                raise OSError('disk full')
            return original(rows, record)
        with patch.object(self.workflow.ledger, '_append', side_effect=fail_result):
            with self.assertRaises(OSError): self.adapter.capture('p')
        self.assertEqual(len(self.args()), 1)
        self.assertEqual(self.events()[-1]['kind'], 'command_intent')

    def test_FAKE_VX_ONLY_timeout_executable_and_mapping_validation(self):
        for timeout in (0, -1, float('nan'), float('inf')):
            with self.assertRaises(Rejected): VxAdapter(self.vx, self.workflow.ledger, timeout=timeout)
        with self.assertRaises(Rejected): VxAdapter('vx', self.workflow.ledger)
        for copies, networks in (({}, {'eth0': 'net_FAKEisolated'}),
                                 ({'boot': 'dsk_FAKEcopy'}, {}),
                                 ({'boot': 'dsk_FAKEcopy', 'data': 'dsk_FAKEcopy'}, {'eth0': 'net_FAKEisolated'})):
            with self.assertRaises(Rejected):
                self.adapter.create_replacement('p', 'pnt_FAKEpoint', copies, networks)
        self.assertFalse(self.log.exists())

    def test_FAKE_VX_ONLY_unverified_real_mode_never_claims_platform_execution(self):
        self.adapter.provenance = 'UNVERIFIED_REAL_VX'
        result = self.adapter.capture('p')
        self.assertFalse(result['virtax_executed'])
        self.assertFalse(result['platform_verified'])
        self.assertEqual(self.events()[-1]['provenance'], 'UNVERIFIED_REAL_VX')


if __name__ == '__main__':
    unittest.main()
