"""Local FAKE tests for single-role stdio MCP servers (proposer & approver).

Verifies:
- Each MCP process loads ONLY its own role token (target rejected, multi-token configs rejected).
- Full submit -> reject -> resubmit -> approve flow works over MCP stdio JSON-RPC.
- Calling approver_approve_proposal via the proposer MCP server forwards to the controller
  and is rejected server-side with HTTP 403 ROLE_OR_SCOPE.
"""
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
    token_verifier,
)
from contractdemo.multiseat_controller import MultiseatController, multiseat_tls_server
from contractdemo.multiseat_ledger import MultiseatLedger
from contractdemo.multiseat_mcp import SingleRoleMCPServer, validate_single_role_mcp_config
from contractdemo.multiseat_states import PROPOSAL_APPROVED, PROPOSAL_REJECTED

_SCRIPT_PATH = Path(__file__).resolve().parents[1] / 'scripts' / 'run-multiseat-p0-demo.py'


def _make_self_signed(cert_path, key_path):
    subprocess.run(
        [
            'openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
            '-keyout', str(key_path), '-out', str(cert_path), '-days', '1',
            '-subj', '/CN=127.0.0.1',
            '-addext', 'subjectAltName=IP:127.0.0.1',
        ],
        check=True, capture_output=True,
    )


def _rpc(proc, req_id, method, params=None):
    msg = {'jsonrpc': '2.0', 'id': req_id, 'method': method}
    if params is not None:
        msg['params'] = params
    proc.stdin.write(json.dumps(msg) + '\n')
    proc.stdin.flush()
    line = proc.stdout.readline()
    return json.loads(line)


def _tool_result(resp):
    res = resp['result']
    payload = json.loads(res['content'][0]['text'])
    return payload['http_status'], payload['body'], res['isError']


class MultiseatMCPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tls_dir = tempfile.TemporaryDirectory()
        cls.cert = Path(cls._tls_dir.name) / 'cert.pem'
        cls.key = Path(cls._tls_dir.name) / 'key.pem'
        _make_self_signed(cls.cert, cls.key)

    @classmethod
    def tearDownClass(cls):
        cls._tls_dir.cleanup()

    def test_mcp_tool_schemas_define_properties_and_required_keys(self):
        from contractdemo.multiseat_mcp import ROLE_TOOLS
        for role, tools in ROLE_TOOLS.items():
            self.assertTrue(tools, f'no tools for role {role}')
            for tool in tools:
                desc = tool.get('description', '')
                self.assertIn(role, desc.lower())
                schema = tool['inputSchema']
                self.assertEqual(schema.get('type'), 'object')
                props = schema.get('properties')
                self.assertIsInstance(props, dict)
                self.assertTrue(props, f'empty properties for {tool["name"]}')
                for key in schema.get('required', []):
                    self.assertIn(key, props, f'required key {key!r} missing from properties of {tool["name"]}')
                for prop_name, prop_spec in props.items():
                    self.assertIn('type', prop_spec, f'missing type for {tool["name"]}.{prop_name}')
                    self.assertTrue(prop_spec.get('description'), f'missing description for {tool["name"]}.{prop_name}')
                    if prop_spec['type'] == 'object':
                        nested_props = prop_spec.get('properties')
                        self.assertIsInstance(nested_props, dict)
                        for nkey in prop_spec.get('required', []):
                            self.assertIn(nkey, nested_props)

    def test_mcp_rejects_target_role_and_multi_token_config(self):
        with self.assertRaises(ValueError):
            validate_single_role_mcp_config({
                'role': 'target', 'token_file': '/tmp/t',
                'controller_url': 'https://127.0.0.1:8443', 'controller_ca': '/tmp/ca',
            }, 'target')
        with self.assertRaises(ValueError):
            validate_single_role_mcp_config({
                'role': 'proposer', 'token_file': '/tmp/p', 'approver_token_file': '/tmp/a',
                'controller_url': 'https://127.0.0.1:8443', 'controller_ca': '/tmp/ca',
            }, 'proposer')

    def test_mcp_stdio_submit_reject_resubmit_approve_and_self_approve_403(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            nb = '2026-01-01T00:00:00.000000Z'
            na = '2099-01-01T00:00:00.000000Z'
            p_tok, a_tok = generate_scoped_token(), generate_scoped_token()
            p_tok_file = root / 'p.tok'; p_tok_file.write_text(p_tok); p_tok_file.chmod(0o600)
            a_tok_file = root / 'a.tok'; a_tok_file.write_text(a_tok); a_tok_file.chmod(0o600)
            reg_path = root / 'registry.json'
            reg_path.write_text(json.dumps({
                'revision': 1,
                'credentials': [
                    {
                        'credential_id': generate_credential_id(), 'subject': 'subj-p', 'role': 'proposer',
                        'run_id': 'run-mcp', 'machine_id': 'mch_TESTp', 'allowed_target_ids': ['CONTRACT'],
                        'credential_epoch': 1, 'verifier': token_verifier(p_tok),
                        'not_before': nb, 'not_after': na, 'registry_revision': 1,
                    },
                    {
                        'credential_id': generate_credential_id(), 'subject': 'subj-a', 'role': 'approver',
                        'run_id': 'run-mcp', 'machine_id': 'mch_TESTa', 'allowed_target_ids': ['CONTRACT'],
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
            ctrl = MultiseatController(reg, ledger, expected_run_id='run-mcp', registry_file=str(reg_path))
            srv = multiseat_tls_server(ctrl, '127.0.0.1', 0, str(self.cert), str(self.key))
            ctrl_url = f'https://127.0.0.1:{srv.server_port}'
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()

            p_cfg = root / 'proposer_mcp.json'
            p_cfg.write_text(json.dumps({
                'role': 'proposer', 'token_file': str(p_tok_file),
                'controller_url': ctrl_url, 'controller_ca': str(self.cert),
            }))
            p_cfg.chmod(0o600)
            a_cfg = root / 'approver_mcp.json'
            a_cfg.write_text(json.dumps({
                'role': 'approver', 'token_file': str(a_tok_file),
                'controller_url': ctrl_url, 'controller_ca': str(self.cert),
            }))
            a_cfg.chmod(0o600)

            env = {'PATH': os.environ['PATH'], 'PYTHONPATH': str(Path(__file__).resolve().parents[1])}
            p_proc = subprocess.Popen(
                [sys.executable, str(_SCRIPT_PATH), '--mcp-role', 'proposer', '--config', str(p_cfg)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
            )
            a_proc = subprocess.Popen(
                [sys.executable, str(_SCRIPT_PATH), '--mcp-role', 'approver', '--config', str(a_cfg)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
            )
            try:
                p_init = _rpc(p_proc, 1, 'initialize', {})
                a_init = _rpc(a_proc, 1, 'initialize', {})
                self.assertEqual(p_init['result']['serverInfo']['name'], 'multiseat-mcp-proposer')
                self.assertEqual(a_init['result']['serverInfo']['name'], 'multiseat-mcp-approver')

                p_tools = {t['name'] for t in _rpc(p_proc, 2, 'tools/list')['result']['tools']}
                a_tools = {t['name'] for t in _rpc(a_proc, 2, 'tools/list')['result']['tools']}
                self.assertEqual(p_tools, {'proposer_seal_proposal', 'proposer_resubmit_proposal', 'proposer_get_proposal'})
                self.assertEqual(a_tools, {'approver_get_proposal', 'approver_reject_proposal', 'approver_approve_proposal'})

                before_sha = digest(b'before\n')
                target = {'logical_target_id': 'CONTRACT', 'machine_id': 'mch_TESTold',
                          'generation': 1, 'resource_id': 'FILE_CONTRACT'}

                # 1. Proposer submits v1
                st, body, is_err = _tool_result(_rpc(p_proc, 3, 'tools/call', {
                    'name': 'proposer_seal_proposal',
                    'arguments': {
                        'proposal_id': 'mcp-v1', 'target': target, 'before_sha256': before_sha,
                        'content': 'draft-v1\n', 'rollback_authorized': True,
                        'proposal_nonce': secrets.token_hex(32),
                    },
                }))
                self.assertEqual((st, is_err), (200, False))
                v1_sha = body['proposal_sha256']

                # 2. Proposer tries to self-approve via its own MCP -> forwarded -> server returns 403 ROLE_OR_SCOPE
                st_self, body_self, is_err_self = _tool_result(_rpc(p_proc, 4, 'tools/call', {
                    'name': 'approver_approve_proposal',
                    'arguments': {
                        'proposal_id': 'mcp-v1', 'proposal_sha256': v1_sha,
                        'auto_rollback_authorized': True, 'approval_nonce': secrets.token_hex(32),
                        'not_before': nb, 'expires_at': na,
                    },
                }))
                self.assertEqual((st_self, is_err_self), (403, True))
                self.assertEqual(body_self['error'], 'ROLE_OR_SCOPE')

                # 3. Approver views and rejects v1 with reason
                st, body, is_err = _tool_result(_rpc(a_proc, 3, 'tools/call', {
                    'name': 'approver_get_proposal', 'arguments': {'proposal_id': 'mcp-v1'},
                }))
                self.assertEqual((st, is_err), (200, False))
                st, body, is_err = _tool_result(_rpc(a_proc, 4, 'tools/call', {
                    'name': 'approver_reject_proposal',
                    'arguments': {
                        'proposal_id': 'mcp-v1', 'proposal_sha256': v1_sha,
                        'reason': 'Revise draft before approval',
                        'auto_rollback_authorized': True, 'approval_nonce': secrets.token_hex(32),
                        'not_before': nb, 'expires_at': na,
                    },
                }))
                self.assertEqual((st, is_err), (200, False))

                # Proposer sees rejected state and reason
                st, view_v1, _ = _tool_result(_rpc(p_proc, 5, 'tools/call', {
                    'name': 'proposer_get_proposal', 'arguments': {'proposal_id': 'mcp-v1'},
                }))
                self.assertEqual(st, 200)
                self.assertEqual(view_v1['proposal_state'], PROPOSAL_REJECTED)
                self.assertEqual(view_v1['decision_reason'], 'Revise draft before approval')

                # 4. Proposer resubmits v2 linked to v1
                st, body, is_err = _tool_result(_rpc(p_proc, 6, 'tools/call', {
                    'name': 'proposer_resubmit_proposal',
                    'arguments': {
                        'proposal_id': 'mcp-v2', 'supersedes_proposal_id': 'mcp-v1',
                        'target': target, 'before_sha256': before_sha,
                        'content': 'revised-v2\n', 'rollback_authorized': True,
                        'proposal_nonce': secrets.token_hex(32),
                    },
                }))
                self.assertEqual((st, is_err), (200, False))
                v2_sha = body['proposal_sha256']

                # 5. Approver approves v2
                st, body, is_err = _tool_result(_rpc(a_proc, 5, 'tools/call', {
                    'name': 'approver_approve_proposal',
                    'arguments': {
                        'proposal_id': 'mcp-v2', 'proposal_sha256': v2_sha,
                        'auto_rollback_authorized': True, 'approval_nonce': secrets.token_hex(32),
                        'not_before': nb, 'expires_at': na,
                    },
                }))
                self.assertEqual((st, is_err), (200, False))
                st, view_v2, _ = _tool_result(_rpc(a_proc, 6, 'tools/call', {
                    'name': 'approver_get_proposal', 'arguments': {'proposal_id': 'mcp-v2'},
                }))
                self.assertEqual(st, 200)
                self.assertEqual(view_v2['proposal_state'], PROPOSAL_APPROVED)
                self.assertEqual(view_v2['supersedes_proposal_id'], 'mcp-v1')
            finally:
                for proc in (p_proc, a_proc):
                    if proc.stdin is not None:
                        proc.stdin.close()
                    if proc.stdout is not None:
                        proc.stdout.close()
                    if proc.stderr is not None:
                        proc.stderr.close()
                    proc.wait(timeout=5)
                srv.shutdown(); th.join(timeout=5); srv.server_close()


if __name__ == '__main__':
    unittest.main()
