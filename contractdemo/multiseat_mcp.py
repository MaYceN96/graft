"""Single-role stdio MCP server for multiseat proposer and approver agents.

Each MCP process holds ONLY ONE role's scoped bearer token and controller CA,
never reads any second role's token, never touches ledger/registry/vx, and
forwards requests straight to the controller so all authorization checks remain
server-side. The target role intentionally has NO MCP entrypoint.
"""
import json
import sys
from urllib.parse import quote

from .core import require
from .multiseat_auth import read_scoped_token_file
from .multiseat_role_service import _controller_call

MCP_ALLOWED_ROLES = frozenset({'proposer', 'approver'})
MCP_PROTOCOL_VERSION = '2024-11-05'

_TARGET_SCHEMA = {
    'type': 'object',
    'description': 'Target machine and logical resource binding for the sealed proposal.',
    'properties': {
        'logical_target_id': {
            'type': 'string',
            'description': 'Logical target identifier (ASCII ID, e.g. CONTRACT).',
        },
        'machine_id': {
            'type': 'string',
            'description': 'Active target machine ID (e.g. mch_...).',
        },
        'generation': {
            'type': 'integer',
            'description': 'Active positive integer generation of the target.',
        },
        'resource_id': {
            'type': 'string',
            'description': 'Resource identifier on the target machine (e.g. FILE_CONTRACT).',
        },
    },
    'required': ['logical_target_id', 'machine_id', 'generation', 'resource_id'],
}

_PROPOSER_TOOLS = [
    {
        'name': 'proposer_seal_proposal',
        'description': 'Proposer role only: submit and seal a new proposal draft to the controller.',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'proposal_id': {
                    'type': 'string',
                    'description': 'Unique ASCII identifier for this proposal.',
                },
                'target': _TARGET_SCHEMA,
                'before_sha256': {
                    'type': 'string',
                    'description': 'Lowercase 64-hex SHA256 of the target content before modification.',
                },
                'content': {
                    'type': 'string',
                    'description': 'Proposed UTF-8 target content.',
                },
                'failure_injection': {
                    'type': 'string',
                    'description': 'Optional deterministic test marker mode (default: none).',
                },
                'rollback_authorized': {
                    'type': 'boolean',
                    'description': 'Whether automatic rollback is authorized on verification failure (default: false).',
                },
                'proposal_nonce': {
                    'type': 'string',
                    'description': 'Unique lowercase 64-hex nonce preventing replay.',
                },
            },
            'required': ['proposal_id', 'target', 'before_sha256', 'content', 'proposal_nonce'],
        },
    },
    {
        'name': 'proposer_resubmit_proposal',
        'description': 'Proposer role only: resubmit a revised proposal referencing a previously rejected proposal_id.',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'proposal_id': {
                    'type': 'string',
                    'description': 'New unique ASCII identifier for the revised proposal.',
                },
                'supersedes_proposal_id': {
                    'type': 'string',
                    'description': 'Proposal ID of the previously rejected proposal being revised.',
                },
                'target': _TARGET_SCHEMA,
                'before_sha256': {
                    'type': 'string',
                    'description': 'Lowercase 64-hex SHA256 of the target content before modification.',
                },
                'content': {
                    'type': 'string',
                    'description': 'Revised UTF-8 target content.',
                },
                'failure_injection': {
                    'type': 'string',
                    'description': 'Optional deterministic test marker mode (default: none).',
                },
                'rollback_authorized': {
                    'type': 'boolean',
                    'description': 'Whether automatic rollback is authorized on verification failure (default: false).',
                },
                'proposal_nonce': {
                    'type': 'string',
                    'description': 'Unique lowercase 64-hex nonce preventing replay.',
                },
            },
            'required': [
                'proposal_id', 'supersedes_proposal_id', 'target',
                'before_sha256', 'content', 'proposal_nonce',
            ],
        },
    },
    {
        'name': 'proposer_get_proposal',
        'description': 'Proposer role only: read proposal state, hashes, supersedes link, and rejection reason if rejected.',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'proposal_id': {
                    'type': 'string',
                    'description': 'ASCII identifier of the proposal to inspect.',
                },
            },
            'required': ['proposal_id'],
        },
    },
]

_APPROVER_TOOLS = [
    {
        'name': 'approver_get_proposal',
        'description': 'Approver role only: inspect a sealed proposal before approving or rejecting it.',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'proposal_id': {
                    'type': 'string',
                    'description': 'ASCII identifier of the proposal to inspect.',
                },
            },
            'required': ['proposal_id'],
        },
    },
    {
        'name': 'approver_reject_proposal',
        'description': 'Approver role only: reject a sealed proposal with a reason; marks it terminal rejected.',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'proposal_id': {
                    'type': 'string',
                    'description': 'ASCII identifier of the sealed proposal to reject.',
                },
                'proposal_sha256': {
                    'type': 'string',
                    'description': 'Exact lowercase 64-hex SHA256 of the sealed proposal being rejected.',
                },
                'reason': {
                    'type': 'string',
                    'description': 'Non-empty human-readable reason for rejection (1-500 chars).',
                },
                'auto_rollback_authorized': {
                    'type': 'boolean',
                    'description': 'Must match the sealed proposal rollback.authorized boolean.',
                },
                'approval_nonce': {
                    'type': 'string',
                    'description': 'Unique lowercase 64-hex nonce preventing replay.',
                },
                'not_before': {
                    'type': 'string',
                    'description': 'Validity window start timestamp (UTC RFC3339 with 6 fractional digits ending in Z).',
                },
                'expires_at': {
                    'type': 'string',
                    'description': 'Validity window end timestamp (UTC RFC3339 with 6 fractional digits ending in Z).',
                },
            },
            'required': [
                'proposal_id', 'proposal_sha256', 'reason',
                'auto_rollback_authorized', 'approval_nonce', 'not_before', 'expires_at',
            ],
        },
    },
    {
        'name': 'approver_approve_proposal',
        'description': 'Approver role only: approve a sealed proposal bound to its exact proposal_sha256.',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'proposal_id': {
                    'type': 'string',
                    'description': 'ASCII identifier of the sealed proposal to approve.',
                },
                'proposal_sha256': {
                    'type': 'string',
                    'description': 'Exact lowercase 64-hex SHA256 of the sealed proposal being approved.',
                },
                'auto_rollback_authorized': {
                    'type': 'boolean',
                    'description': 'Must match the sealed proposal rollback.authorized boolean.',
                },
                'approval_nonce': {
                    'type': 'string',
                    'description': 'Unique lowercase 64-hex nonce preventing replay.',
                },
                'not_before': {
                    'type': 'string',
                    'description': 'Validity window start timestamp (UTC RFC3339 with 6 fractional digits ending in Z).',
                },
                'expires_at': {
                    'type': 'string',
                    'description': 'Validity window end timestamp (UTC RFC3339 with 6 fractional digits ending in Z).',
                },
            },
            'required': [
                'proposal_id', 'proposal_sha256',
                'auto_rollback_authorized', 'approval_nonce', 'not_before', 'expires_at',
            ],
        },
    },
]

ROLE_TOOLS = {
    'proposer': _PROPOSER_TOOLS,
    'approver': _APPROVER_TOOLS,
}


def validate_single_role_mcp_config(cfg, expected_role):
    """Ensure config belongs to exactly one allowed role and never lists multiple token files."""
    require(isinstance(cfg, dict), 'MCP config must be an object')
    require(expected_role in MCP_ALLOWED_ROLES, 'MCP only supports proposer or approver (never target)')
    require(cfg.get('role') == expected_role, 'MCP config role must match --mcp-role')
    token_keys = [k for k in cfg if k.endswith('token_file')]
    require(token_keys == ['token_file'], 'MCP config must contain exactly one token_file key')
    require(isinstance(cfg.get('controller_url'), str) and cfg['controller_url'].startswith('https://'),
            'controller_url must be HTTPS')
    require(isinstance(cfg.get('controller_ca'), str) and bool(cfg['controller_ca']),
            'controller_ca required')
    return cfg


class SingleRoleMCPServer:
    """Zero-dependency JSON-RPC 2.0 stdio MCP server bound to a single role token."""

    def __init__(self, role, *, controller_url, controller_ca, token_file):
        require(role in MCP_ALLOWED_ROLES, 'MCP only supports proposer or approver (never target)')
        self.role = role
        self.controller_url = controller_url
        self.controller_ca = controller_ca
        # Strictly load ONLY this single role's scoped bearer token.
        self._token = read_scoped_token_file(token_file)

    def _forward(self, path, *, method='GET', body=None):
        return _controller_call(
            self.controller_url,
            path,
            method=method,
            body=body,
            token=self._token,
            ca=self.controller_ca,
        )

    def call_tool(self, name, arguments):
        args = dict(arguments or {})
        if name == 'proposer_seal_proposal':
            return self._forward('/v1/proposals/seal', method='POST', body=args)
        if name == 'proposer_resubmit_proposal':
            require(isinstance(args.get('supersedes_proposal_id'), str) and args['supersedes_proposal_id'],
                    'supersedes_proposal_id required for resubmit')
            return self._forward('/v1/proposals/seal', method='POST', body=args)
        if name in {'proposer_get_proposal', 'approver_get_proposal'}:
            pid = args['proposal_id']
            return self._forward('/v1/proposals/' + quote(pid, safe=''), method='GET')
        if name == 'approver_reject_proposal':
            pid = args.pop('proposal_id')
            args['decision'] = 'reject'
            return self._forward(
                '/v1/proposals/' + quote(pid, safe='') + '/decisions', method='POST', body=args
            )
        if name == 'approver_approve_proposal':
            pid = args.pop('proposal_id')
            args['decision'] = 'approve'
            return self._forward(
                '/v1/proposals/' + quote(pid, safe='') + '/decisions', method='POST', body=args
            )
        raise KeyError(f'unknown tool: {name}')

    def handle_message(self, msg):
        if not isinstance(msg, dict) or msg.get('jsonrpc') != '2.0':
            return {'jsonrpc': '2.0', 'id': None, 'error': {'code': -32600, 'message': 'Invalid Request'}}
        msg_id = msg.get('id')
        method = msg.get('method')
        params = msg.get('params') or {}

        # Notifications have no id and expect no response.
        if msg_id is None and isinstance(method, str) and method.startswith('notifications/'):
            return None

        if method == 'initialize':
            return {
                'jsonrpc': '2.0',
                'id': msg_id,
                'result': {
                    'protocolVersion': MCP_PROTOCOL_VERSION,
                    'capabilities': {'tools': {}},
                    'serverInfo': {'name': f'multiseat-mcp-{self.role}', 'version': '1.0.0'},
                },
            }
        if method == 'ping':
            return {'jsonrpc': '2.0', 'id': msg_id, 'result': {}}
        if method == 'tools/list':
            return {
                'jsonrpc': '2.0',
                'id': msg_id,
                'result': {'tools': ROLE_TOOLS[self.role]},
            }
        if method == 'tools/call':
            name = params.get('name')
            tool_args = params.get('arguments') or {}
            try:
                code, resp = self.call_tool(name, tool_args)
            except KeyError as err:
                return {'jsonrpc': '2.0', 'id': msg_id, 'error': {'code': -32602, 'message': str(err)}}
            except Exception as err:
                return {'jsonrpc': '2.0', 'id': msg_id, 'error': {'code': -32603, 'message': type(err).__name__}}
            return {
                'jsonrpc': '2.0',
                'id': msg_id,
                'result': {
                    'content': [{
                        'type': 'text',
                        'text': json.dumps({'http_status': code, 'body': resp}, sort_keys=True),
                    }],
                    'isError': code >= 400,
                },
            }
        return {'jsonrpc': '2.0', 'id': msg_id, 'error': {'code': -32601, 'message': f'Method not found: {method}'}}

    def serve_stdio(self, stdin=None, stdout=None):
        in_stream = sys.stdin if stdin is None else stdin
        out_stream = sys.stdout if stdout is None else stdout
        for line in in_stream:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                resp = {'jsonrpc': '2.0', 'id': None, 'error': {'code': -32700, 'message': 'Parse error'}}
            else:
                resp = self.handle_message(msg)
            if resp is not None:
                out_stream.write(json.dumps(resp, sort_keys=True) + '\n')
                out_stream.flush()
