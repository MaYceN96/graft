"""Scoped bearer token registry, Principal mapping, and public whitelist redaction.

Mainline authentication:
- Standard server-side TLS (internal self-signed TLS if self-signed cert is used; never claim mTLS).
- Per-role high-entropy scoped bearer token (>= 32 bytes random entropy).
- Server-side private registry mapping token SHA-256 verifier (constant-time compare) to Principal.
- Strict file permission checks: config directory 0700, secret files 0600, no symlinks.
- Public outputs are generated strictly via field whitelist; raw tokens, Authorization headers,
  verifiers/fingerprints, plaintext grants, stdin, and registry dumps never leave the boundary.
"""
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat

from .multiseat_cj import parse_utc_rfc3339, time_in_half_open_window, utc_now_rfc3339
from .multiseat_states import (
    ERROR_AUTH_INVALID,
    ERROR_EXPIRED,
    ERROR_ROLE_OR_SCOPE,
    IDENTITY_ACTIVE,
    IDENTITY_FENCED,
    IDENTITY_RETIRED,
    IDENTITY_STAGED,
)

ALLOWED_ROLES = frozenset({'proposer', 'approver', 'target', 'operator'})
REQUIRED_REGISTRY_FIELDS = frozenset({
    'credential_id',
    'subject',
    'role',
    'run_id',
    'machine_id',
    'allowed_target_ids',
    'credential_epoch',
    'verifier',
    'not_before',
    'not_after',
    'registry_revision',
})

# Strict public evidence / audit whitelist (interface review v2, section 4)
PUBLIC_EVENT_WHITELIST = frozenset({
    'event_id',
    'request_id',
    'run_id',
    'proposal_id',
    'proposal_sha256',
    'approval_sha256',
    'execution_id',
    'recovery_id',
    'subject',
    'role',
    'credential_id',
    'credential_epoch',
    'registry_revision',
    'target_machine_id',
    'target_generation',
    'stage',
    'started_at',
    'completed_at',
    'result',
    'error_code',
    'evidence_sha256',
    'channel',
    'observer',
    'expected_sha256',
    'actual_sha256',
    'route_id',
    'probe_nonce',
    'connection_close',
    'observed_at',
})

FORBIDDEN_PUBLIC_KEYS = frozenset({
    'token',
    'bearer',
    'authorization',
    'verifier',
    'credential_fingerprint',
    'grant',
    'grant_raw',
    'grant_plaintext',
    'stdin',
    'stdin_raw',
    'registry_dump',
    'tls_key',
    'api_key',
})

_PRIVATE_IP_RE = re.compile(
    r'\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}'
    r'|192\.168\.\d{1,3}\.\d{1,3}'
    r'|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b'
)
_BEARER_RE = re.compile(r'Bearer\s+[A-Za-z0-9._~+/-]{12,}', re.IGNORECASE)
_KEY_FIELD_RE = re.compile(
    r'"(?:authorization|token|verifier|credential_fingerprint|grant_raw|api_key|tls_key|stdin_raw)"\s*:',
    re.IGNORECASE,
)


class MultiseatError(Exception):
    def __init__(self, http_status, code, message=''):
        super().__init__(f'{http_status} {code}: {message}' if message else f'{http_status} {code}')
        self.http_status = http_status
        self.code = code
        self.public_message = code

    @classmethod
    def from_spec(cls, spec, message=''):
        return cls(spec[0], spec[1], message)


@dataclass(frozen=True)
class Principal:
    credential_id: str
    subject: str
    role: str
    run_id: str
    machine_id: str
    allowed_target_ids: tuple
    credential_epoch: int
    registry_revision: int


def generate_credential_id():
    """Generate a random non-secret credential_id (per-run, stable within a run).

    Explicitly NOT derived from token, verifier, or any secret digest.
    """
    return 'cid_' + secrets.token_hex(12)


def generate_scoped_token():
    """Generate a URL-safe token with 32 bytes (256 bits) of random entropy."""
    return secrets.token_urlsafe(32)


def token_verifier(token):
    return hashlib.sha256(token.encode('utf-8')).hexdigest()


def check_private_path(path, *, is_dir=False, expected_uid=None):
    p = Path(path)
    if p.is_symlink():
        raise MultiseatError.from_spec(ERROR_AUTH_INVALID, 'symlink prohibited')
    st = os.lstat(p)
    if is_dir:
        if not stat.S_ISDIR(st.st_mode):
            raise MultiseatError.from_spec(ERROR_AUTH_INVALID, 'directory required')
        if st.st_mode & 0o077 != 0:
            raise MultiseatError.from_spec(ERROR_AUTH_INVALID, 'directory must be 0700')
    else:
        if not stat.S_ISREG(st.st_mode):
            raise MultiseatError.from_spec(ERROR_AUTH_INVALID, 'regular file required')
        if st.st_mode & 0o077 != 0:
            raise MultiseatError.from_spec(ERROR_AUTH_INVALID, 'secret file must be 0600')
    if expected_uid is not None and st.st_uid != expected_uid:
        raise MultiseatError.from_spec(ERROR_AUTH_INVALID, 'unexpected owner')
    return p


def read_scoped_token_file(path, *, expected_uid=None, allow_fake=False):
    p = check_private_path(path, is_dir=False, expected_uid=expected_uid)
    token = p.read_text(encoding='utf-8').strip()
    if len(token) < 40 or (not allow_fake and token.startswith('FAKE')):
        raise MultiseatError.from_spec(ERROR_AUTH_INVALID, 'weak token rejected')
    return token


def _validate_registry_entry(entry):
    if not isinstance(entry, dict):
        raise ValueError('registry entry must be dict')
    missing = REQUIRED_REGISTRY_FIELDS - set(entry.keys())
    if missing:
        raise ValueError(f'registry entry missing fields: {sorted(missing)}')
    if entry['role'] not in ALLOWED_ROLES:
        raise ValueError('invalid role in registry')
    if type(entry['credential_epoch']) is not int or entry['credential_epoch'] < 1:
        raise ValueError('credential_epoch must be positive int')
    if type(entry['registry_revision']) is not int or entry['registry_revision'] < 1:
        raise ValueError('registry_revision must be positive int')
    verifier = entry['verifier']
    if not isinstance(verifier, str) or len(verifier) != 64 or not all(
        c in '0123456789abcdef' for c in verifier
    ):
        raise ValueError('verifier must be lowercase SHA-256 hex64')
    allowed_targets = entry['allowed_target_ids']
    if not isinstance(allowed_targets, list) or not all(isinstance(t, str) and t for t in allowed_targets):
        raise ValueError('allowed_target_ids must be list of non-empty strings')
    parse_utc_rfc3339(entry['not_before'])
    parse_utc_rfc3339(entry['not_after'])


class CredentialRegistry:
    """In-memory view of the private role/credential registry."""

    def __init__(self, entries, *, revision):
        if type(revision) is not int or revision < 1:
            raise ValueError('registry revision must be positive int')
        self.revision = revision
        self._entries = []
        seen_ids = set()
        for raw in entries:
            _validate_registry_entry(raw)
            cid = raw['credential_id']
            if cid in seen_ids:
                raise ValueError(f'duplicate credential_id: {cid}')
            seen_ids.add(cid)
            self._entries.append(dict(raw, allowed_target_ids=tuple(raw['allowed_target_ids'])))

    @classmethod
    def from_file(cls, path, *, expected_uid=None):
        p = Path(path)
        check_private_path(p.parent, is_dir=True, expected_uid=expected_uid)
        check_private_path(p, is_dir=False, expected_uid=expected_uid)
        data = json.loads(p.read_text(encoding='utf-8'))
        if not isinstance(data, dict) or 'revision' not in data or 'credentials' not in data:
            raise ValueError('invalid registry file shape')
        return cls(data['credentials'], revision=data['revision'])

    def authenticate_bearer(self, auth_header, *, now_utc=None, expected_run_id=None,
                            revoked_credential_ids=(), identity_states=None):
        """Authenticate Authorization: Bearer <token> and map to Principal.

        Always uses constant-time comparison and never includes the raw token
        or verifier in exception messages or logs.
        """
        if not isinstance(auth_header, str) or not auth_header.startswith('Bearer '):
            raise MultiseatError.from_spec(ERROR_AUTH_INVALID, 'missing bearer')
        token = auth_header[7:]
        if not token or len(token) < 40:
            raise MultiseatError.from_spec(ERROR_AUTH_INVALID, 'invalid bearer')
        presented = token_verifier(token)
        matched = None
        for entry in self._entries:
            if hmac.compare_digest(entry['verifier'], presented):
                matched = entry
        if matched is None:
            raise MultiseatError.from_spec(ERROR_AUTH_INVALID, 'unknown credential')
        if matched['credential_id'] in revoked_credential_ids:
            raise MultiseatError.from_spec(ERROR_AUTH_INVALID, 'credential revoked')
        if identity_states is not None:
            st = identity_states.get(matched['credential_id'], IDENTITY_ACTIVE)
            if st in {IDENTITY_FENCED, IDENTITY_RETIRED}:
                raise MultiseatError.from_spec(ERROR_AUTH_INVALID, 'credential inactive')
            if st == IDENTITY_STAGED:
                # Staged credentials are limited by callers to health/preflight only.
                pass
        if expected_run_id is not None and matched['run_id'] != expected_run_id:
            raise MultiseatError.from_spec(ERROR_ROLE_OR_SCOPE, 'run mismatch')
        ts = now_utc if now_utc is not None else utc_now_rfc3339()
        if not time_in_half_open_window(ts, matched['not_before'], matched['not_after']):
            raise MultiseatError.from_spec(ERROR_EXPIRED, 'credential outside validity window')
        return Principal(
            credential_id=matched['credential_id'],
            subject=matched['subject'],
            role=matched['role'],
            run_id=matched['run_id'],
            machine_id=matched['machine_id'],
            allowed_target_ids=matched['allowed_target_ids'],
            credential_epoch=matched['credential_epoch'],
            registry_revision=self.revision,
        )

    def require_role(self, principal, allowed_roles, *, target_id=None):
        if principal.role not in allowed_roles:
            raise MultiseatError.from_spec(ERROR_ROLE_OR_SCOPE, 'role not permitted')
        if target_id is not None and target_id not in principal.allowed_target_ids:
            raise MultiseatError.from_spec(ERROR_ROLE_OR_SCOPE, 'target out of scope')


def public_event_whitelist(event):
    """Build a public-safe dict strictly from the allowlisted fields."""
    if not isinstance(event, dict):
        return {}
    out = {}
    for key in PUBLIC_EVENT_WHITELIST:
        if key in event:
            val = event[key]
            if isinstance(val, (str, int, bool)) or val is None:
                out[key] = val
    return out


def scan_for_secrets(text, *, canaries=()):
    """Scan text for leaked tokens, credential fields, private IPs, or canaries.

    Returns ONLY redacted counts; never echoes matched secret values.
    """
    counts = {
        'bearer_header_hits': len(_BEARER_RE.findall(text)),
        'credential_field_hits': len(_KEY_FIELD_RE.findall(text)),
        'private_ip_hits': len(_PRIVATE_IP_RE.findall(text)),
        'canary_hits': 0,
    }
    for secret in canaries:
        if secret and secret in text:
            counts['canary_hits'] += 1
    counts['total_hits'] = sum(counts.values())
    return counts
