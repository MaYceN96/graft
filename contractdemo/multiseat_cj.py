"""CJ-v1 restricted canonical JSON, proposal sealing, and approval validation.

Implements interface review v1, section 2 rules:
- UTF-8, sorted ASCII keys, compact separators (',', ':'), ensure_ascii=False.
- Only schema-allowed str, bool, non-negative int, dict (no float/NaN/Infinity/null/list).
- Rejects duplicate keys, unknown fields, invalid UTF-8, lone surrogates.
- Preserves exact UTF-8 bytes and newlines in content (no Unicode normalization/trim/CRLF rewrite).
- Content max 48 KiB; total encoded object/request max 64 KiB.
- Controller UTC RFC3339 timestamps with exactly 6 fractional digits ending in 'Z'.
- Nonces and SHA-256 digests are lowercase 64-char hex.
"""
import datetime as dt
import hashlib
import json
import re

CANONICALIZATION = 'CJ-v1'
SCHEMA_VERSION = 1
MAX_CONTENT_BYTES = 48 * 1024
MAX_REQUEST_BYTES = 64 * 1024

_HEX64_RE = re.compile(r'^[0-9a-f]{64}$')
_ASCII_ID_RE = re.compile(r'^[A-Za-z0-9._:/-]+$')
_RFC3339_UTC6_RE = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$')

ALLOWED_INJECTIONS = frozenset({'none', 'append-marker-v1'})
ALLOWED_DECISIONS = frozenset({'approve', 'reject'})

TARGET_KEYS = frozenset({'logical_target_id', 'machine_id', 'generation', 'resource_id'})
ROLLBACK_KEYS = frozenset({'authorized', 'scope', 'replacement_policy'})
PROPOSAL_KEYS = frozenset({
    'schema_version',
    'canonicalization',
    'run_id',
    'proposal_id',
    'proposer_subject',
    'proposer_credential_epoch',
    'target',
    'before_sha256',
    'content_encoding',
    'content',
    'desired_after_sha256',
    'failure_injection',
    'failure_rule',
    'rollback',
    'proposal_nonce',
    'sealed_at',
})
APPROVAL_KEYS = frozenset({
    'schema_version',
    'run_id',
    'proposal_id',
    'proposal_sha256',
    'approver_subject',
    'approver_credential_epoch',
    'target_machine_id',
    'target_generation',
    'before_sha256',
    'decision',
    'auto_rollback_authorized',
    'approval_nonce',
    'approved_at',
    'not_before',
    'expires_at',
})


class CJError(ValueError):
    """Raised when input violates CJ-v1 encoding or schema constraints."""


def _cj_require(cond, msg):
    if not cond:
        raise CJError(msg)


def is_hex64(value):
    return isinstance(value, str) and bool(_HEX64_RE.fullmatch(value))


def is_ascii_id(value, max_len=128):
    return (
        isinstance(value, str)
        and 0 < len(value) <= max_len
        and value.isascii()
        and bool(_ASCII_ID_RE.fullmatch(value))
    )


def utc_now_rfc3339():
    now = dt.datetime.now(dt.timezone.utc)
    return now.strftime('%Y-%m-%dT%H:%M:%S.') + f'{now.microsecond:06d}Z'


def format_utc_rfc3339(value):
    _cj_require(isinstance(value, dt.datetime) and value.utcoffset() == dt.timedelta(0),
                'UTC datetime required')
    return value.strftime('%Y-%m-%dT%H:%M:%S.') + f'{value.microsecond:06d}Z'


def parse_utc_rfc3339(value):
    _cj_require(isinstance(value, str) and bool(_RFC3339_UTC6_RE.fullmatch(value)),
                'timestamp must be UTC RFC3339 with 6 fractional digits ending in Z')
    try:
        return dt.datetime.strptime(value, '%Y-%m-%dT%H:%M:%S.%fZ').replace(tzinfo=dt.timezone.utc)
    except ValueError as err:
        raise CJError('invalid UTC timestamp') from err


def time_in_half_open_window(now_utc, not_before, expires_at):
    """Returns True iff not_before <= now_utc < expires_at."""
    t_now = parse_utc_rfc3339(now_utc) if isinstance(now_utc, str) else now_utc
    t_nb = parse_utc_rfc3339(not_before) if isinstance(not_before, str) else not_before
    t_exp = parse_utc_rfc3339(expires_at) if isinstance(expires_at, str) else expires_at
    _cj_require(t_now.utcoffset() == dt.timedelta(0), 'controller clock must be UTC')
    return t_nb <= t_now < t_exp


def _check_no_surrogates(text):
    for ch in text:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise CJError('lone surrogate prohibited in CJ-v1')


def _validate_value(val, depth=0):
    _cj_require(depth <= 16, 'nesting too deep')
    if isinstance(val, bool):
        return
    if isinstance(val, int):
        _cj_require(val >= 0, 'negative integer prohibited in CJ-v1')
        return
    if isinstance(val, str):
        _check_no_surrogates(val)
        return
    if isinstance(val, dict):
        for k, v in val.items():
            _cj_require(isinstance(k, str) and k.isascii() and len(k) > 0,
                        'CJ-v1 object keys must be non-empty ASCII strings')
            _validate_value(v, depth + 1)
        return
    # Explicitly rejects float, None/null, list/array, and arbitrary objects.
    raise CJError('unsupported CJ-v1 value type: ' + type(val).__name__)


def _check_exact_keys(obj, allowed, label):
    _cj_require(isinstance(obj, dict), label + ' must be an object')
    keys = set(obj.keys())
    unknown = keys - allowed
    missing = allowed - keys
    _cj_require(not unknown, f'{label} has unknown fields: {sorted(unknown)}')
    _cj_require(not missing, f'{label} missing fields: {sorted(missing)}')


def cj_encode(obj, *, max_bytes=MAX_REQUEST_BYTES):
    _cj_require(isinstance(obj, dict), 'CJ-v1 root must be an object')
    _validate_value(obj)
    raw = json.dumps(
        obj,
        sort_keys=True,
        separators=(',', ':'),
        ensure_ascii=False,
        allow_nan=False,
    ).encode('utf-8', errors='strict')
    _cj_require(len(raw) <= max_bytes, f'CJ-v1 payload exceeds {max_bytes} bytes')
    return raw


def cj_sha256(obj):
    return hashlib.sha256(cj_encode(obj)).hexdigest()


def _no_duplicate_pairs(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise CJError(f'duplicate JSON key: {k}')
        result[k] = v
    return result


def _reject_constant(token):
    raise CJError(f'disallowed JSON constant: {token}')


def _reject_float(token):
    raise CJError(f'float prohibited in CJ-v1: {token}')


def cj_decode(raw_bytes, *, max_bytes=MAX_REQUEST_BYTES):
    _cj_require(isinstance(raw_bytes, (bytes, bytearray)), 'raw bytes required')
    _cj_require(0 < len(raw_bytes) <= max_bytes, f'JSON body size must be 1..{max_bytes} bytes')
    try:
        text = raw_bytes.decode('utf-8', errors='strict')
    except UnicodeDecodeError as err:
        raise CJError('invalid UTF-8') from err
    try:
        obj = json.loads(
            text,
            object_pairs_hook=_no_duplicate_pairs,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
        )
    except CJError:
        raise
    except (ValueError, TypeError) as err:
        raise CJError('malformed JSON') from err
    _cj_require(isinstance(obj, dict), 'CJ-v1 root must be an object')
    _validate_value(obj)
    return obj


def _require_pos_int(val, label):
    _cj_require(type(val) is int and val >= 1, f'{label} must be a positive integer')


def _require_nonneg_int(val, label):
    _cj_require(type(val) is int and val >= 0, f'{label} must be a non-negative integer')


def validate_sealed_proposal(obj):
    _check_exact_keys(obj, PROPOSAL_KEYS, 'proposal')
    _cj_require(type(obj['schema_version']) is int and obj['schema_version'] == SCHEMA_VERSION,
                'schema_version must be 1')
    _cj_require(obj['canonicalization'] == CANONICALIZATION, 'canonicalization must be CJ-v1')
    _cj_require(is_ascii_id(obj['run_id']), 'invalid run_id')
    _cj_require(is_ascii_id(obj['proposal_id']), 'invalid proposal_id')
    _cj_require(is_ascii_id(obj['proposer_subject']), 'invalid proposer_subject')
    _require_pos_int(obj['proposer_credential_epoch'], 'proposer_credential_epoch')

    target = obj['target']
    _check_exact_keys(target, TARGET_KEYS, 'proposal.target')
    _cj_require(is_ascii_id(target['logical_target_id']), 'invalid logical_target_id')
    _cj_require(is_ascii_id(target['machine_id']), 'invalid target.machine_id')
    _require_pos_int(target['generation'], 'target.generation')
    _cj_require(is_ascii_id(target['resource_id']), 'invalid target.resource_id')

    _cj_require(is_hex64(obj['before_sha256']), 'before_sha256 must be lowercase hex64')
    _cj_require(obj['content_encoding'] == 'utf-8', 'content_encoding must be utf-8')
    _cj_require(isinstance(obj['content'], str), 'content must be string')
    _check_no_surrogates(obj['content'])
    content_bytes = obj['content'].encode('utf-8', errors='strict')
    _cj_require(len(content_bytes) <= MAX_CONTENT_BYTES,
                f'content exceeds {MAX_CONTENT_BYTES} bytes')
    expected_after = hashlib.sha256(content_bytes).hexdigest()
    _cj_require(is_hex64(obj['desired_after_sha256']),
                'desired_after_sha256 must be lowercase hex64')
    _cj_require(obj['desired_after_sha256'] == expected_after,
                'desired_after_sha256 does not match exact content UTF-8 bytes')

    inj = obj['failure_injection']
    _cj_require(inj in ALLOWED_INJECTIONS, 'unsupported failure_injection')
    if inj == 'none':
        _cj_require(obj['failure_rule'] == 'none', 'failure_rule must be none when injection=none')
    else:
        _cj_require(obj['failure_rule'] == 'exact-approved-marker-bytes',
                    'failure_rule must be exact-approved-marker-bytes for append-marker-v1')

    rollback = obj['rollback']
    _check_exact_keys(rollback, ROLLBACK_KEYS, 'proposal.rollback')
    _cj_require(type(rollback['authorized']) is bool, 'rollback.authorized must be boolean')
    _cj_require(rollback['scope'] == 'all-disks-of-target-point', 'invalid rollback.scope')
    _cj_require(rollback['replacement_policy'] == 'controller-derived-once',
                'invalid rollback.replacement_policy')

    _cj_require(is_hex64(obj['proposal_nonce']), 'proposal_nonce must be lowercase hex64')
    parse_utc_rfc3339(obj['sealed_at'])
    # Also enforce total 64 KiB cap
    cj_encode(obj, max_bytes=MAX_REQUEST_BYTES)
    return obj


def build_sealed_proposal(
    *,
    run_id,
    proposal_id,
    proposer_subject,
    proposer_credential_epoch,
    target,
    before_sha256,
    content,
    failure_injection='none',
    rollback_authorized=False,
    proposal_nonce,
    sealed_at=None,
):
    _cj_require(isinstance(content, str), 'content must be string')
    _check_no_surrogates(content)
    content_bytes = content.encode('utf-8', errors='strict')
    _cj_require(len(content_bytes) <= MAX_CONTENT_BYTES,
                f'content exceeds {MAX_CONTENT_BYTES} bytes')
    proposal = {
        'schema_version': SCHEMA_VERSION,
        'canonicalization': CANONICALIZATION,
        'run_id': run_id,
        'proposal_id': proposal_id,
        'proposer_subject': proposer_subject,
        'proposer_credential_epoch': proposer_credential_epoch,
        'target': {
            'logical_target_id': target['logical_target_id'],
            'machine_id': target['machine_id'],
            'generation': target['generation'],
            'resource_id': target['resource_id'],
        },
        'before_sha256': before_sha256,
        'content_encoding': 'utf-8',
        'content': content,
        'desired_after_sha256': hashlib.sha256(content_bytes).hexdigest(),
        'failure_injection': failure_injection,
        'failure_rule': 'none' if failure_injection == 'none' else 'exact-approved-marker-bytes',
        'rollback': {
            'authorized': bool(rollback_authorized),
            'scope': 'all-disks-of-target-point',
            'replacement_policy': 'controller-derived-once',
        },
        'proposal_nonce': proposal_nonce,
        'sealed_at': sealed_at if sealed_at is not None else utc_now_rfc3339(),
    }
    validate_sealed_proposal(proposal)
    return proposal, cj_sha256(proposal)


def validate_approval(obj):
    _check_exact_keys(obj, APPROVAL_KEYS, 'approval')
    _cj_require(type(obj['schema_version']) is int and obj['schema_version'] == SCHEMA_VERSION,
                'schema_version must be 1')
    _cj_require(is_ascii_id(obj['run_id']), 'invalid run_id')
    _cj_require(is_ascii_id(obj['proposal_id']), 'invalid proposal_id')
    _cj_require(is_hex64(obj['proposal_sha256']), 'proposal_sha256 must be lowercase hex64')
    _cj_require(is_ascii_id(obj['approver_subject']), 'invalid approver_subject')
    _require_pos_int(obj['approver_credential_epoch'], 'approver_credential_epoch')
    _cj_require(is_ascii_id(obj['target_machine_id']), 'invalid target_machine_id')
    _require_pos_int(obj['target_generation'], 'target_generation')
    _cj_require(is_hex64(obj['before_sha256']), 'before_sha256 must be lowercase hex64')
    _cj_require(obj['decision'] in ALLOWED_DECISIONS, 'decision must be approve or reject')
    _cj_require(type(obj['auto_rollback_authorized']) is bool,
                'auto_rollback_authorized must be boolean')
    _cj_require(is_hex64(obj['approval_nonce']), 'approval_nonce must be lowercase hex64')
    parse_utc_rfc3339(obj['approved_at'])
    t_nb = parse_utc_rfc3339(obj['not_before'])
    t_exp = parse_utc_rfc3339(obj['expires_at'])
    _cj_require(t_nb < t_exp, 'not_before must be strictly before expires_at')
    cj_encode(obj, max_bytes=MAX_REQUEST_BYTES)
    return obj


def build_approval(
    *,
    sealed_proposal,
    proposal_sha256,
    approver_subject,
    approver_credential_epoch,
    decision,
    auto_rollback_authorized,
    approval_nonce,
    not_before,
    expires_at,
    approved_at=None,
):
    validate_sealed_proposal(sealed_proposal)
    _cj_require(cj_sha256(sealed_proposal) == proposal_sha256, 'proposal_sha256 mismatch')
    _cj_require(approver_subject != sealed_proposal['proposer_subject'],
                'approver subject must differ from proposer subject')
    _cj_require(bool(auto_rollback_authorized) == sealed_proposal['rollback']['authorized'],
                'auto_rollback_authorized must match sealed proposal rollback.authorized')
    approval = {
        'schema_version': SCHEMA_VERSION,
        'run_id': sealed_proposal['run_id'],
        'proposal_id': sealed_proposal['proposal_id'],
        'proposal_sha256': proposal_sha256,
        'approver_subject': approver_subject,
        'approver_credential_epoch': approver_credential_epoch,
        'target_machine_id': sealed_proposal['target']['machine_id'],
        'target_generation': sealed_proposal['target']['generation'],
        'before_sha256': sealed_proposal['before_sha256'],
        'decision': decision,
        'auto_rollback_authorized': bool(auto_rollback_authorized),
        'approval_nonce': approval_nonce,
        'approved_at': approved_at if approved_at is not None else utc_now_rfc3339(),
        'not_before': not_before,
        'expires_at': expires_at,
    }
    validate_approval(approval)
    return approval, cj_sha256(approval)
