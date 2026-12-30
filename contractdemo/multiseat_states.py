"""Centralized multiseat state names, lifecycle enums, and legacy alias mapping.

Design inputs: the team's frozen v3 interface and state-machine design notes
(2026-12-27), kept privately.

Legacy ledger entries keep their original schema and strings; this module maps
concepts without reinterpreting historical ledger files.
"""

# Proposal-line states
PROPOSAL_DRAFTED = 'drafted'
PROPOSAL_SEALED = 'sealed'
PROPOSAL_AWAITING_APPROVAL = 'awaiting_approval'
PROPOSAL_APPROVED = 'approved'
PROPOSAL_REJECTED = 'rejected'
PROPOSAL_EXPIRED = 'expired'
PROPOSAL_SUPERSEDED = 'superseded'
PROPOSAL_REVOKED = 'revoked'

PROPOSAL_TERMINAL_STATES = frozenset({
    PROPOSAL_REJECTED,
    PROPOSAL_EXPIRED,
    PROPOSAL_SUPERSEDED,
    PROPOSAL_REVOKED,
})

# Execution-line states (aligned with frozen v3 + state-machine errata)
EXEC_FROZEN = 'frozen'
EXEC_POINT_READY = 'point_ready'
EXEC_WRITE_INTENT = 'write_intent'
EXEC_GRANT_ISSUED = 'grant_issued'
EXEC_WRITE_ATTEMPTED = 'write_attempted'
EXEC_WRITTEN_UNVERIFIED = 'written_unverified'
EXEC_VERIFIED = 'verified'
EXEC_ROLLING_BACK = 'rolling_back'
# Event name / legacy alias retained for compatibility reference
EXEC_ROLLBACK_STARTED = 'rollback_started'
EXEC_ROLLED_BACK = 'rolled_back'
EXEC_ROLLBACK_FAILED = 'rollback_failed'
EXEC_PENDING_REVIEW = 'pending_review'
EXEC_ABORTED_UNWRITTEN = 'aborted_unwritten'
EXEC_WRITES_RESTORED = 'writes_restored'

EXEC_TERMINAL_OUTCOMES = frozenset({
    EXEC_ROLLED_BACK,
    EXEC_ABORTED_UNWRITTEN,
})

# Unified G8 terminal set across proposal and business execution (v3 + errata 1 & 2).
# Only exception: rolled_back with pre-bound recovery_id + fenced old machine +
# new machine/generation/credential may append a writes_restored restore record
# without reopening the proposal or issuing a new business grant.
ALL_TERMINAL_STATES = PROPOSAL_TERMINAL_STATES | EXEC_TERMINAL_OUTCOMES

# Lifecycle event enums (fixed by 2026-12-27 11:29 decision doc)
LIFECYCLE_CREDENTIAL_ROTATION_NORMAL = 'credential_rotation_normal'
LIFECYCLE_CREDENTIAL_REVOKED_COMPROMISE = 'credential_revoked_compromise'
LIFECYCLE_TARGET_GENERATION_ROTATION = 'target_generation_rotation'

LIFECYCLE_EVENTS = frozenset({
    LIFECYCLE_CREDENTIAL_ROTATION_NORMAL,
    LIFECYCLE_CREDENTIAL_REVOKED_COMPROMISE,
    LIFECYCLE_TARGET_GENERATION_ROTATION,
})

# Restore / unfreeze permit kinds (must never be confused with one another)
PERMIT_ABORT_UNFREEZE = 'abort_unfreeze'
PERMIT_VERIFIED_RESTORE = 'verified_restore'
PERMIT_ROLLBACK_RESTORE = 'rollback_restore'

RESTORE_PERMIT_KINDS = frozenset({
    PERMIT_ABORT_UNFREEZE,
    PERMIT_VERIFIED_RESTORE,
    PERMIT_ROLLBACK_RESTORE,
})

# Seat/identity line states
IDENTITY_STAGED = 'staged'
IDENTITY_ACTIVE = 'active'
IDENTITY_FENCED = 'fenced'
IDENTITY_RETIRED = 'retired'

# Legacy-to-multiseat semantic mapping (for reference only; never mutates old ledgers)
LEGACY_TO_MULTISEAT_SEMANTICS = {
    'write_attempted': EXEC_WRITE_INTENT,
    'write_authorized': EXEC_GRANT_ISSUED,
    'grant_used=true': EXEC_WRITE_ATTEMPTED,
    'applied': EXEC_WRITTEN_UNVERIFIED,
    'rollback_started': EXEC_ROLLING_BACK,
    'rolling_back': EXEC_ROLLING_BACK,
    'write_qualified': EXEC_GRANT_ISSUED,
}

# Fixed HTTP/domain error codes (interface review v1, section 3)
ERROR_AUTH_INVALID = (401, 'AUTH_INVALID')
ERROR_ROLE_OR_SCOPE = (403, 'ROLE_OR_SCOPE')
ERROR_SEALED_MISMATCH = (409, 'SEALED_MISMATCH')
ERROR_GENERATION_STALE = (409, 'GENERATION_STALE')
ERROR_REPLAY = (409, 'REPLAY')
ERROR_STATE_CONFLICT = (409, 'STATE_CONFLICT')
ERROR_EXPIRED = (410, 'EXPIRED')
ERROR_OUTCOME_UNDETERMINED = (503, 'OUTCOME_UNDETERMINED')
