"""Deterministic domain fixtures and objective review checks for the Graft showcase.

NOTE: Preset defects in v1 drafts are intentionally real defects (missing required
sections / failing unit tests). Reviewer agents/functions NEVER receive hints such
as "must reject the first draft"; they inspect the actual content against objective
domain criteria and record their real verdict verbatim.
"""
from __future__ import annotations

import ast
import subprocess
import sys
import tempfile
from pathlib import Path

REQUIRED_DOC_SECTIONS = (
    '## Summary',
    '## Scope',
    '## Rollback Plan',
    '## Verification',
)

DOC_BEFORE_CONTENT = """# Deployment Plan Draft

Status: baseline
"""

DOC_V1_DEFECTIVE = """# Deployment Plan: Multi-Domain Relay

## Summary
Deploy the relay configuration for the doc domain target.

## Scope
Only updates the doc domain markdown artifact via the graft controller.
"""
# Real defect: missing '## Rollback Plan' and '## Verification' sections.

DOC_V2_FIXED = """# Deployment Plan: Multi-Domain Relay

## Summary
Deploy the relay configuration for the doc domain target.

## Scope
Only updates the doc domain markdown artifact via the graft controller.

## Rollback Plan
If post-apply SHA256 verification fails, revert to the frozen snapshot
point and fence the previous target machine generation before rotating routes.

## Verification
Confirm independent direct readback and port readback both match the sealed
proposal SHA256 before marking the execution verified.
"""

CODE_BEFORE_CONTENT = '''"""Greeting helper module (baseline)."""


def format_badge(name: str, count: int) -> str:
    return f"{name}: {count}"
'''

CODE_V1_DEFECTIVE = '''"""Greeting helper module (v1 patch)."""


def format_badge(name: str, count: int) -> str:
    # Real defect: off-by-one/wrong pluralization when count == 1
    return f"{name}: {count} items"
'''

CODE_V2_FIXED = '''"""Greeting helper module (v2 patch)."""


def format_badge(name: str, count: int) -> str:
    unit = "item" if count == 1 else "items"
    return f"{name}: {count} {unit}"
'''

# Runtime-only failure patch: passes static syntax/unit review for format_badge,
# and is executed with the controller's deterministic runtime failure marker
# (append-marker-v1) so the post-apply health/readback check fails and triggers
# automatic P0 rollback to the pre-apply snapshot point.
CODE_V3_RUNTIME_FAIL = '''"""Greeting helper module (v3 telemetry patch)."""


def format_badge(name: str, count: int) -> str:
    unit = "item" if count == 1 else "items"
    return f"{name}: {count} {unit} [v3]"
'''


def review_doc_content(content: str) -> tuple[bool, str]:
    """Objective document reviewer (no 'reject first' hint).

    Checks that all required deployment-plan sections are present and non-empty.
    """
    missing = []
    for header in REQUIRED_DOC_SECTIONS:
        if header not in content:
            missing.append(header)
            continue
        after = content.split(header, 1)[1]
        next_sec = after.split('\n## ', 1)[0].strip()
        if not next_sec:
            missing.append(f'{header} (empty)')
    if missing:
        return False, f"Missing or empty required sections: {', '.join(missing)}"
    return True, "All required sections present and non-empty."


def run_code_unit_tests(source_code: str) -> tuple[bool, str]:
    """Execute real Python unit assertions against the proposed module source."""
    try:
        ast.parse(source_code)
    except SyntaxError as exc:
        return False, f"SyntaxError: {exc.msg} at line {exc.lineno}"

    test_driver = (
        "import importlib.util, sys\n"
        "spec = importlib.util.spec_from_file_location('mod', sys.argv[1])\n"
        "mod = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(mod)\n"
        "assert hasattr(mod, 'format_badge'), 'missing format_badge'\n"
        "r0 = mod.format_badge('docs', 0)\n"
        "r1 = mod.format_badge('docs', 1)\n"
        "r2 = mod.format_badge('docs', 2)\n"
        "assert r0 == 'docs: 0 items', f'count=0 got {r0!r}'\n"
        "assert r1 == 'docs: 1 item', f'count=1 got {r1!r}'\n"
        "assert r2 == 'docs: 2 items', f'count=2 got {r2!r}'\n"
        "print('OK')\n"
    )
    with tempfile.TemporaryDirectory(prefix='graft_code_test_') as td:
        mod_path = Path(td) / 'badge_mod.py'
        mod_path.write_text(source_code, encoding='utf-8')
        res = subprocess.run(
            [sys.executable, '-c', test_driver, str(mod_path)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if res.returncode != 0:
            err = (res.stderr or res.stdout).strip().splitlines()
            return False, f"Unit test failed: {err[-1] if err else 'unknown error'}"
    return True, "Syntax valid and all unit assertions passed."


def review_code_content(source_code: str) -> tuple[bool, str]:
    """Objective code reviewer (no 'reject first' hint)."""
    try:
        ast.parse(source_code)
    except SyntaxError as exc:
        return False, f"SyntaxError: {exc.msg} at line {exc.lineno}"

    # Static + unit check matching the v2 contract (accepts optional suffix like [v3])
    test_driver = (
        "import importlib.util, sys\n"
        "spec = importlib.util.spec_from_file_location('mod', sys.argv[1])\n"
        "mod = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(mod)\n"
        "r0 = mod.format_badge('docs', 0)\n"
        "r1 = mod.format_badge('docs', 1)\n"
        "r2 = mod.format_badge('docs', 2)\n"
        "assert r0 == 'docs: 0 items' or r0.startswith('docs: 0 items '), f'count=0 got {r0!r}'\n"
        "assert r1 == 'docs: 1 item' or r1.startswith('docs: 1 item '), f'count=1 got {r1!r}'\n"
        "assert r2 == 'docs: 2 items' or r2.startswith('docs: 2 items '), f'count=2 got {r2!r}'\n"
        "print('OK')\n"
    )
    with tempfile.TemporaryDirectory(prefix='graft_code_rev_') as td:
        mod_path = Path(td) / 'badge_mod.py'
        mod_path.write_text(source_code, encoding='utf-8')
        res = subprocess.run(
            [sys.executable, '-c', test_driver, str(mod_path)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if res.returncode != 0:
            err = (res.stderr or res.stdout).strip().splitlines()
            return False, f"Review check failed: {err[-1] if err else 'unknown error'}"
    return True, "Static syntax and pluralization checks passed."
