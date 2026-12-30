#!/usr/bin/env python3
"""CLI entrypoint for the Graft dual-domain concurrent showcase.

Usage:
  python3 scripts/run-showcase.py --mode mock --out-dir ./showcase-out [--record]
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from contractdemo.showcase_runner import run_showcase


def _build_tmux_replay_script(out_dir: Path) -> Path:
    """Create a 4-pane tmux launcher script displaying the live pane logs."""
    script_path = out_dir / 'view_tmux_4pane.sh'
    panes = out_dir / 'panes'
    content = f"""#!/usr/bin/env bash
set -euo pipefail
SESSION="graft-showcase"
tmux kill-session -t "$SESSION" 2>/dev/null || true
tmux new-session -d -s "$SESSION" "tail -n +1 -F '{panes}/pane_a.log'"
tmux split-window -h -t "$SESSION:0.0" "tail -n +1 -F '{panes}/pane_b.log'"
tmux split-window -v -t "$SESSION:0.0" "tail -n +1 -F '{panes}/pane_sha.log'"
tmux split-window -v -t "$SESSION:0.1" "tail -n +1 -F '{panes}/pane_sec.log'"
tmux select-pane -t "$SESSION:0.0" -T "Flow A (Doc Domain)"
tmux select-pane -t "$SESSION:0.1" -T "Flow B (Code Domain + P0)"
tmux select-pane -t "$SESSION:0.2" -T "Readback & SHA256"
tmux select-pane -t "$SESSION:0.3" -T "403 / Concurrency / Security"
tmux attach -t "$SESSION"
"""
    script_path.write_text(content, encoding='utf-8')
    os.chmod(script_path, 0o755)
    return script_path


def main() -> int:
    parser = argparse.ArgumentParser(description='Run Graft dual-domain concurrent showcase')
    parser.add_argument('--mode', choices=['mock'], default='mock')
    parser.add_argument('--out-dir', required=True, help='Output directory for redacted evidence')
    parser.add_argument('--run-id', default=None)
    parser.add_argument('--record', action='store_true',
                        help='Record terminal output with asciinema when installed')
    args = parser.parse_args()

    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    _build_tmux_replay_script(out_dir)

    if args.record and shutil.which('asciinema'):
        cast_path = out_dir / 'showcase.cast'
        cmd = [
            sys.executable, str(Path(__file__).resolve()),
            '--mode', args.mode, '--out-dir', str(out_dir),
        ]
        if args.run_id:
            cmd += ['--run-id', args.run_id]
        subprocess.run(
            ['asciinema', 'rec', '--overwrite', '-c', ' '.join(cmd), str(cast_path)],
            check=True,
        )
        if shutil.which('agg'):
            gif_path = out_dir / 'showcase.gif'
            subprocess.run(['agg', str(cast_path), str(gif_path)], check=False)
            if shutil.which('ffmpeg') and gif_path.exists():
                subprocess.run(
                    ['ffmpeg', '-y', '-i', str(gif_path), '-movflags', 'faststart',
                     '-pix_fmt', 'yuv420p', str(out_dir / 'showcase.mp4')],
                    check=False,
                )
        return 0

    bundle = run_showcase(out_dir, mode=args.mode, run_id=args.run_id)
    print(json.dumps({
        'ok': True,
        'run_id': bundle['run_id'],
        'concurrent_overlap': bundle['concurrent_overlap'],
        'ledger_event_count': bundle['ledger_event_count'],
        'flow_a': bundle['flows']['flow_a_doc']['execution']['outcome'],
        'flow_b': bundle['flows']['flow_b_code']['execution']['outcome'],
        'flow_b_p0': bundle['flows']['flow_b_code']['p0_rollback']['outcome'],
        'cross_domain_403': bundle['security_checks']['cross_domain_a2_on_b']['http_status'],
        'self_approve_403': bundle['security_checks']['self_approval_b1']['http_status'],
        'evidence_bundle': str(out_dir / 'evidence_bundle.json'),
        'sha256sums': bundle['sha256sums_path'],
    }, sort_keys=True, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
