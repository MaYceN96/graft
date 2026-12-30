# Cleanup note

`cleanup_results.json` is what the run script recorded at its own cleanup step: one replacement machine (`mch_37891c9f0fa4a6ecc7d6`) was still in phase `running → stopped` when the script tried to remove it, so that machine, its disk and its network were not removed by the script (3 errors).

They were removed right after the run by a second cleanup pass. Re-checked on 2026-12-31 03:35 UTC+08:00 with `vx machine list` / `vx network list` on the virtax host: `mch_37891c9f0fa4a6ecc7d6` no longer exists, no machine is running, and only the team's 7 pre-existing stopped machines and 3 pre-existing networks remain. The host was hibernated afterwards.

This note is outside `SHA256SUMS.txt` on purpose, so the run's own files stay exactly as recorded.
