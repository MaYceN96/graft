# Multiseat Item 1 P0 Demo & Item 2 Control — `vx` Compatibility and Cleanup Runbook

> **Status**: Operator runbook. The operator runs `vx` on the virtax host; the code-writing machine holds no `vx` or platform keys. Real runs and their limits are listed in the README.

## 1. Real `vx` Command Compatibility Notes (Virtax 0.1.21)

| Step | Command shape used by `scripts/run-multiseat-p0-demo.py` | Compatibility note |
|---|---|---|
| Machine inspect | `vx machine get <mch_id> --json` | Expects `id`, `phase` (`running`/`stopped`), `shape.devices`. |
| Role RPC | `vx machine exec <mch_id> --input --no-terminal --cwd /app -- python3 -m contractdemo.multiseat_role_service request --config /run/multiseat/config.json` | No `--json` flag; reads JSON from stdin and prints single JSON line on stdout. One-time grant travels only over stdin, never argv. |
| Direct readback (B) | `vx machine exec <mch_id> --no-terminal -- python3 -c "..."` | Reads `/srv/contract/current.txt` directly and recomputes SHA-256 locally without calling target service `/status`. |
| Public readback (C) | HTTP `GET <public_url>/status` with `Connection: close`, `Cache-Control: no-cache`, `X-Probe-Nonce` | Fresh connection through the assigned `port` route. Recorded separately from Channel B. |
| Capture P0 | `vx machine capture <mch_id> --json` then `vx point wait <pnt_id> --json` | Compares `stable_device_topology(devices)` (`kind`, `name`, `network`, `mountAt`), allowing frozen point disk IDs to differ from live disk IDs. |
| Copy P0 disks | `vx disk copy <dsk_id> --json` then `vx disk wait <copy_id> --json` | Copies every disk in `manifest['disks']`. |
| Create replacement | `vx machine create <boot_copy> --point <pnt_id> [--block ...] --net <name>=<net> --egress "<name>=allow <ctrl_ip>/32 tcp <port>" --egress "<name>=deny 0.0.0.0/0" --wait --json` | Egress tightened from creation; no public route assigned at boot. |
| Provision & restart | `vx machine fs write <new_mch> /run/multiseat/token --input <new_tok> --mode 600` then restart `multiseat_role_service` | Drops any old in-memory token. New credential is atomically written to the live controller `registry.json` (hot-reloaded by `MultiseatController._maybe_reload_registry`). |
| Fence old machine | `vx machine stop <old_mch> --wait --json` then `vx machine get <old_mch> --json` | Must return `phase == 'stopped'` strictly **before** `port route`. |
| Switch route | `vx port route <prt_id> --to <new_mch>:eth0:<port> --json` then `vx port get <prt_id> --json` | Readback `to` must match `{machine, net, port}`. |

### Note on Restore / Unfreeze
- Direct unguarded `POST /restore` has been **removed** (returns `403 ROLE_OR_ENDPOINT`).
- Unfreezing only happens via `POST /restore/ack` forwarding to the controller's `POST /v1/restores/ack` backed by a server-side `post_ack_readback_provider`.

## 2. Failure Cleanup Runbook (Only Clean Up Resources Created in THIS Run)

Record every newly created ID (`mch_*`, `dsk_*`, `pnt_*`, `prt_*`, `net_*`) as it is returned. On any failure:

1. **Do NOT retry mutations automatically** (`capture`, `copy`, `create`, `apply`, `route`). Mark execution `pending_review` and preserve the JSONL ledger + raw stdout/stderr SHA-256 receipts.
2. **Fence before cleanup**: if a replacement or old target machine is still running after a partial rollback, `vx machine stop <mch_id> --wait` first.
3. **Remove ONLY resources created in this run** (never touch previous runs' evidence or resources):
   - `vx port route <new_prt_id>` (clear route target if created) and `vx port release <new_prt_id>` (release port allocated for this run; distinct from clearing route target)
   - `vx machine remove <new_mch_id>` (and `<source_mch_id>` if created solely for this run; omit `--disks` if preserving disk evidence)
   - `vx point remove <new_pnt_id>` and copied `vx disk remove <copy_dsk_id>` only after evidence SHA-256s are recorded
   - `vx network remove <new_net_id>` if created for this run
4. **Restore hibernation**: ensure `auto-hibernate.timeout=600s` on the virtax host, hibernate the host, and read back `hibernated`.
5. **Sensitive data scan**: run `scan_for_secrets` over any bundle before sharing; keep private IPs and credential files strictly in private storage.

## 3. Item 2 Read-Only Plan (Same-Network `8080/status` Control)

No code change or resource mutation required:

1. Identify target's isolation network (`N_T`) and its private address inside `N_T`.
2. From either:
   - **Option A (preferred)**: a temporary read-only probe machine placed on the **same network `N_T`**, OR
   - **Option B**: the platform's official channel (`vx port` / `vx machine exec` loopback or allocated port route),
   issue `GET http://<target>:8080/status` with `Connection: close`.
3. Save source network, target network, exact command, timestamp, HTTP status, and response body SHA-256.
4. Compare alongside the existing cross-network proposer `TIMEOUT` receipt from the 2026-12-27 three-network run without attributing a bare timeout solely to network isolation.
