# Graft Dual-Domain LIVE SERVE Showcase (graft-serve-20261231)

- **Mode**: `mode=serve` (Real-time live AI subagents calling persistent single-role MCP subprocesses while controller + 3 real virtax 0.1.21 VMs are running)
- **Concurrent A/B Overlap**: `True`
- **Flow A (doc)**: `doc-plan-v2-b3766967` -> `verified` (direct == `vm_http_net` SHA256)
- **Flow B (code)**: `code-patch-v2-b3766967` -> `verified` (target VM unit tests PASS)
- **Flow B P0 Rollback**: `code-p0-v3-b3766967` -> `rolled_back` (`before == after`: `True`)
- **403 Probes**: cross-domain A2 on B = `403`, self-approval B1 = `403`
- **Token Revocation**: `{'a1': 401, 'a2': 401, 'b1': 401, 'b2': 401}`
- **Ledger Events Exported**: `50`
- **Cleanup Errors**: `3`
