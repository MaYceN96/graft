# graft — approved changes with whole-machine rollback, on virtax

> 中文说明见 [README.zh-CN.md](README.zh-CN.md).

**Demo video (2:29, real runs on virtax):** https://drive.google.com/file/d/1ms6RN0XG9GA-xgwn4tm9Uy_B7SwcYiGc/view
**Built for:** virtax Holiday Hackathon (2026-12-21 → 2027-01-02)
**virtax version used:** 0.1.21

## What it does

A change only lands on a machine after it has been proposed, reviewed and approved — and if the write turns out wrong, the machine is put back to exactly how it was before.

Three role services run on three separate virtax machines, each on its own network, each holding only its own scoped token:

- **proposer** seals a proposal (the new content plus the expected "before" hash);
- **approver** rejects it with a reason, or approves it — an approval is bound to the proposal's content hash, the target and the expected before-hash;
- **target** holds the file being changed and only writes when it holds a one-time grant for an approved proposal.

An off-machine controller keeps an append-only, hash-chained ledger of every proposal, decision and execution step.

The flow:

1. proposer seals v1 → approver rejects it with a reason → trying to execute v1 is refused (`409 STATE_CONFLICT`);
2. proposer resubmits v2 pointing back at v1 (`supersedes_proposal_id`) → approver approves;
3. target writes are frozen and the machine state is captured as a virtax **point** (P0);
4. a one-time grant is issued; the target writes the approved content;
5. the result is read back through two independent channels (direct `vx machine exec` file hash, and a fresh connection through a virtax port route);
6. if the readback matches, the ledger records `verified`; if a predefined deterministic check fails, the pre-authorised rollback runs: copy the P0 disks, start a replacement machine with egress locked from creation, stop (fence) the old machine, revoke its credential, switch the route, and read back again over a fresh connection. Final state `rolled_back`.

The unit of recovery is the **whole machine**, not one file: everything that changed inside the machine after P0 is gone after rollback. Anything ambiguous (timeouts, readbacks that disagree or cannot be taken) goes to `pending_review` and is never rolled back or replayed automatically.

The same flow works for documents, not only config files: a plan document can be proposed, rejected, revised, approved and written to disk, with the approved hash read back (see "Tested on virtax", 2026-12-30 21:21).

### What virtax provides vs. what we built

virtax native capabilities used: `machine capture` → point, `disk copy` from a point, starting a replacement machine from a point, `port` routes, per-machine networks and creation-time `egress` rules, `machine exec` / `fs write`.

Built in this hackathon on top: the approval binding and its consumption record, write freeze, one-time write grants, deterministic verification and failure classification, rollback orchestration, credential revocation on generation rotation, and the off-machine append-only ledger with receipts.

The blocking of out-of-scope actions comes from checks in our controller, not from a platform-level access control in virtax.

## How to run

Requirements:

- a Linux host with KVM running virtax 0.1.21 (`vx` CLI) — we ran on an 8 vCPU / 32 GiB host;
- Python 3.12, standard library only, no third-party packages;
- fake keys and fake data only. Real tokens never go into the repo; run configs live in a private directory outside it.

Local demo and tests (no `vx`, no cloud resources):

```sh
python3 scripts/demo.py
python3 -m unittest discover -s tests -v
```

If your shell has an HTTP proxy set, unset it for the tests (they use loopback HTTP).

Real run on a virtax host (config templates in `examples/config/`):

```sh
# deploy the three role services to three machines / three networks
python3 scripts/prepare-multiseat.py --config /PRIVATE/multiseat-deploy.json
# reject → resubmit → approve → write → deterministic failure → whole-machine rollback
python3 scripts/run-multiseat-p0-demo.py --config /PRIVATE/p0-demo.json
# document flow: reject → resubmit → cross-domain approve denied → approve → write → verified
python3 examples/doc-flow/run_doc_flow.py --config /PRIVATE/doc-flow.json
```

The operator also starts the controller (`python3 -m contractdemo.multiseat_controller --config /PRIVATE/controller.json`) and creates the machines, networks and port route; the steps and cleanup rules are in `docs/multiseat-p0-runbook.md`.

The scripts have no automatic resume: if any step fails they stop and keep the ledger and raw output for review, and never retry a step that already changed something. An empty stdout from `exec` right after the replacement machine restarts was a bug we hit and fixed; readiness is now decided by a bounded health poll.

Expected outcomes: if verification passes, the write is kept (`verified`). If the deterministic check fails, the final state is `rolled_back`, the target stays frozen (`frozen: true`), and the readback is back to the before-content.

Each role-service process and each MCP process reads only its own role's token. The demo orchestrator scripts are an operator path that reads several roles' files — they are not a sandbox.

## Built during the hackathon vs. before

Built during the hackathon (after 2026-12-21):

- controller and append-only ledger: `contractdemo/multiseat_controller.py`, `contractdemo/multiseat_ledger.py`, state machine `contractdemo/multiseat_states.py`;
- role services and single-role MCP entry: `contractdemo/multiseat_role_service.py`, `contractdemo/multiseat_mcp.py`;
- scoped credentials and sealing checks: `contractdemo/multiseat_auth.py`, `contractdemo/multiseat_cj.py`;
- virtax adapter and runner: `contractdemo/vx_adapter.py`, `contractdemo/real_*.py`;
- deployment and demo scripts: `scripts/`, `examples/`;
- tests: `tests/` (local and `FAKE_VX_ONLY`).

Before the hackathon: the team's earlier contract-protocol and vocabulary work is the source of the semantics, but no code from it is claimed here and it is not virtax run evidence.

## Tested on virtax

Each item covers that run only; evidence is not carried over between runs. Evidence packages are kept privately by the team; their SHA-256 is given so they can be matched later. Times are UTC+08:00.

- **2026-12-26 — minimal loop.** Injected a controlled byte error after the write; rolled back from P0 (single boot disk), replacement machine, old machine fenced, route switched; public and direct readbacks returned the before-content. `rolled_back`. Evidence SHA-256 `721be2edc1265b83a93dfd11d54e32643aac06818bed2ded286332f850b78f79`.
- **2026-12-27 — three machines, three networks.** All three role services `/health` 200; approver calling `POST /seal` refused `403 ROLE_OR_ENDPOINT`. A direct proposer → target connection timed out; we do not attribute the timeout to network isolation. No write in this run. Evidence `c8ba3b2eac2700dabcf2b9d34a560d17eb4ce137b1e613a3683987dd1f3aecb3`.
- **2026-12-27 — regression with negative results.** Proposer self-approval refused `403 ROLE_OR_SCOPE`; a claim with a mismatching `desired_after_sha256` refused `409 SEALED_MISMATCH` with the grant unused. Not on the three-machine topology. Evidence `960ac9cc53d4ffc35902ae1767942d5c60b9ee0bf48bd99aa37813d6e7d992fd`.
- **2026-12-27 — three-role P0 rollback.** `rolled_back`, still frozen; old machine stopped; old credential `401 AUTH_INVALID`; replacement at a new generation with a new credential; route switched and read back over the public route. This run stopped once on the empty-stdout bug and was resumed by hand from its durable breakpoint without repeating changes. Evidence `0dd18c01ee4bc10cd039efd728c5ed7fbc95284ae476a13e63009324956895f8`.
- **2026-12-29 — after the empty-stdout fix.** `rolled_back` in about 13.2 s, return code 0; replacement healthy on the 2nd poll; old credential `401`; route switched and read back. Evidence `b7a737b9da1f368ef7c6e9c1a082d2e5b1c953a41fd1a9fdb195eec5b9b9efb7`.
- **2026-12-30 05:10 — reject → resubmit → approve → rollback.** v1 rejected (receipt `rcpt_c436244e74dd4b9f83b3562ac8a350d4`); executing v1 refused `409 STATE_CONFLICT`; v2 pointing back at v1 approved (`rcpt_e1fb399a257645ec8cc5fe5228b9e77d`); injected failure → `rolled_back`, still frozen; old credential `401`; replacement generation 2; route switched; public and same-network readbacks returned the before-hash. About 13.1 s. Evidence `c0f272a33edbf58dcd6fe2fd2f0cf979bacf5465b07d33ca2ad0e0585558dcb2`.
- **2026-12-30 08:20 — two AI agents through single-role MCP.** Two AI agents each held one role's credential (proposer, approver) and operated through `--mcp-role`; out-of-scope calls were refused by the server. The pacing was coordinated by people. The proposer agent sealed v1 and resubmitted v2; its attempt to approve was refused `403 ROLE_OR_SCOPE` (`rcpt_1e3443af30c04b32b20fe02fa5f96ef5`). The approver agent rejected v1 (`rcpt_e77c8bf9d2bb4666af2f0d569b12a648`) and approved v2 (`rcpt_9ee32a232878486e8f91274c509fa191`). Injected failure → `rolled_back`, replacement generation 2, direct readback of the before-hash. Both agent credentials were then revoked (`rcpt_81c2298c65014961bfaf2ea9d7b5c005`) and each agent saw `401 AUTH_INVALID` with its old token. Raw tokens were generated on each agent's own host and never left it; only verifiers were registered. Limit: this run read back directly only, not through a route switch. Evidence `23efbdd0b150c6b187bc719ad28280c49208a747ec5a6953d429aff6bc7488ec`.
- **2026-12-30 21:21 — document flow and cross-domain approval.** Core code unchanged; driver `examples/doc-flow/run_doc_flow.py`. A plan document v1 was rejected (`rcpt_418e3d7594b741d0ae895e571e000f51`); executing v1 refused `STATE_CONFLICT`; v2 resubmitted pointing at v1. An approval credential scoped to another domain (`DOC_Y`) tried to approve v2 over HTTPS to the live controller and was refused `403 ROLE_OR_SCOPE`. The `DOC_X` approver approved v2 (`rcpt_2a5f4c8330b64927af09d12b7394f54a`); target frozen, point captured, grant issued, v2 written; direct readback and readback through the virtax port route both matched the approved hash `a0e5fba26333ca969717a96b7ef7590ed3e59930c66fdd46b1fbc6cd4ead4134`; ledger `verified`. Limits: the `DOC_Y` credential was used from the operator host, not deployed on its own machine; the target was not unfrozen afterwards. Evidence `43d4da6a7d7185ff796c415991dd86f98ed485b9f57c055ffff038c0900ba4d8`.

The published code differs from the commits used in these runs only in comments, docstrings, one review-label string (`OPERATOR_REVIEW_REQUIRED`) and one test file name; behaviour is unchanged.

### Local tests (not virtax evidence)

All 116 tests in `tests/` pass locally at the published commit (55 of them are `test_multiseat*.py`). Local results do not replace the real-run receipts above.

### Not tested

- Restore ACK, unfreeze, and normal writes after unfreezing;
- several domains running at the same time. Because rollback is whole-machine, the intended layout is one target machine per domain, never a shared one; this layout has not been run with two domains at once;
- raw grant loss, the full negative-case matrix, other out-of-scope combinations, approval replay in general;
- automatic resume (the scripts have none);
- multi-disk points (real runs used a single boot disk);
- crashes or power loss at arbitrary points (real runs used a controlled byte error);
- behaviour of existing connections during a route switch; when egress rules take effect;
- identity inside the replacement guest (machine-id, host keys, hostname) compared with the original;
- `exec` permission granularity. "Normal writes only go through the contract service" is a workflow rule, not enforced by the platform.

## License

MIT — see [LICENSE](LICENSE). No third-party packages; the demo guests use the public `python:3.12-slim` image.

virtax is a third-party platform and its native capabilities belong to virtax. This project only claims the orchestration and gates described above.
