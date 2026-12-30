# graft —— 先审批再落地、写坏了整机回到原样（virtax）

> **让 AI agent 以机器速度把改动落到真机器上：每份都经审核，写坏了一步回到原样。**
>
> graft 是从「AI 写好了改动」到「改动上线」的一条又快、又能随时退回的通道。每一份改动（配置、文档、代码补丁）都由一个 agent 写、另一个 agent 审，绑定到确切哈希，只写一次，经两条通道读回；运行时一旦出问题，**整台机器**回到写入前那一刻。全部跑在 virtax 上。
>
> **主打实测（2026-12-31，virtax 真机，实时）：** 四个独立 AI agent（文档一写一审、代码一写一审）**同时**跑两个域。没有人提示审批方要打回，两位审批 agent 自己找出 v1 的缺陷并写明理由打回；写方修改重交，放行后的改动写入并通过读回校验；一个只在运行时才出错的补丁被自动整机回滚，机器状态哈希与写入前一致。跨域审批和自批都被服务端拒绝。运行全程没有人工步骤。证据与 2 分 59 秒终端录屏见 [`evidence/live-ai-serve-20261231/`](evidence/live-ai-serve-20261231/)。
>
> **为什么重要：** 想让 agent 碰生产环境，任何团队都需要这道闸：配置发布、运维手册、文档与制度更新、代码热修。agent 以机器速度干活，人只定规则、只看说不清的情况。graft 面向真实的生产变更流程而建，不是玩具。

> English: [README.md](README.md)

**演示视频（2 分 39 秒，virtax 真机运行，加速处已标注）：** https://drive.google.com/file/d/1tMPI4AJAYvWtN7swvTJGN0D1PcOwdjql/view  
**早期版本（2 分 29 秒，仅回滚与文档流程）：** https://drive.google.com/file/d/1ms6RN0XG9GA-xgwn4tm9Uy_B7SwcYiGc/view
**参赛：** virtax Holiday Hackathon（2026-12-21 → 2027-01-02）
**使用的 virtax 版本：** 0.1.21

## 做了什么

一份改动必须先提交、经审核放行，才能写到机器上；写坏了，机器回到写入前的样子。

三个角色服务分别跑在三台 virtax machine、三个 network 上，每台只持有自己角色的作用域 token：

- **proposer（提交方）** 封存提案：新内容 + 期望的写入前哈希；
- **approver（审核方）** 打回并写理由，或放行；放行绑定提案内容哈希、目标和写入前哈希；
- **target（执行方）** 持有被修改的文件，只有拿到已放行提案的一次性写入资格才会写。

机外控制器维护一份追加式、哈希链式账本，记录每个提案、决定和执行步骤。

流程：

1. 提交 v1 → 审核打回并写理由 → 尝试执行 v1 被拒（`409 STATE_CONFLICT`）；
2. 提交 v2 并指回 v1（`supersedes_proposal_id`）→ 审核放行；
3. 冻结 target 写入，用 virtax **point** 捕获写入前状态（P0）；
4. 发放一次性写入资格，target 写入已放行的内容；
5. 经两条独立通道读回（`vx machine exec` 直读文件哈希；经 virtax port route 新连接读回）；
6. 读回一致则账本记 `verified`；预先定义的确定性校验失败时，按审批中预先授权的路径回滚：复制 P0 磁盘、启动创建时即锁定 egress 的替代机、停掉（围栏）旧机、吊销旧凭据、切换 route，再经新连接读回。终局 `rolled_back`。

恢复单位是**整机**，不是单个文件：P0 之后机内的一切变化，回滚后都不在。状态不明（超时、读回对不上或读不到）进入 `pending_review`，不自动回滚、不自动重放。

同一流程也适用于文档：一份方案文档可以提交、打回、修改重交、放行并落盘，读回的哈希与审批时一致（见下「已实测」2026-12-30 21:21）。

### virtax 提供的 vs. 我们做的

用到的 virtax 原生能力：`machine capture` 生成 point、从 point 复制磁盘、从 point 启动替代机、`port` route、按机器划分的 network 与创建时 `egress` 规则、`machine exec` / `fs write`。

本次黑客松在其上新增：审批绑定与消费记录、写入冻结、一次性写入资格、确定性校验与失败分类、回滚编排、换代时吊销凭据、机外追加式账本与回执。

越权被拦来自我们控制器的服务端校验，不是 virtax 平台级的访问控制。

## 怎么跑

前置条件：

- 带 KVM、装有 virtax 0.1.21（`vx` 命令行）的 Linux 主机，我们用的是 8 vCPU / 32 GiB；
- Python 3.12，只用标准库；
- 只用假钥匙、假数据。真实 token 不进仓库，运行配置放在仓外私有目录。

本地演示与测试（不调用 `vx`，不碰云资源）：

```sh
python3 scripts/demo.py
python3 -m unittest discover -s tests -v
```

若终端设置了 HTTP 代理，跑测试前请取消（测试走本机回环 HTTP）。

在 virtax 主机上真跑（配置模板见 `examples/config/`）：

```sh
# 把三个角色服务部署到三台机器、三个网络
python3 scripts/prepare-multiseat.py --config /PRIVATE/multiseat-deploy.json
# 打回 → 重交 → 放行 → 写入 → 确定性失败 → 整机回滚
python3 scripts/run-multiseat-p0-demo.py --config /PRIVATE/p0-demo.json
# 文档流程：打回 → 重交 → 跨域审批被拒 → 放行 → 写入 → verified
python3 examples/doc-flow/run_doc_flow.py --config /PRIVATE/doc-flow.json
# AI 实时演示：两个域同时跑，四个单角色 MCP 进程，AI agent 经命令队列发出调用
python3 scripts/run-showcase-serve.py --out-dir /PRIVATE/out --ipc-dir /PRIVATE/ipc
# 同一双域流程的本地版，不需要 vx、不花云资源
python3 scripts/run-showcase.py --mode mock --out-dir /tmp/showcase-out
```

操作者另需启动控制器（`python3 -m contractdemo.multiseat_controller --config /PRIVATE/controller.json`），并创建机器、网络和 port route；步骤与清理规则见 `docs/multiseat-p0-runbook.md`。

脚本没有自动断点续跑：任一步失败即停，保留账本与原始输出待判定，不重试已经改动过东西的步骤。替代机重启后 `exec` 返回空 stdout 是我们踩过并修好的坑，现在用有界健康轮询判定就绪。

预期终局：校验通过则保留写入（`verified`）；确定性校验失败则终局 `rolled_back`，target 仍冻结（`frozen: true`），读回内容回到写入前。

每个角色服务进程、每个 MCP 进程只读本角色一把 token。演示编排脚本是会读多角色文件的操作员路径，不是沙箱。

## 赛内新增与赛前既有

赛内新增（2026-12-21 之后）：

- 控制器与追加式账本：`contractdemo/multiseat_controller.py`、`contractdemo/multiseat_ledger.py`，状态机 `contractdemo/multiseat_states.py`；
- 角色服务与单角色 MCP 入口：`contractdemo/multiseat_role_service.py`、`contractdemo/multiseat_mcp.py`；
- 作用域凭据与封存校验：`contractdemo/multiseat_auth.py`、`contractdemo/multiseat_cj.py`；
- virtax 适配与执行器：`contractdemo/vx_adapter.py`、`contractdemo/real_*.py`；
- 部署与演示脚本：`scripts/`、`examples/`；
- 双域实时演示：`contractdemo/showcase_runner.py`、`contractdemo/showcase_fixtures.py`、`scripts/run-showcase*.py`；
- 测试：`tests/`（本地与 `FAKE_VX_ONLY`）。

赛前既有：团队此前的契约协议与词表工作是语义来源，本仓不主张其代码，也不作为 virtax 运行证据。

## 已实测（virtax 真机）

每条只代表该次运行，证据不跨次平移。证据包由团队私下保存（2026-12-31 那次已公开在 `evidence/`），这里给出 SHA-256 以便核对。时间为 UTC+08:00。

- **2026-12-26 最小闭环。** 写入后注入受控字节错误；从 P0（单 boot 盘）回滚，替代机启动，旧机围栏，route 切换；公网与直读均回到写入前内容。`rolled_back`。证据 `721be2edc1265b83a93dfd11d54e32643aac06818bed2ded286332f850b78f79`。
- **2026-12-27 三机三网。** 三个角色服务 `/health` 均 200；审核方调 `POST /seal` 被拒 `403 ROLE_OR_ENDPOINT`。提交方直连 target 超时，我们不把超时归因于网络隔离。本次无写入。证据 `c8ba3b2eac2700dabcf2b9d34a560d17eb4ce137b1e613a3683987dd1f3aecb3`。
- **2026-12-27 回归与否定结果。** 提交方自批被拒 `403 ROLE_OR_SCOPE`；`desired_after_sha256` 不匹配的 claim 被拒 `409 SEALED_MISMATCH`，写入资格未使用。非三机拓扑。证据 `960ac9cc53d4ffc35902ae1767942d5c60b9ee0bf48bd99aa37813d6e7d992fd`。
- **2026-12-27 三角色 P0 回滚。** `rolled_back`、仍冻结；旧机停止；旧凭据 `401 AUTH_INVALID`；替代机新 generation、新凭据；route 切换后经公网读回。本次曾因空 stdout 坑停下一次，由人工从持久断点续跑，未重复改动。证据 `0dd18c01ee4bc10cd039efd728c5ed7fbc95284ae476a13e63009324956895f8`。
- **2026-12-29 空 stdout 修复后。** `rolled_back`，约 13.2 秒，返回码 0；替代机第 2 次轮询即健康；旧凭据 `401`；route 切换并读回。证据 `b7a737b9da1f368ef7c6e9c1a082d2e5b1c953a41fd1a9fdb195eec5b9b9efb7`。
- **2026-12-30 05:10 打回 → 重交 → 放行 → 回滚。** v1 被打回（`rcpt_c436244e74dd4b9f83b3562ac8a350d4`）；执行 v1 被拒 `409 STATE_CONFLICT`；指回 v1 的 v2 放行（`rcpt_e1fb399a257645ec8cc5fe5228b9e77d`）；注入失败 → `rolled_back`、仍冻结；旧凭据 `401`；替代机 generation 2；route 切换；公网与同网读回均为写入前哈希。约 13.1 秒。证据 `c0f272a33edbf58dcd6fe2fd2f0cf979bacf5465b07d33ca2ad0e0585558dcb2`。
- **2026-12-30 08:20 两个 AI agent 经单角色 MCP 接力。** 两个 AI agent 分别持有提议、审批角色凭据，经 `--mcp-role` 操作，越权由服务端拒绝；流程节奏由人工协调。提议方 agent 封存 v1、重交 v2，尝试放行被拒 `403 ROLE_OR_SCOPE`（`rcpt_1e3443af30c04b32b20fe02fa5f96ef5`）；审批方 agent 打回 v1（`rcpt_e77c8bf9d2bb4666af2f0d569b12a648`）、放行 v2（`rcpt_9ee32a232878486e8f91274c509fa191`）。注入失败 → `rolled_back`，替代机 generation 2，直读回到写入前哈希。随后吊销两把 agent 凭据（`rcpt_81c2298c65014961bfaf2ea9d7b5c005`），两位用旧 token 均得 `401 AUTH_INVALID`。raw token 在各自主机生成、从未离开本机，只登记 verifier。范围限制：本次只直读，未经 route 切换读回。证据 `23efbdd0b150c6b187bc719ad28280c49208a747ec5a6953d429aff6bc7488ec`。
- **2026-12-30 21:21 文档流程与跨域审批。** 核心代码未改，驱动脚本 `examples/doc-flow/run_doc_flow.py`。方案文档 v1 被打回（`rcpt_418e3d7594b741d0ae895e571e000f51`）；执行 v1 被拒 `STATE_CONFLICT`；v2 指回 v1 重交。作用域为另一个域（`DOC_Y`）的审批凭据经 HTTPS 向在线控制器审批 v2，被拒 `403 ROLE_OR_SCOPE`。`DOC_X` 审批方放行 v2（`rcpt_2a5f4c8330b64927af09d12b7394f54a`）；冻结、捕获 point、发放资格、写入 v2；直读与经 virtax port route 读回均等于审批时的哈希 `a0e5fba26333ca969717a96b7ef7590ed3e59930c66fdd46b1fbc6cd4ead4134`；账本 `verified`。范围限制：`DOC_Y` 凭据由操作员主机发出，未部署到独立机器；写入后未解冻。证据 `43d4da6a7d7185ff796c415991dd86f98ed485b9f57c055ffff038c0900ba4d8`。

- **2026-12-31 02:46 四个 AI agent、两个域同时、实时。** run `graft-serve-20261231`，`mode=serve`。控制器、三台 virtax 执行机（每域一台，外加回滚轮一台）和四个单角色 MCP 进程常驻运行，四个 AI agent（文档写方 A1、文档审方 A2、代码写方 B1、代码审方 B2）各自只调用自己的 MCP 进程，各持一把启动时签发、结束时吊销的作用域 token（随后四把均 `401`）。录屏时间线：v1 于 44.8 秒 / 45.1 秒封存；A2 于 78.7 秒打回文档方案（缺 Rollback Plan 和 Verification），B2 于 91.2 秒打回代码补丁（`count=1` 输出 "1 items"）；写方于 103.6 秒 / 116.0 秒重交；审方于 126.8 秒 / 138.1 秒放行。文档 v2、代码 v2 写入并 `verified`（直读与网内读回一致；执行机内单测通过）。第三份代码补丁 v3 审查通过但运行时失败 → 自动从 P0 整机回滚到替代机，`rolled_back`，写入前后哈希一致。探针：A2 审批代码提案 → `403 ROLE_OR_SCOPE`；B1 自批 → `403 ROLE_OR_SCOPE`。两条流程时间上重叠。v1 缺陷由写方 agent 有意埋入，审方事先不知情。范围限制：AI agent 本身不在 virtax 机器内运行，调用经宿主机上的命令队列到达各自 MCP 进程；本次读回走网内通道，未经 port route；403 探针为脚本发起。证据已公开在本仓，`evidence_bundle.json` SHA-256 `5acf3146f54b5eb7d224f210d9d43b3eaf925fb49abf14a060e7d22a4c4b525c`，录屏 `showcase.cast` SHA-256 `1d7321aad7cb22044a5fcaea70ef053ff47473f06fa7dd82bd1c0f52bc393538`。

发布版代码与上述真机运行所用提交相比，只改了注释、文档字符串、一个复核标签字符串（`OPERATOR_REVIEW_REQUIRED`）和一个测试文件名，以及演示脚本里文档字符串中的主机名和一个内网 IP 默认值（改为从 `VIRTAX_API` 读取），其余行为不变。

### 本地测试（非真机证据）

发布版本下 `tests/` 全部 118 项本地通过（其中 `test_multiseat*.py` 55 项）。本地结果不替代上面的真机回执。

### 未测

- Restore ACK、解冻，以及解冻后的正常写入；
- 两个以上的域同时运行，以及多个域共用一台执行机（设计上每域一台；回滚是整机的）；
- AI agent 各自住在自己的 virtax 机器内运行；
- raw grant 丢失、完整负向矩阵、其他越权组合、一般情形下的审批重放；
- 自动断点续跑（脚本没有）；
- 多盘 point（真机只用单 boot 盘）；
- 任意时点的崩溃或断电（真机只测了受控字节错误）；
- route 切换时已有连接的行为；egress 规则生效时点；
- 替代机内的身份（machine-id、host keys、主机名）与原机的重复程度；
- `exec` 权限粒度。「正常写入只经契约服务」是工作流约定，不是平台强制。

## 许可证

MIT，见 [LICENSE](LICENSE)。不依赖第三方包；演示用的来宾机镜像为公开的 `python:3.12-slim`。

virtax 是第三方平台，其原生能力归 virtax 所有；本项目只主张上文所述的编排与闸门。
