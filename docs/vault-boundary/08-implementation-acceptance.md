# 08 — 实施与验收

> 本文件把前七份设计转化为可执行的任务分解、依赖顺序、回滚方案与端到端验收矩阵
> Last updated: 2026-12-08 · 维护人：K1Super

---

## 0. 批次与阶段门禁

### 0.1 批次边界

| 批次 | 阶段 | 范围 | 进入条件 |
| --- | --- | --- | --- |
| Batch 1 | P0/P1/P2/P3 | 基线、静态核心、父进程校验、网关、参数授权、加固、Batch 1 门禁 | R5 文档定稿复审通过 |
| Batch 2 | P4/P5 | 服务拆分、Setup、服务请求日志、unlock/export 会签、export/unlock 配额 | Batch 1 阶段门禁全部通过 |
| Batch 3 | 独立立项 | 宿主零口令、全量服务持久配额 | 重新立项并修订 ADR |

Batch 1 未通过阶段门禁前不得启动 Batch 2；Batch 3 未重新立项不得实施。

### 0.2 阶段门禁

每个核心阶段（P0、P1、P2、P3、P4、P5）完成后必须执行，缺一项不得进入下一阶段：

1. 全量构建：Debug 与 Release 都通过，无警告升级为错误的遗漏
2. 全量回归：单元、集成、E2E 全部通过；不得删除测试、放宽断言或跳过用例
3. 安全专项：篡改、绕过、授权、配额、审计、受限模式、安装回滚
4. 独立专家评审团全链路代码复审：审查者不得是本阶段实现者；按 `AI-CODE-REVIEWER` 裁决
5. 更新 `09-review-record.md`：记录范围、发现、处置、裁决
6. 未通过则停留在本阶段修复并重新执行 1–5

阶段门禁不是“检查清单打卡”，是合并门禁：有阻断不得通过，有未处置严重项不得进入下一阶段。

### 0.3 编码前置条件

- 本目录文档完成 R5 定稿复审，接口冻结项无冲突
- P0 的策略 schema、分类台账、grant 模型、capability 生成样例通过评审
- P1 的完整性 spike S-1 至 S-6 已于 2026-12-06 通过；证据见 `09-review-record.md` 第 12 节。spike 发现并修复 `.vsec` 节查找缺陷，P1 实施前必须重新注入并验证生产产物
- 未满足以上条件不得开始编码；不得以“先写起来再补设计”绕过

## 1. 阶段划分

| 阶段 | 批次 | 名称 | 产出 | 依赖 |
| --- | --- | --- | --- | --- |
| P0 | Batch 1 | 基线准备 | 策略 schema、分类台账、grant 模型、Tauri ACL 样例、门禁骨架、功能/性能基线 | R5 复审 |
| P1 | Batch 1 | Worker 身份与静态核心 | 父进程校验、自签名、静态链接、`.vsec/.rhat` 连续性、删除 DLL | P0 |
| P2 | Batch 1 | 命令网关与 unlock | 网关、策略表、参数级授权、dialog/path/stream grant、原生确认、配额单位 | P1 |
| P3 | Batch 1 | 进程加固 | host 受限模式、worker/service mitigation、CFG | P1；P3-2 依赖 P2 |
| P4 | Batch 2 | 服务边界 | Setup 拆分、导入表白名单、安装/升级/卸载/回退 | Batch 1 门禁 |
| P5 | Batch 2 | 审计与配额（缩减） | 本地链事件、服务请求日志、unlock/export 会签、export/unlock 配额 | P2、P4 |
| P6 | Batch 1/2 | 收口 | 全量回归、性能、发布预检、文档同步 | 对应批次 |

P3 可与 P2 并行；P5 必须等 P2 与 P4 稳定；Batch 3 不在本表内。

## 2. P0 基线准备

| 任务 | 文件/位置 | 完成判据 |
| --- | --- | --- |
| P0-1 策略 schema 与全量登记 | `src-tauri/src/security/gateway/policy.toml` | 含全部现有命令；字段为 class/grant/confirm/quota/args/reduces_protection |
| P0-2 分类台账初稿 | `src-tauri/src/security/gateway/classification.md` | 每条 S/W 命令有理由；降级命令标记 `reduces_protection` |
| P0-3 grant 模型与单测 | `src-tauri/src/security/gateway/grant.rs` | dialog/path/stream 生命周期、规范化、一次性、过期测试通过 |
| P0-4 Tauri ACL 最小样例 | `permissions/app.toml`、`capabilities/default.json` | 单个应用权限集列出全部 164 条命令；capability 引用 `allow-app-commands`；AppManifest 非空但全部已登记命令被允许，行为不变 |
| P0-5 门禁骨架 | `ci/gates/` | GATE-01 至 GATE-12 可运行；P0 报告模式，P1 起逐步转 Enforce |
| P0-6 功能回归基线 | `tests/baseline/` | 创建、解锁、读写、导入、导出、轮换、锁定全流程通过 |
| P0-7 性能基线 | `tests/perf/` | 解锁、扫描 1 万条、导出 1 千条有可复现数据 |
| P0-8 共享 crate 决策 | `crates/verthys-secret/` | 只建骨架与依赖边界；Batch 3 前不实施口令下沉 |

P0 不改变行为，只建立度量、schema 与骨架。P0 阶段门禁：基线全绿、schema/台账/grant 单测通过、应用权限集覆盖全部已登记命令；否则不进入 P1。

P0 门禁为报告模式：GATE-02 与 GATE-09 在 P1 转为硬门禁，GATE-03 在 P4 转为硬门禁，GATE-06 在发布签名接入后转为硬门禁。P0 不要求当前动态 DLL/服务通过拆分后的门禁。

P0-7 覆盖 `perf_vault_unlock_latency`、`perf_import_commit_path`、`perf_chunk_throughput`、`perf_module_switch_latency`、`perf_blake3_throughput` 与 `api_perf_scan_export`（扫描 1 万条、导出 1 千条）。`api_perf_scan_export` 在 `build_test` 执行；开启 caller 签名的构建会自动 SKIP，不得把 SKIP 当作基准数据。

## 3. P1 Worker 身份与静态核心

### 3.1 任务

| 任务 | 文件/位置 | 完成判据 |
| --- | --- | --- |
| P1-1 父进程校验模块 | `verthys-worker/src/runtime/parent_check.rs` | W-01 至 W-03、W-13 通过 |
| P1-2 pin 与自签名 | `verthys-worker/build.rs`、`main.rs` | release 空 pin 构建失败；W-12、B-06 通过 |
| P1-3 静态库目标 | `core/CMakeLists.txt` | 产出 `verthys_core_static.lib` |
| P1-4 完整性 spike | `core/tools/rhash_gen.c`、`scripts/lib/vsec.ps1` | S-1 至 S-6 全部通过；否则停止 P1 |
| P1-5 Rust 静态链接 | `verthys-worker/build.rs`、`runtime/worker/{core_api.rs,init.rs}` | worker 不再加载 DLL；map 15/15、无 `verthys.dll` 导入、TLS 加载标记测试通过（证据见 `09-review-record.md` §12.8） |
| P1-6 `.vsec/.rhat` 重建 | `build_production.ps1`、`scripts/lib/vsec.ps1` | W-09/W-10/W-11、B-13 通过；GATE-09 通过；worker map 必须在 bin 链接后立即生成，打补丁前校验含全部 X 符号且不含测试 harness 符号。进展：`.rhat`/`.vsec`/签名顺序与 GATE-09 已落地（§12.10），W-11 运行期 KILL 待 host E2E |
| P1-7 删除 DLL 交付 | `tauri.conf.json`、构建脚本 | 发布包无 `verthys.dll`。已完成：Tauri resources、staging、bundle manifest（schema 2 worker-only）与 build.rs 移除 DLL；GATE-02/07/09 通过；CI 临时签名/静态库/完整性链与门禁扫描已收敛（§12.12.4）。完整安装包、CI 实跑与 host E2E 归 P1-8 |
| P1-8 门禁 01/02/07/08/09/10 | `ci/gates/`、构建/安装链 | B-01/02/07/08/09/10 通过。已完成：5.1.5 全量 Tauri/NSIS 构建、覆盖升级（清理旧 DLL）、安装后 W-03/W-11/W-14 worker 启动/篡改拒绝验证、`e2e_rotate` host 级创建/写记录/锁库/恢复码解锁/轮换 E2E；真实 GitHub Actions 已实跑并全绿（core `ecdc7dc`、rust-frontend `71544f4`、docs/security-service `d68facf`，§12.15）。W-14 未设正式性能预算、未做 UI 点击级 E2E；kernel guard 未 armed |
| P1-9 worker_init 参数收敛 | `src-tauri/src/lib.rs`、`src/lib/ipc/worker.ts` | 不再传递 DLL 路径，现有流程无回归。进展：命令与前端参数已移除；host 预检/启动/测试链路已改为 worker-only（§12.11） |
| P1-10 worker/core 配对记录 | `worker.artifacts.json`（构建目录）、构建脚本 | 记录静态库与 worker 哈希，不再绑定 DLL。已完成：schema 2 记录三库与 worker 哈希；`-SkipWorker` 对当前源库、`build/worker-libs` 暂存副本与记录三方比对，旧 schema/缺字段/任一哈希不符均拒绝（§12.13） |

### 3.2 完整性 spike（P1 前置门禁）

| 编号 | 内容 | 失败动作 |
| --- | --- | --- |
| S-1 | worker 链接 map 含 core 函数边界与 `.pdata` | 停止 P1，回到 00 重新裁决 |
| S-2 | `rhash_gen --patch worker.exe --xlist core` 成功 | 停止 P1 |
| S-3 | `.vsec` 注入后三槽非零 | 停止 P1 |
| S-4 | 签名顺序正确，签名后只读验证 | 构建失败 |
| S-5 | 二进制验签入口 `integrity_verify_startup` 干净通过、篡改 KILL；`.rhat` 扫描检出内存补丁（`Verthys_VerifyIntegrity` 是容器数据校验接口，不是二进制验签入口） | 停止 P1 |
| S-6 | worker 自签名与 patch 副本拒绝 | 停止 P1 |

结果：2026-12-06 在 `build_test` Release 上 S-1 至 S-6 全部通过；详细证据与缺陷处置见 `09-review-record.md` 第 12 节。

### 3.3 回滚

- 不保留“静态链接但 `.vsec` 全零”的发布版本；这是安全回退，禁止
- 若静态链接出现无法定位的崩溃，回退 worker 到动态加载，同时保留父进程校验与自签名
- 若 S-1 失败，只能在“签名 DLL + 加固加载器”与“保留动态加载”之间重新裁决
- 回退必须记录到 `09-review-record.md`，并重新执行 P1 阶段门禁

### 3.4 独立复审承接项（2026-12-06）

| 编号 | 来源 | 任务 | 完成判据 |
| --- | --- | --- | --- |
| P1-R1 | `09-review-record.md` §12.7 R-1 | 运行期 `.vsec` clean/tamper 门禁 | GATE-09 或 `build_production.ps1` 对生产 DLL/worker 执行：干净产物验签通过；改写 `.text` 后 KILL 或拒绝；不得只检查 `.vsec` 非零与 `.rhat` 存在 |
| P1-R2 | §12.7 R-2 | 静态 EXE 生命周期 | 明确 `DllMain` 的替代路径；W-03/W-14 覆盖静态 worker 的 `Verthys_Init`/`Deinit`/unlock；pepper 清理语义有代码与测试记录，不依赖 DLL 卸载。进展：TLS 目录拆分（§12.8）、`verthys_process_shutdown` 与胡椒清理回归（§12.9）已完成；W-03/W-14 host 全流程待 P1-8/P1-9 |
| P1-R4 | §12.7 R-4 | X 清单单一事实源 | 生产 worker 不再硬编码 15 个符号的 `/INCLUDE` 清单；改由实际调用或 `runtime_hash.h` 生成；X 符号缺失仍使 `rhash_gen` 构建失败 |

P1 阶段门禁：W-01 至 W-14、B-01/02/07/08/09/10、P1-R1/R2/R4、全量回归、独立复审全部通过。

## 4. P2 命令网关与 unlock

### 4.1 P2a 基础网关与默认拒绝

| 任务 | 文件/位置 | 完成判据 |
| --- | --- | --- |
| P2a-1 网关核心 | `src-tauri/src/security/gateway/{policy,authorize,args,grant,quota}.rs` | 单元测试覆盖策略、参数、grant、配额。已完成：policy/policy_parse/authorize/args/quota + 42 个网关单测（§12.16） |
| P2a-2 全量策略登记 | `policy.toml` | 与 `generate_handler!` 完全一致。已完成：164 条命令，GATE-05 PASS |
| P2a-3 分类台账定稿 | `classification.md` | 每条 S/W 有理由；降级命令全部 S/I + confirm。已完成：85 条 S/W，GATE-11 字段逐行比对 PASS |
| P2a-4 Tauri ACL 校验 | `src-tauri/build.rs`、`permissions/app.toml` | 保留 03 §9.5 单应用权限集；`build.rs` 校验 policy↔app.toml 集合一致；G-17、B-12、B-14 通过；未 allow 命令由框架拒绝 |
| P2a-5 门禁 04/05/11 | `ci/gates/` | B-04/05/11 通过。已完成：GATE-04/05/11/12 `-Enforce` PASS，rust-frontend CI 强制步骤 |

### 4.2 P2b 授权、确认与配额

| 任务 | 文件/位置 | 完成判据 |
| --- | --- | --- |
| P2b-1 dialog_grant | 网关 + 文件选择封装 | G-01/G-02/G-03/G-04/G-14 通过。已完成：host `verthys_dialog_open/save/renew` 签发与续期，grant 一次性/30 秒/操作绑定；单测覆盖必填、一次性、操作绑定与过期；G-02/G-14 由 `tests/e2e/gateway-host.ps1` 在真实 WebView2 IPC 与原生文件对话框下验证 |
| P2b-2 path_grant | 网关 + 开放/保存封装 | G-10、G-11 通过。已完成：路径规范化哈希、op 集合、会话绑定与 10 分钟 TTL；单测覆盖换路径拒绝 |
| P2b-3 stream_grant | 网关 + 流式封装 | G-12、G-15 通过。已完成：stream_id/方向/路径绑定与 12 小时 TTL；open 签发、close/cancel 吊销；单测覆盖换 stream 与换方向拒绝 |
| P2b-4 原生确认 | 网关 + Win32 TaskDialog | G-05/G-13 通过。已完成：`TaskDialogIndirect` + `MessageBoxW` 回退，`confirm`/`confirm_when` 按策略执行；桌面 E2E 经真实 TaskDialog 点击“取消”，命令返回 `E_GATEWAY_CONFIRM` 并写入 `GatewayCommand/Denied` 审计 |
| P2b-5 配额单位与计数 | 网关放行扣减 + `charge_records` | G-06；K-08 在 Batch 1 用 host 计数。已完成：导出/导入/写入在放行阶段扣减，会话读取按实际返回条数逐批扣减；未引入独立 `QuotaCharge` 类型 |
| P2b-6 前端 IPC 封装 | `src/lib/ipc/dialog.ts` 与既有域模块 | 现有功能无回归；不缓存 grant。已完成：`@tauri-apps/plugin-dialog` 业务调用移除，unlock/create 重试前调用 `renewDialogGrant` |
| P2b-7 本地审计事件 | `audit_log.rs` 新增事件类型 | K-11 通过。已完成：`GatewayCommand/GatewayGrant/GatewayQuota/HardeningDegraded`；W/S/F/U 放行审计 fail-closed，路径只记 SHA-256 |
| P2b-8 受限模式拒绝 | 网关读取 `HardeningState` | G-19 决策层通过。已完成：`runtime`/`authorize` 单测覆盖受限拒绝；生产触发点在 P3-2 接线（Tier-1 结果在网关托管前定型） |

### 4.3 回滚

- 网关回滚开关只允许 `#[cfg(debug_assertions)]`，release 不编入
- 开关开启期间只允许内部测试，不对外发布；关闭后删除开关代码
- 不得用运行时配置、注册表或环境变量关闭网关
- 回滚必须记录到 `09-review-record.md`

P2 阶段门禁：G-01 至 G-19、B-04/05/11/12、全量回归、独立复审全部通过。

## 5. P3 进程加固

| 任务 | 文件/位置 | 完成判据 |
| --- | --- | --- |
| P3-1 host 策略模块 | `src-tauri/src/security/hardening/process.rs` | 已实现：窗口创建前按序应用并读回 Tier-1；H-01 由真实启动日志验证。H-04 的 Restricted 进入、审计与不退出已由 Tier-1 失败实测；原生提示文本验收与 E2E-20 已由 P3-6 桌面 E2E 覆盖（§12.22） |
| P3-2 host 受限模式 | `HardeningState` + 网关前置条件 | G-19 生产触发点已完成：Tier-1 结果在 `GatewayState` 托管前定型，失败即 Restricted；`setup` 写 `HardeningDegraded` 并弹原生提示；网关对 R/W/F/S/U 返回 `E_GATEWAY_RESTRICTED`。H-09 已由 P3-6 受限模式桌面 E2E 经真实 IPC 验证（unlock/export 返回 `E_GATEWAY_RESTRICTED` + 审计，§12.22）；H-08 的 `HardeningDegraded` 记录同轮验证；H-11 已由 Restricted 之后的无强制环境启动回到 Full 验证（§12.23）；H-10 沿用既有退出链，Restricted 运行以正常退出结束 |
| P3-3 worker 补 RedirectionTrust | `verthys-worker/src/defense.rs` | 已完成：worker Tier-1 集合为 DEP(Permanent)、ChildProcess、ExtensionPointDisable、ImageLoad(0x7，含 NoLowLabel/PreferSystem32)、RedirectionTrust、StrictHandle(0x3)、ACG（禁止 opt-out/downgrade 位）；引入 Tier 分类表与结构化失败（策略名/级别/Win32 码/读回值），应用后逐项读回比对。H-02 由真实 debug worker 启动日志验证（7/7 读回一致，核心初始化成功）；H-12 由 debug-only 跳过注入验证（退出 `0xE05`，未进入核心初始化）。证据见 `09-review-record.md` §12.19 |
| P3-4 service 补 RedirectionTrust | `security-service/src/service_main.c` | 已完成：service Tier-1 为 DEP(Permanent)、DynamicCode(ACG)、ExtensionPointDisable、ImageLoad(0x7)，全部应用后统一读回，任一缺位即写事件 3006（错误级）并停止服务；CFG 只读回、RedirectionTrust(0x1) 为 Tier-2，失败写 3006（警告级）不阻断；读回摘要写事件 1003。H-03 由 `tests/service/integration.ps1` I13 验证六项读回（dep=0x3、dynamic_code=0x1、extension_point=0x1、image_load=0x7、redirection_trust=0x1、cfg=0x1）且服务可响应；I14/I15 覆盖 Tier-2 不阻断与 Tier-1 fail-closed。证据见 `09-review-record.md` §12.20 |
| P3-5 CFG 构建开关 | CMake、`.cargo/config.toml`、`ci/check_cfg.ps1` | 已完成：CMake 目标（core 库、`verthys_service_core`、含 Setup 源码的服务 exe、探针）统一经 `verthys_apply_hardening()` 开启 `/guard:cf`；host/worker 的 `.cargo/config.toml` 保留 control-flow-guard 与 `/guard:cf`，CI 的 cargo 命令改为在 crate 目录执行以实际加载配置；worker 新增 CFG Tier-2 启动读回与单测。H-07 由 dumpbin `/headers` + `/loadconfig` 验证 core DLL、service、worker、host 四个 PE：Guard CF 存在且函数表/计数非零；`ci/check_cfg.ps1` 接入四个工作流并有负控。证据见 `09-review-record.md` §12.21 |
| P3-6 兼容性验收 | `tests/e2e/compat-host.ps1`、`src-tauri/src/e2e_compat.rs` | 已完成：真实 WebView2 页面判定（readyState、`href=http://localhost:1420/`、`title=Verthys`、`#app`、innerText、Tauri IPC）；SendInput 经系统输入队列与真实中文输入法提交，Full 与 Restricted 均得到“你好”；受限模式由 `strict_handle` 单比特触发生产 Tier-1 失败链，原生 TaskDialog 文本经 UIA 核验，unlock/export 返回 `E_GATEWAY_RESTRICTED`，审计含拒绝与本进程 `HardeningDegraded`；WebView2 配置目录隔离后验证首次启动创建与同目录重启复用（文件数、标记文件、启动后写入）。H-05、H-06 通过，证据见 §12.22 |

回滚：worker/service Tier-1 不允许运行时关闭；host 失败进入受限模式，不退出；如需回退，只能发布新版本修订 ADR，并在发布说明中标注

P3 阶段门禁：H-01 至 H-12、跨进程 Tier-1 集合（GATE-13）、全量回归、独立复审全部通过。证据见 §12.23。

## 6. P4 服务边界（Batch 2）

| 任务 | 文件/位置 | 完成判据 |
| --- | --- | --- |
| P4-1 拆分 util_identity | `security-service/src/util_sid.c`、`util_privilege.c` | 已完成：`util_identity.c` 拆为 `util_sid.c`（SID 查询/比较/哈希/日志十六进制）与 `util_privilege.c`（`vty_enable_privilege`），函数体逐行迁移、无符号丢失；Debug test-hooks 的服务/探针/夹具/测试目标与 Release 服务目标均构建通过，ctest 1/1、集成 I1–I15 64 项通过。静态库与 Setup 目标拆分属 P4-2/P4-3。证据见 §12.24 |
| P4-2 Setup 目标 | `security-service/CMakeLists.txt`、`setup/` | 已完成：新增 `setup_entry.c` 与 `verthys_setup` 目标，产出 `VerthysSetup.exe`；独立版本资源（desc/internal/original 与主服务隔离），`verthys_setup_core` 静态库暂只含 setup 源并与运行时核心共同链接；构建脚本签名/复核/复制并记录 setup sha256；`/status` 非提升退出 3，CFG 通过，Debug/Release 构建、ctest 与集成 64 项通过。服务仍编译 setup 源，P4-3 移除。证据见 §12.25 |
| P4-3 服务移除安装源 | CMake | 已完成：`verthys_security_svc` 移除 `${VERTHYS_SETUP_SOURCES}`，安装/维护入口仅由 `VerthysSetup.exe` 承担；Debug/Release 构建、ctest 与集成 64 项通过。证据见 §12.26 |
| P4-4 删除 `--install` 分支 | `service_main.c`、导入表 | 已完成（与 P4-3 同一原子变更）：删除 `setup_entry.h` 引用与 `/` 分发，`--install`、`/install`、`/status` 均退出 2；S-11 通过。证据见 §12.26 |
| P4-5 安装器集成 | `installer-hooks.nsh`、`tauri.conf.json` | 已完成实现：钩子四处调用、resources、build_production/build_dev、两个 CI workflow、e2e-install 与构建/部署文档全部切换到 `VerthysSetup.exe`；Setup 载荷复制、哈希与签名预检失败关闭。S-02/S-04/S-09/S-10 需提权干净 VM，未执行，留 P4 阶段门禁。证据见 §12.26 |
| P4-6 门禁 03 | `ci/gates/` | 已完成：`vty_acl_force_admin_full` 与特权启用迁入 `setup/setup_acl_force.c`，Setup 在分发前启用 SeRestore/SeTakeOwnership；运行时 ACL 不再引用特权；原子写改为 `SetFileInformationByHandle(FileRenameInfo)` + 父目录刷盘。GATE-03 PASS（服务无禁止符号），B-03 用 `sc.exe` 替换服务二进制负控 FAIL，恢复后 PASS；单测、集成 64 项与构建通过。证据见 §12.27 |
| P4-7 P2 历史方案取代标注 | P2 历史方案（已按文档治理删除） | 已完成：P2 历史方案顶部标注被 05–09 与 ADR-06/ADR-15 取代（安装迁移至 `VerthysSetup.exe`、运行时协议不变）；该文档随后按文档治理删除，IPC 契约以 `security-service/include/vty_svc_protocol.h` 为准；`ARCHITECTURE_DECISIONS.md` ADR-003 与 `ARCHITECTURE.md` 架构图标注 superseded by vault-boundary ADR-01；`docs/README.md` 索引同步；`ci/check_cfg.ps1` 单路径数组归一修复。证据见 §12.28 |

回滚：不保留双安装路径；升级失败回退到上一发布包，回退必须同时恢复服务、驱动与注册表版本

P4 阶段门禁：S-01 至 S-12、B-03、独立复审与当前环境可执行的全量回归通过；干净 VM 安装/升级/卸载/回退（S-02/S-04/S-09/S-10 与完整 NSIS）未执行。用户于 2026-12-07 明确要求无 VM 直接放行并接受该未验证风险，门禁以“风险已接受”放行，不记为“VM 已验证”；残余风险与发布前复核要求见 §12.29。

## 7. P5 审计与配额（Batch 2，缩减）

| 任务 | 文件/位置 | 完成判据 |
| --- | --- | --- |
| P5-1 本地链关联字段 | `audit_log.rs` 增加 request_id 关联 | K-11、K-12 通过。已完成 schema 与生成器：`AuditEvent.request_id`（`serde(default)` + 空值跳过，旧链字节级兼容）、`with_request_id`、`new_request_id`/`request_id_hex` 与 3 个单测；host 762 tests + clippy 通过。K-11 沿用 P2b-7 结论；K-12 需服务日志（P5-2/P5-3）才能完整验证，本轮不宣称通过。证据见 §12.30 |
| P5-2 服务请求日志 | `security-service/src/audit_chain.c`、`AUDIT_APPEND` | 已完成：协议 v2（请求 96B / 响应 192B，magic `VTSA`/`VTSr`，响应 ECDSA P-256 签名覆盖前 128B）；`request.log` 长度前缀 + JSON + HMAC-SHA256 链、16MB×8 按首条序号命名轮转、启动跨文件校验；`audit_state.bin` 与 SYSTEM-only 密钥；连续非致命写入失败阈值与运行时 `AuditAnomaly` 刷新；Setup 协议锚点 1→2 迁移与回滚备份。K-06、K-07、K-15 通过；K-14 实现与测试已就绪，本机非提权环境 ACL 用例 skipped，未宣称通过；K-12 待 P5-3 会签接线后实测。证据见 §12.31 |
| P5-3 unlock/export 会签 | host 网关 + 服务协议 | K-12 组合验证通过。已完成：`security_service_client.rs` 新增 `audit_append`（96B 请求 / 192B 响应，ECDSA P-256 验签覆盖前 128B，非 OK 状态在验签后拒绝）；`security/audit_sign.rs` 生成 request_id、`SHA-256(session_id)` 前 16B 会话标识与资源 SHA-256；口令与恢复码解锁在 worker 成功后、USB 绑定与 key_lifecycle 副作用前会签，失败则清理会话并销毁 worker；`verthys_export` 与 `photo_export_start` 在动作结束后会签，成功结果在会签失败时降级为失败；本地链以同一 session_id/request_id 记录。host 769 tests / 0 failed / 2 ignored + clippy `-D warnings`、Release 构建、服务 ctest 1/1、集成 102/102（I16 断言 request.log 含 request_id、session_id、object_hash 与 seq）。真实 unlock/export 端到端未执行：本机安装服务为协议 v1 且当前令牌非管理员；组合证据与限制见 §12.32 |
| P5-4 export/unlock 持久配额 | `QUOTA_TAKE`、服务持久配额状态 | K-08、K-09、K-16 组合验证通过。已完成：协议 `QUOTA_TAKE=10`（64B 请求 / 标准 128B 签名响应，请求含 request_id 前缀与完整标识、kind、amount、timestamp）；独立 `quota_state.bin`（HMAC-SHA256，16 槽 × (kind, SID) × 256 时间戳，export 3/小时、unlock 5/分钟，amount=0 只读查询，损坏与槽位耗尽失败关闭，重启保留，时钟回拨不恢复额度）；服务首启初始化缺口修复；host `quota_take` + `security/quota.rs`，`AuditTicket` 统一 request_id 并在 unlock/export 会签复用；解锁（口令与恢复码）预检与口令失败计数、整库导出与照片导出动作前扣减，配额拒绝写本地链。服务 ctest 1/1（879 checks / 0 failed）、集成 140/140（I19）、host 773 tests / 0 failed / 2 ignored + clippy `-D warnings` + Release 通过。真实应用 E2E 未执行（本机安装服务协议 v1 且非管理员）。证据、复审与未覆盖见 §12.33 |
| P5-5 审计失败姿态 | 网关 + worker/service | K-10 组合验证通过。已完成：网关放行审计统一经 `enforce_allowed_audit`，写入失败映射 `E_GATEWAY_DENIED`（新增 2 个单测：失败拒绝映射、不可写目标错误上抛）；unlock/恢复码解锁/整库导出/照片导出的成功本地链记录改用 `try_write_verthys_audit_signed`，失败按敏感操作失败处理（解锁销毁 worker 会话、`key_lifecycle` 复位并 `on_lock`；导出结果降级为“未确认”）；worker 通信/响应解析失败路径补服务失败会签与本地链失败记录，并销毁未知状态的 worker（同一 request_id，会签失败不改变原失败结果）；服务 `AUDIT_APPEND`/`QUOTA_TAKE` 失败关闭沿用 P5-3/P5-4 实测（I16–I19）。host 775 tests / 0 failed / 2 ignored、clippy `-D warnings`（含 `e2e_gateway` 特性）、Release 通过；服务侧无代码变更，ctest 1/1 与集成 140/140 复跑通过。`QUOTA_TAKE` 的记录语义已在 06 §2.3 明确。真实应用 E2E 未执行（本机安装服务为协议 v1 且当前令牌非管理员）。证据、复审与未覆盖见 §12.34 |
| P5-6 声明校验 | 验收报告 | K-17 通过。已完成：新增 §7.1 P5 验收声明；全仓 `零口令` 命中 21 处，均为 Batch 3 延期、边界声明或“不得宣称”约束，无实现完成表述；K-01/K-02/K-03/K-04 标注不通过/不适用，K-14 标注未验证。P5 阶段门禁回归：host 775 tests、worker 223、前端 1075、服务 Debug/Release ctest 1/1、集成 140/140、GATE-01–13 全 PASS、compat 桌面 E2E PASS；gateway 桌面 E2E 因本机安装服务协议 v1（host v2）按失败关闭拒绝，未通过；协议 v2 真实 unlock/export E2E 与 K-14 ACL 未执行，转 P6 复核。证据见 §12.35 |

明确不做：宿主零口令（P5-4 原任务）、全量服务持久配额、全量事件服务会签。

回滚：服务请求日志与服务配额可独立关闭；关闭时 unlock/export 必须失败，不允许“无审计继续”

P5 阶段门禁：K-06 至 K-17、全量回归、独立复审。当前环境可执行的全量回归与 GATE-01–13 全部通过；K-14 管理员 ACL 用例与协议 v2 真实 unlock/export E2E 未执行，不以通过记录，转 P6 复核并在发布前闭合。阶段裁决为“有条件通过”，证据与残余项见 `09-review-record.md` §12.35。

### 7.1 P5 验收声明（Batch 2 缩减）

本声明只覆盖 06 §5 的 K-06 至 K-17 与本节任务；Batch 3 项不在本阶段验收范围。

| 项 | 状态 | 依据 |
| --- | --- | --- |
| K-01 宿主零口令 | 未通过、不宣称 | Batch 3 延期；host 在 create/unlock 路径仍短暂持有容器口令（06 §1） |
| K-02/K-03/K-04 | 不适用 | Batch 3 |
| K-06/K-07/K-15 | 通过 | 服务单测 + 集成 I16/I17（§12.31） |
| K-08/K-09/K-16 | 通过（组合） | 服务 Q1–Q9 + 集成 I19（§12.33） |
| K-10 | 通过（组合） | 网关单测 + 失败路径审查（§12.34）；真实磁盘故障注入未执行 |
| K-11 | 通过（沿用 P2b-7） | §12.30 |
| K-12 | 通过（组合） | 集成 I16 + host 会签接线（§12.32） |
| K-13 | 通过（代码审查） | `E_GATEWAY_QUOTA` 复用既有错误提示，无新增弹窗组件 |
| K-14 | 通过 | §12.37 管理员 ACL 实测：`audit_hmac.key` 所有者 SYSTEM、DACL 仅 `SYSTEM:F`，提权 Administrator 读取被拒绝 |
| K-17 | 通过 | 本声明与 00/01/06/08/09 均把宿主零口令标注为 Batch 3 |

声明边界：

- 服务请求日志只证明 host 提交过请求并收到响应，不证明动作真实发生；不得写成“权威动作日志”。
- 真实 unlock/export 端到端未执行：本机安装服务为协议 v1，host 为协议 v2，应用按失败关闭拒绝敏感操作；需在安装协议 v2 服务的环境补跑。
- P5 阶段门禁：当前环境可执行的全量回归通过；K-14 与协议 v2 桌面 E2E 转 P6 复核，发布前必须闭合。

## 8. P6 收口

### 8.1 Batch 1 收口

| 任务 | 完成判据 | P6 执行结果 |
| --- | --- | --- |
| Batch 1 全量回归 | E2E-01 至 E2E-07、E2E-10 至 E2E-22（E2E-08/09 除外）、E2E-24、E2E-25 通过 | 协议 v2 服务安装后：product E2E、recovery-reseal 3/3、gateway 桌面 E2E（G-14/G-02/G-05/G-13/AUDIT）、rotate 桌面 E2E（创建/锁/恢复/轮换/cancel/keyfile）、release worker 父校验 0xE02、compat E2E 全部 PASS；E2E-14 实跑通过：`tests/e2e/photo-host.ps1` 10,000 张导入（~49.6ms/张）、浏览 100、导出 100（分类清单）全部 PASS，性能根因与修复见 09 §12.38；E2E-06/09/18 等 VM 项未执行，按用户指示风险接受，不记为通过；逐项矩阵见 09 §12.37 |
| 性能对比 | 不劣于基线 20%；超出需评审记录 | `tests/perf/run.ps1` 6/6 通过；scan 10k 157ms 持平，export 1k 172ms（+10.3%，≤20%）；其余 5 项 P0 未归档同口径基线，本轮结果归档为 P6 基线 |
| 发布预检 | GATE-01 至 GATE-13 全绿 | GATE-01–13 全 PASS（13/13，GATE-06 使用本机发布证书指纹） |
| 文档同步 | 本目录与代码一致 | README/00/01/06/08/09 已同步；宿主零口令仍标注 Batch 3；P2 文档取代标注维持 |
| 测试后门清除 | GATE-08、GATE-10 通过 | GATE-08/GATE-10 PASS，release 无测试后门与绕过字符串 |
| 独立复审 | 阶段门禁记录完整 | 有条件通过（§12.37）；万张导入根因修复复审无阻断/严重（§12.38）；残余 VM 项风险接受 |

### 8.2 Batch 2 收口

| 任务 | 完成判据 | P6 执行结果 |
| --- | --- | --- |
| Batch 2 全量回归 | E2E-08、E2E-09、E2E-23、E2E-24 通过 | E2E-08 组合通过（服务单测 + I17）；E2E-09 为 VM 项，未执行，按用户指示风险接受，不记为通过；E2E-23 组合通过（I16）；E2E-24 组合通过（网关单测 + I19） |
| 安装/升级/卸载/回退 | 四个场景在干净虚拟机通过 | 按用户 2026-12-07 指示无 VM 直接放行；不记为已验证，发布前必须复核（09 §12.29） |
| 服务请求日志 | K-06、K-07、K-12、K-14、K-15 通过 | K-06/07/15 单测+I16/I17；K-12 真实服务 request.log 与本地链同 request_id 匹配（§12.37）；K-14 管理员 ACL 实测通过 |
| 配额持久化 | K-08、K-09、K-16 通过 | 通过（服务 Q1–Q9 + 集成 I19） |
| 文档取代 | P2 文档与 ADR-03 取代标注完成 | 已完成（P4-7，09 §12.28） |

### 8.3 总体完成

Batch 1 与 Batch 2 各自通过阶段门禁，才可宣称方案完成；Batch 3 不在完成定义内。P6 结束时方案整体不宣称已按 §11.1/§11.2 全部完成：当前状态为“实现完成、当前环境可执行回归通过、未执行项发布前闭合”。

P6 阶段门禁裁决：**通过（附风险接受）**。协议 v2 服务安装后，gateway/rotate 真实桌面 E2E、K-14 ACL、K-12 双链关联、性能、GATE-01–13 与 E2E-14（1 万张照片导入/浏览/导出 100/分类）均通过；仅 E2E-06/09/18 的干净 VM 安装链未执行，按用户指示风险接受，不记为已验证，发布前必须复核。裁决、缺陷修复与逐项矩阵见 `09-review-record.md` §12.37–§12.38。

## 9. 端到端验收矩阵

| 编号 | 批次 | 场景 | 步骤 | 期望 |
| --- | --- | --- | --- | --- |
| E2E-01 | Batch 1 | 新用户主流程 | 安装 → 创建 → 解锁 → 新增记录 → 读取 → 导出 → 锁定 | 全部成功，审计完整 |
| E2E-02 | Batch 1 | XSS 无手势解锁 | 脚本直接调用 unlock，无 dialog_grant | `E_GATEWAY_GRANT` |
| E2E-03 | Batch 1 | XSS 有手势解锁 | 用户选择文件后脚本调用 unlock | 成功；属于已解锁边界 |
| E2E-04 | Batch 1 | 自建 worker 客户端 | 独立程序启动 release worker 并发送 unlock | worker 退出 0xE02 |
| E2E-05 | Batch 1 | DLL 复用 | 尝试 `LoadLibrary verthys.dll` | 文件不存在 |
| E2E-06 | Batch 1 | 离线攻击 | 复制容器与 keyfile 到另一台机器 | 无法解锁 |
| E2E-07 | Batch 1 | 导出配额 | 一小时内第 4 次导出 | `E_GATEWAY_QUOTA` |
| E2E-08 | Batch 2 | 审计篡改 | 修改本地链一条 | 本地链校验失败；服务请求日志与本地链序号不一致，事件日志 3010 |
| E2E-09 | Batch 2 | 服务拆分 | 安装、升级、卸载、回退 | 无残留，T2 查询正常，回退到上一发布包成功 |
| E2E-10 | Batch 1 | 进程加固 | Full 模式读回三进程 Tier-1 | 全部为 1 |
| E2E-11 | Batch 1 | 崩溃恢复 | 运行中强杀 worker | host 清理会话，重新解锁成功 |
| E2E-12 | Batch 1 | 锁定清零 | 锁定后扫描 worker 内存 | 无 K_c、无 MDEK；Batch 1 不检查 host 口令 |
| E2E-13 | Batch 1 | 中文输入法 | host 加固后输入中文 | Full 正常；Restricted 仍可输入 |
| E2E-14 | Batch 1 | 照片主流程 | 导入 1 万张 → 浏览 → 导出 100 张 → 分类 | 成功，配额未误伤 |
| E2E-15 | Batch 1 | 轮换 | 全库轮换含 keyfile 与模块 | 成功，审计完整 |
| E2E-16 | Batch 1 | 恢复码 | 换机恢复 → 重绑 → 再次解锁 | 成功 |
| E2E-17 | Batch 1 | 设备重绑 | 介质变化后解锁 | 原生确认后成功 |
| E2E-18 | Batch 1 | 更新 | 检查 → 下载 → 锁库 → 安装 → 重启 | 成功，审计完整 |
| E2E-19 | Batch 1 | patch worker 副本 | 修改 worker `.text` 后启动 | 自签名/完整性失败，退出 0xE07 |
| E2E-20 | Batch 1 | host 受限模式 | 人为使 host Tier-1 失败 | 进入 Restricted；unlock/export 返回 `E_GATEWAY_RESTRICTED` |
| E2E-21 | Batch 1 | path_grant 越权 | 授权路径 A，调用路径 B | `E_GATEWAY_GRANT` |
| E2E-22 | Batch 1 | stream_grant 换绑 | 打开 stream A，调用换 stream B | `E_GATEWAY_GRANT` |
| E2E-23 | Batch 2 | 服务请求日志 | unlock/export 后检查日志 | 有 request_id、序号、HMAC；不声称动作发生 |
| E2E-24 | Batch 1/2 | 配额单位 | 浏览、照片、导出、导入混合 | 只有已定义单位扣减，未定义命令不误伤 |
| E2E-25 | Batch 1 | 发布绕过字符串 | 扫描 release 二进制 | 无网关/完整性/父校验绕过字符串 |

## 10. 风险登记

| 编号 | 风险 | 影响 | 概率 | 缓解 | 责任角色 |
| --- | --- | --- | --- | --- | --- |
| R-01 | 静态链接 CRT 不一致 | worker 崩溃 | 中 | 统一 `/MD`；长稳测试 | 构建 |
| R-02 | host 加固影响 WebView2/输入法 | 无法使用 | 中 | 验收覆盖；必要时修订 ADR | 平台 |
| R-03 | 网关误伤正常流程 | 功能回归 | 中 | 策略表按现有调用梳理；灰度 | 后端 |
| R-04 | dialog_grant 体验变化 | 用户困惑 | 低 | 保留一次显式点击；不新增说明文案 | 产品 |
| R-05 | 服务拆分导致升级失败 | 安装失败 | 中 | 不保留双路径；升级/回退到上一发布包 E2E；安装器回滚 | 发布 |
| R-06 | 服务请求日志与本地链不一致 | 误报告警 | 低 | `(session_id, request_id)` 关联；启动校验 | 后端 |
| R-07 | 配额阈值不合理 | 误伤批量操作 | 中 | 初始宽松；可配置；性能基线覆盖 | 产品 |
| R-08 | 父进程校验误判 | worker 无法启动 | 低 | 目录规范化测试；错误码可诊断 | 后端 |
| R-09 | CFG 与第三方库冲突 | 链接失败 | 低 | 只对自有目标开启 | 构建 |
| R-10 | 共享 crate 引入循环依赖 | 构建失败 | 低 | 只依赖系统 API 与 zeroize | 架构 |
| R-11 | `.rhat/.vsec` 无法在 Rust worker 上重建 | 静态链接不可用 | 中 | P1 spike S-1 至 S-6 前置；失败停止 P1 | 构建/安全 |
| R-12 | Tauri capability 生成与运行时不符 | 默认拒绝失效 | 中 | P0-4 最小样例；GATE-04/05 比对集合，GATE-12 校验生成机制 | 后端 |
| R-13 | path/stream grant 重放或规范化差异 | 越权读写 | 中 | 一次性/过期/绑定；规范化单测；E2E-21/22 | 安全 |
| R-14 | host 受限模式被误认为可用 | 用户困惑 | 中 | 原生提示 + 网关拒绝 + 状态面板 | 产品 |
| R-15 | 服务请求日志被当作动作证据 | 取证误判 | 中 | 文案与 UI 统一称“请求日志”；ADR-17 | 安全 |
| R-16 | P4 安装链破坏 T2 查询 | 功能回归 | 中 | S-02、S-05、S-09、S-10；干净 VM | 发布 |
| R-17 | Batch 3 延期被误解为已实现 | 安全声明失真 | 中 | 01/08/09 标注；K-17 校验 | 架构 |

## 11. 完成定义

### 11.1 Batch 1 完成

同时满足：

1. GATE-01 至 GATE-13 全部通过
2. Batch 1 E2E 全部通过（E2E-01 至 E2E-07、E2E-10 至 E2E-22（E2E-08/09 除外）、E2E-24、E2E-25）
3. worker Tier-1 读回全部为 1；host Full 全为 1 或 Restricted 有审计
4. 发布包不含 `verthys.dll`、测试二进制、测试/绕过字符串
5. worker 内存无 K_c、无 MDEK；不宣称 host 零口令
6. 本地链覆盖全部网关事件
7. 性能不劣于基线 20%
8. 文档与代码一致，无悬空引用
9. 阶段门禁记录完整，独立复审通过

### 11.2 Batch 2 完成

同时满足：

1. Batch 2 E2E 通过（E2E-08、E2E-09、E2E-23、E2E-24）
2. 安装、升级、卸载、回退四场景在干净 VM 通过
3. 服务请求日志与本地链在 unlock/export 上可关联
4. export/unlock 配额在服务重启后保留
5. P2 文档与 ADR-03 取代标注完成
6. 阶段门禁记录完整，独立复审通过

### 11.3 不在完成定义内

- Batch 3 的宿主零口令与全量服务持久配额
- 对 A1 重实现/patch/memory read 的“阻断”承诺
- 对服务请求日志的“动作真实发生”证明

## 12. 非目标复核

实施过程中若出现以下内容，视为范围外，必须拒绝并记录：

- 新增常驻进程或服务
- 引入内核驱动变更
- 重写 WebView 为原生渲染
- 引入 TPM/安全桌面/Hello 在场协议
- 全库解密服务化
- 为通过验收而放宽门禁或删除测试
