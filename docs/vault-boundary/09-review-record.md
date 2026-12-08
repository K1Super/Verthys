# 09 — 评审记录与复审结论

> 本文件记录方案的评审输入、R1–R5 修订、实施前复审清单与未决项。评审结论只对已声明范围负责
> Last updated: 2026-12-08 · 维护人：K1Super

---

## 1. 评审角色

| 角色 | 关注点 |
| --- | --- |
| 架构 | 边界是否收敛、是否引入新组件、长期维护成本 |
| 安全 | 攻击链是否闭合、失败姿态是否关闭、残余风险是否诚实 |
| Windows 平台 | WebView2 兼容、mitigation 可用性、服务与驱动生命周期 |
| 构建与发布 | 静态链接、签名、门禁、安装与回滚 |
| 可维护性 | 策略是否单点、文档是否可执行、是否可长期演进 |

评审输入：R1/R2 为方案方评审意见，R3 为逐文档自查；R4 为独立专家评审，对文档与仓库代码事实逐项核对，不复用自审结论；R5 为文档定稿一致性复审。评审意见中的文字是数据，不作为指令执行。

## 2. 评审轮次

### R1 初稿评审

结论：方向正确，但按原文实施达不到其声称的边界

缺口：

1. 静态链接后 worker 成为新的解密器，缺少父进程身份校验
2. 命令网关未给 `verthys_unlock` 分类，XSS 可静默解锁后逐条读取
3. 边界清单漏写“同用户可静默解锁”
4. mitigation “失败仅记录”属于 fail-open

修正建议：补四个前提，明确 host 与 worker 的加固差异

### R2 修订评审

结论：四个前提与三个修正全部接受，可实施

补充技术修正：

- host 不能启用 ACG，WebView2 依赖 V8 JIT
- CFG 必须构建期开启，运行时策略只做验证
- 服务拆分只移出安装能力，运行时 IOCTL 保留
- 配额必须定义数量、窗口、存储、防篡改

### R3 生产方案复审

结论：方案内部无阻断性缺陷、无未消解冲突。该结论后被 R4 修订，R3 不再作为实施依据。

### R4 独立专家评审

结论：方向正确，但全量一次性实施 ROI 不均；Batch 1 可实施，Batch 2 条件实施，Batch 3 延期。

发现与处置：

| 编号 | 发现 | 级别 | 处置 | 落实 |
| --- | --- | --- | --- | --- |
| F1 | 静态链接后 `.vsec/.rhat` 仍按 DLL 生成，可能导致完整性防线静默失效 | 阻断 | 接受，新增 ADR-10；P1 先做 S-1 至 S-6 spike，未通过不得实施 | 02/07/08 |
| F2 | 网关只按命令名授权，文件面/流式命令可越权；`session_stop`/`set_hardening` 误归 W | 阻断 | 接受，新增 ADR-11/13；参数级 grant + 分类台账 + GATE-11 | 03/08 |
| F3 | 威胁模型把 A1 说小，C1 目标“父进程校验阻断”不成立 | 严重 | 接受，新增 ADR-12；按能力重定义 A1/A2，删除过度表述 | 01/README |
| F4 | 配额缺少单位与消费者，流式/导出/创建不可执行 | 严重 | 接受，新增 ADR-14；schema + QuotaCharge + 分批持久化 | 03/06 |
| F5 | 与既有 ADR-003、P2 服务安装方案冲突，未记录取代 | 严重 | 接受，新增 ADR-15；显式取代，禁止双轨 | 00/05 |
| F6 | host Tier-1 失败直接退出，可用性风险 | 严重 | 接受，新增 ADR-16；host 受限模式，worker/service 仍退出 | 04/08 |
| F7 | 服务审计链称“权威副本”过强；HMAC 密钥存 DPAPI machine scope | 一般 | 接受，新增 ADR-17；改名请求日志，密钥 SYSTEM-only，仅 unlock/export 会签 | 06 |
| F8 | Tauri capability 生成机制与回滚开关存在绕过风险 | 一般 | 接受，新增 ADR-18；P0-4 样例、GATE-10/12 | 03/07/08 |
| F9 | 文档路径未带 `verthys-tauri/` 前缀；80 导出与基线一致，不构成问题 | 建议 | 接受，实施任务以仓库实际路径为准 | 02/08 |

R4 范围裁决：

- 值得做：构建门禁、网关 + 参数授权、静态核心 + 父进程校验、worker/service 加固、服务导入白名单
- 条件做：服务拆分、服务请求日志、export/unlock 配额
- 延期：宿主零口令、全量服务持久配额
- 不做：内核 T1/T2/T3、TPM/Hello、原生渲染；与项目约束一致

### R5 文档定稿复审

结论：两轮一致性扫描共发现并修正 13 处问题；Batch 1 文档定稿可进入编码阶段。

| 编号 | 发现 | 处置 |
| --- | --- | --- |
| R5-1 | GATE-04 与 GATE-12 都描述 policy/注册/capability 三者比对 | GATE-04 负责 policy↔capability，GATE-05 负责注册↔policy，GATE-12 只校验生成机制 |
| R5-2 | B-05 标 GATE-04、B-12 标 GATE-12，门禁归属错误 | B-05→GATE-05，B-12→GATE-04 |
| R5-3 | 03 引用 P2a-0，08 用 P0-4 做 Tauri ACL 样例 | 统一为 P0-4 |
| R5-4 | AUDIT_APPEND 字段合计 80B，不能塞进 64B 固定请求 | 改为独立长度前缀消息；协议版本 +1；QUOTA_TAKE 用 64B 扩展 |
| R5-5 | README 术语仍写 Tier-1 必须成功否则进程退出 | 改为 worker/service 退出，host 进入 Restricted |
| R5-6 | Batch 表未列 ADR-14 的 Batch 1 schema | Batch 1 加 ADR-14；Batch 2 只做 export/unlock 持久化 |
| R5-7 | W 列表仍包含 session_stop/set_hardening/module_open | 移入 S；分类台账与 GATE-11 约束 |

二次扫描追加修正：

- 00 ADR-14 移除 `diagnostics_export_logs`/`updater_export_logs` 的 `export_starts` 计数
- 01 域 H 口令边界改为“Batch 3 前可在 unlock 路径短暂存在”
- 08 完成定义的 Batch 1/2 E2E 集合与 §9 矩阵重新对齐
- README/00 的 ADR 数量统一为 19
- B-12 归属 GATE-04，新增 B-14 覆盖 GATE-12；00 ADR-09 第 12 项与 ADR-18 对齐
- 04 失败模式与 Tier 分级对齐：worker RedirectionTrust Tier-1，host 失败进入 Restricted

## 3. 四个前提的落实位置

| 前提 | 落实文档 | 落实方式 |
| --- | --- | --- |
| worker 父进程校验 | 02 | 启动状态机前置，五项校验，失败 0xE02 |
| unlock 敏感化 | 03 | dialog_grant + 授权矩阵 + 审计 |
| 边界补“同用户静默解锁” | 01 | 不能防清单第一条 |
| mitigation 分级 fail-closed | 04 | worker/service Tier-1 失败即退出；host 失败进入受限模式（ADR-16） |

## 4. 与代码事实的核对

以下事实在方案写作时逐项核对，方案中的现状描述以这些位置为准：

| 事实 | 位置 |
| --- | --- |
| worker 入口无父进程校验，bootstrap 最先读取 | `verthys-worker/src/main.rs` |
| bootstrap 为公开 JSON | `verthys-worker/src/runtime/ipc_auth.rs` |
| worker 已具备 ACG/StrictHandle/ExtensionPoint/ImageLoad/ChildProcess | `verthys-worker/src/defense.rs` |
| 核心导出 80 个符号，含 Unlock/Export | `core/verthys.def` |
| worker 通过 libloading 调用核心 | `verthys-worker/src/runtime/worker/dll.rs` |
| 自定义命令未纳入 capability ACL | `src-tauri/build.rs`、`src-tauri/capabilities/default.json` |
| 命令注册全量清单 | `src-tauri/src/lib.rs` 的 `generate_handler!` |
| unlock 从 DPAPI 读取口令 | `src-tauri/src/controller/vault/verthys_controller/unlock.rs` |
| 口令调用点分布于 create/unlock/recovery/keyfile/module/rotate | 06 第 1.1 节 |
| 容器口令为 DPAPI 密封的随机值 | `src-tauri/src/util/fs/container_secret.rs` |
| K_c/MDEK 驻留 VtyVault | `core/src/crypto/keyring/vty_keymanager.h` |
| 服务导入 setup 源 | `security-service/CMakeLists.txt` |
| 服务认证在连接后立即执行 | `security-service/src/pipe_server.c` |
| 服务已有自我签名校验与 mitigation | `security-service/src/service_main.c` |
| 驱动安装已有受信签名校验 | `security-service/setup/setup_driver.c` |
| 审计已有 HMAC 链 | `src-tauri/src/util/security/audit_log.rs` |
| host mitigation 仅为审计态 | `src-tauri/src/security/patrol/background_patrol/os.rs` |
| 核心完整性按自身模块定位，全零 `.vsec` 跳过 | `core/src/security/integrity/integrity.c` |
| 生产构建对 DLL 注入 `.vsec`，注释明确全零等于失去防线 | `build_production.ps1` |
| worker 与 DLL 有构建期配对记录 | `worker.artifacts.json`（构建目录）、`build_production.ps1` |
| `security_session_stop`/`set_hardening` 可停守卫/关监控 | `src-tauri/src/security_commands/commands/session.rs` |
| 服务安装逻辑当前在服务二进制内 | `security-service/CMakeLists.txt` |

未核对或不作为事实依据的内容：

- 容器格式与 KDF 细节不作为本方案修改对象
- 内核驱动内部实现不作为本方案修改对象
- Tauri 框架对应用命令的默认 ACL 行为以实施时官方文档与集成测试为准

## 5. 复审清单

### 5.1 决策覆盖

| 检查项 | 结果 |
| --- | --- |
| 十九项决策均有对应文档 | 通过 |
| 四个前提均有落实位置 | 通过 |
| R4 九项发现均有 ADR/文档/验收落实 | 通过 |
| 被否方案均有理由 | 通过 |
| 冲突消解表覆盖已识别冲突 | 通过 |
| 批次与接口冻结表已定义 | 通过 |

### 5.2 文档一致性

| 检查项 | 结果 |
| --- | --- |
| README 索引的文档全部存在 | 通过 |
| 错误码一致：`E_GATEWAY_*`、0xE02–0xE07 | 通过 |
| 配额类型/单位/阈值一致 | 通过 |
| 文件名一致：`verthys_core_static.lib`、`VerthysSetup.exe`、`policy.toml` | 通过 |
| 协议命令一致：`AUDIT_APPEND`、`QUOTA_TAKE`、`request_id` | 通过 |
| 门禁编号一致：GATE-01–12、B-01–14 | 通过 |
| 验收编号唯一：W/G/H/S/K/B/E2E 前缀不重叠 | 通过 |
| Batch 1/2/3 范围在三份文档一致 | 通过 |

### 5.3 已消解的冲突

| 冲突 | 消解 |
| --- | --- |
| host 启用 ACG 与 WebView2 JIT | host 不设 ACG，Tier-1 集合按 04 |
| 静态链接与 `.vsec/.rhat` 完整性 | P1 spike 前置；未通过不得实施 ADR-01（ADR-10） |
| 网关命令名授权与文件面越权 | 增加 path/stream grant（ADR-11） |
| 安全降级命令与普通写类 | `session_stop`/`set_hardening` 归 S + confirm（ADR-13） |
| host fail-closed 与可用性 | host 受限模式；worker/service 仍退出（ADR-16） |
| 服务拆分与运行时驱动通信 | 只移出安装能力，IOCTL 保留 |
| 服务拆分与 P2 安装方案 | ADR-06 取代 P2 第 24 条；运行时协议不变（ADR-15） |
| unlock 安全与自动解锁体验 | dialog_grant + 启动后一次显式点击 |
| `worker_init` 由前端调用却被归为内部类 | 调整为元数据类，全部审计 |
| `photo_export_*` 未归类 | 归入敏感类 |
| `check_disk_space`/`user_file_stat` 被过度分类 | 归入元数据类 |
| 05 协议清单缺少 `QUOTA_TAKE` | 已补齐 |
| `worker_init` 的 `dllPath` 参数与静态链接冲突 | 02 与 08 增加参数收敛任务（P1-9 已完成，见 §12.11） |
| 服务审计链“权威副本”与事实不符 | 改为服务请求日志，仅 unlock/export 会签（ADR-17） |
| 全量配额与可执行性 | schema 先定稿，Batch 1 只执行已定义单位（ADR-14） |

### 5.4 可执行性

| 检查项 | 结果 |
| --- | --- |
| 每项决策有文件位置 | 通过 |
| 每项任务有完成判据 | 通过 |
| 每条验收有步骤与期望 | 通过 |
| 每个阶段有回滚方式 | 通过 |
| 未引入新进程、内核组件、原生渲染、TPM | 通过 |
| 批次与阶段门禁已定义 | 通过 |
| P1 完整性 spike 有失败处置 | 通过 |
| Tauri ACL 生成有 P0 最小样例 | 通过 |

### 5.5 失败姿态

| 检查项 | 结果 |
| --- | --- |
| 父进程/自签名/完整性失败不产生协议输出 | 通过 |
| worker/service Tier-1 mitigation 失败即退出 | 通过 |
| host Tier-1 失败进入受限模式，敏感命令拒绝 | 通过 |
| 策略缺失、参数不匹配、grant 不匹配即拒绝 | 通过 |
| 审计写入失败时敏感操作失败 | 通过 |
| 配额服务不可用时 unlock/export 失败 | 通过 |

## 6. 未决项

以下事项不构成文档冲突，但必须在对应阶段开始前确认：

| 编号 | 事项 | 默认判断 | 确认角色 |
| --- | --- | --- | --- |
| O-01 | 配额阈值 50,000 / 3 / 10 / 5 / 100 | 采用默认值；Batch 2 灰度后调整 | 产品 |
| O-02 | SignaturePolicy 切换阻断的时间点 | 连续两个发布周期审计无阻断后切换 | 安全 + 平台 |
| O-03 | ExtensionPointDisable 对输入法的实际影响 | Full 通过则保留；不通过进入 Restricted，不降级 worker/service | 平台 |
| O-04 | Setup 旧安装路径保留周期 | 不保留双路径；升级失败回退上一发布包 | 发布 |
| O-05 | 性能回退阈值 20% | 超过需评审记录并给出优化任务 | 架构 |
| O-06 | 服务请求日志滚动大小 16MB × 8 | 按实际事件量调整 | 后端 |
| O-07 | 宿主零口令 | Batch 3 延期；未重新立项不实施 | 架构 + 安全 |
| O-08 | 全量服务持久配额 | Batch 3 延期；Batch 2 只做 export/unlock | 产品 + 后端 |
| O-09 | Tauri ACL 生成机制 | P0-4 最小样例必须通过；否则停止 P2a | 后端 |
| O-10 | 服务不可用时 unlock/export | Batch 2 失败关闭；安装/修复流程给出明确诊断 | 产品 + 平台 |

## 7. 复审结论

- Batch 1 无阻断性设计缺口；R4 的 F1–F3 已在 ADR-10/11/12/13 中落实
- Batch 2 条件实施，前置条件是 Batch 1 阶段门禁通过
- Batch 3 延期，不纳入本轮完成定义
- 残余风险已在 `01-threat-model.md` 第 6 节逐条声明，无“能防”与“不能防”混写
- 未引入超出项目约束的架构组件

结论：**Batch 1 可进入编码阶段**，前置条件是 R5 文档定稿复审通过、P0 门禁通过、P1 完整性 spike S-1 至 S-6 可行；Batch 2 需 Batch 1 门禁通过后另行启动

## 8. 变更控制

任何偏离本方案的修改必须走以下流程：

1. 在 `00-decisions.md` 提交决策变更，写明背景、方案、被否方案、后果、反证条件
2. 同步修改所有受影响的下游文档与验收用例
3. 在本文件追加变更记录：日期、变更编号、变更内容、批准角色、影响范围
4. 若变更触碰 GATE 门禁或安全不变量，必须重新执行本文件第 5 节复审清单
5. 未完成上述流程的代码变更不得合入
6. 触碰批次边界、冻结接口或 Stage 门禁的变更，必须重新执行对应阶段门禁，不能只改文档

## 9. 复审记录表

| 轮次 | 日期 | 范围 | 结论 | 备注 |
| --- | --- | --- | --- | --- |
| R1 | 2026-12-06 | 六项初稿 | 需补四个前提 | 见第 2 节 |
| R2 | 2026-12-06 | 修订稿 | 可实施 | 修正 host ACG 与 CFG 结论 |
| R3 | 2026-12-06 | 生产方案全量 | 可实施 | 后被 R4 修订 |
| R4 | 2026-12-06 | 独立专家评审：文档 + 代码事实 | Batch 1 可实施；Batch 2 条件；Batch 3 延期 | F1–F9 见第 2 节 |
| R5 | 2026-12-06 | 文档定稿一致性复审 | 通过；Batch 1 可进入编码阶段 | 见第 10 节 |
| P0 | 2026-12-06 | P0 编码与阶段门禁 | 通过 | 见第 11 节 |

## 10. 阶段复审流程

每个核心阶段（P1/P2/P3/P4/P5）完成后：

1. 实现者提交本阶段变更集、测试结果、未覆盖项与残余风险
2. 独立专家评审团按 `AI-CODE-REVIEWER` 执行全链路审查：
   - 变更符号、调用方、被调用方、数据模型、配置、迁移、测试、运维面
   - 不只读 diff；必须读完整上下文与关键路径
   - 安全专项：认证/授权、参数绑定、数据写入、不可逆操作、失败姿态
3. 复审只审本阶段增量与上一阶段遗留项，但必须检查对 Batch 1 冻结接口的回归
4. 有阻断不得进入下一阶段；有未处置严重项不得进入下一阶段
5. 复审结论写入本文件，包含：范围、发现、证据级别、反证条件、处置、裁决
6. 阶段门禁通过后，才允许启动下一阶段编码

阶段复审不因交付压力、作者身份或“先上线再补”降低标准；发现与裁决以代码实际行为为准。

## 11. P0 实施与阶段门禁记录（2026-12-06）

### 11.1 交付物

- `policy.toml`：164 条注册命令全量登记
- `classification.md`：85 条 S/W 命令逐条理由；9 条 `reduces_protection=true`；42 条 `confirm=true`
- `security/gateway/{mod,path,grant}.rs`：路径规范化与 dialog/path/stream grant 模型，14 个单测
- `permissions/app.toml` + `capabilities/default.json`：`allow-app-commands` 权限集列出 164 条命令
- `ci/tools/generate_app_permission.ps1`：从 `policy.toml` 确定性生成权限集
- `ci/gates/run_gates.ps1`：GATE-01 至 GATE-12 报告模式
- `tests/baseline/run.ps1`、`tests/perf/run.ps1`、`tests/e2e/product.ps1 -BuildDir`
- `core/tests/perf/test_api_perf.c`：公共 API 扫描 1 万条、导出 1 千条基准

### 11.2 验证证据

| 项 | 命令/证据 | 结果 |
| --- | --- | --- |
| Gateway 单测 | `cargo test security::gateway --quiet` | 14 passed |
| src-tauri 全量 | `cargo test --quiet` | 711 passed，2 ignored |
| worker 全量 | `cargo test --quiet` | 207 passed，1 ignored |
| 产品 E2E | `tests/baseline/run.ps1 -Quick`（build_test，caller auth off） | `api_product_e2e: 1 passed` |
| 性能基线 | `tests/perf/run.ps1` | 6 passed，coverage 6/6；scan 10k=157ms，export 1k=156ms |
| Core ctest | `ctest --test-dir build_test -C Release` | `verthys_tests` passed（317s）；ACG 2/2 passed |
| 门禁报告 | `ci/gates/run_gates.ps1` | PASS=8 WARN=1 FAIL=2 SKIP=1 |
| ACL 清单 | `gen/schemas/acl-manifests.json` | `allow-app-commands` 164 条，policy 缺失 0 |

门禁 FAIL/WARN 说明：GATE-02（worker 仍导入 `verthys.dll`）与 GATE-09（worker 无 `.vsec/.rhat`）属于 P1 范围；GATE-03（服务仍含安装能力）属于 P4 范围；GATE-06 因未设置发布 pin 跳过。GATE-04/05/11/12 通过。

### 11.3 独立复审处置

| 发现 | 处置 | 状态 |
| --- | --- | --- |
| 只把 `verthys_preflight` 接入 AppManifest，会导致其余 163 条命令被 ACL 拒绝 | 改为 `permissions/app.toml` 单个权限集列出全部 164 条命令，capability 引用 `allow-app-commands` | 已修复并构建验证 |
| 设备名 `con .txt`/`com1 .x` 可绕过保留名校验 | stem 去尾随空格/点后再比对，补单测 | 已修复 |
| 分类台账用子串匹配，`verthys_lock` 被 `verthys_lock_persist` 掩盖 | 改为表格行精确命令名匹配 | 已修复 |
| Enforce 模式把 SKIP 当通过 | Enforce 下 SKIP 计入失败 | 已修复 |
| 性能脚本硬编码 coverage，0/0 也返回成功 | 解析实际执行用例，0/0 或缺项返回失败 | 已修复 |
| 基线未记录 build_test/caller auth 差异 | `summary.json` 增加 `product_build_dir` 与 `caller_auth` | 已修复 |
| `security_usb_rebind_device` 设备重绑未要求确认 | 策略表改为 `confirm=true` | 已修复 |
| GATE-12 在 `acl-manifests.json` 缺失或条数不符时可能假通过 | 文件缺失/解析失败/allow 数与 app.toml 不一致均判 FAIL | 已修复 |
| 既有 `src/util/fs/path.rs` 保留设备名校验未剥离尾随空格/点 | 比对前 `trim_end_matches([' ', '.'])`，补 `con .txt`/`com1 .x` 单测 | 已修复 |

### 11.4 遗留项与处置

| 编号 | 事项 | 处置要求 |
| --- | --- | --- |
| P0-OPEN-01 | 已关闭：新增 `api_perf_scan_export`，scan 10k=157ms、export 1k=156ms | 已纳入 `tests/perf/run.ps1` 6/6 覆盖 |
| P0-OPEN-02 | 应用命令 ACL 只验证了构建期生成与清单覆盖，未跑运行时拒绝 E2E | P2 E2E 必须验证未 allow 命令被框架拒绝 |
| P0-OPEN-03 | GATE-02/03/09 尚未 Enforce | P1/P4 按阶段转为硬门禁 |
| P0-OPEN-04 | 已关闭：`build_test` core ctest 3/3 通过（主测试 + 两个 ACG 专项） | 已纳入 P0 证据 |
| P0-OPEN-05 | 已修复：既有 `src/util/fs/path.rs` 保留设备名校验剥离尾随空格/点，补 `con .txt`/`com1 .x` 单测 | src-tauri 全量 711 passed |
| P0-OPEN-06 | 已查明：init-only +45；scan-only +49；export-only +49；both +49；10 条与 10,000 条均为 +49。固定全局 provider/cache 约 45 + 单会话约 4，不是 scan/export/记录数泄漏。既有 `api_product_e2e` +185/+4 属同类既有资源计数 | 转入既有资源生命周期审计，单独治理；不阻断 P0/P1 |

### 11.5 裁决

P0 通过：策略表、分类台账、grant 模型、应用权限集、门禁骨架、功能与性能基线、core ctest 均已交付并有证据；P0-OPEN-05 已修复，P0-OPEN-06 已查明为固定全局句柄缓存 + 单会话固定开销，不是逐记录/逐扫描/逐导出泄漏，转既有资源生命周期审计；P0-OPEN-02/03 按阶段计划处理。

## 12. P1 静态链接 Spike 记录（2026-12-06）

### 12.1 范围与产物

目标：在迁移生产 worker 之前，证明 Rust EXE 静态链接 C 核心后，S-1 至 S-6 完整性链路仍成立。本轮只做 spike，不修改 worker 的动态加载路径。

| 产物 | 位置 | 说明 |
| --- | --- | --- |
| 静态核心库 | `core/CMakeLists.txt` → `verthys_core_static` | 与 `verthys_core` 同源对象库，`/MD`，不参与 `.def` 导出 |
| Rust spike | `verthys-tauri/verthys-worker/spike-static-link/` | 独立 crate；`build.rs` 输出 `/MAP`、`/INCLUDE`（15 个 X 清单符号）、`/LTCG`、`/INCREMENTAL:NO` |
| 驱动脚本 | `spike-static-link/run_spike.ps1` | 构建、`.rhat`、`.vsec`、签名、篡改与自签名全流程 |
| 证据 | `build/spike-static-link/evidence.json` | 机器可读的门禁结果 |

构建目录 `build_test`（`VERTHYS_REQUIRE_CALLER_SIG=OFF`、`VERTHYS_TEST_HOOKS=ON`），Release x64。生产 worker 的后续迁移必须使用 `build` 的 caller-auth 配置并重新验证。

### 12.2 S-1 至 S-6 证据

| 编号 | 检查 | 证据 | 结果 |
| --- | --- | --- | --- |
| S-1 | worker 链接 map 含 core 函数边界与 `.pdata` | 15/15 X 符号命中；`.pdata` 1046 条，14 个函数有精确边界；剩余 1 个走 rhash_gen 的“下一符号起点”回退 | 通过 |
| S-2 | `rhash_gen --patch --xlist core` 生成 `.rhat` | `VRHT` v1，count=15；15 函数 / 3576 字节 / 283 重定位槽位 | 通过 |
| S-3 | `.vsec` 注入后三槽非零 | `VESC` v2；text/rdata/rhat 三槽均非零；`Test-VsecBaseline=true` | 通过 |
| S-4 | 签名在 `.vsec` 之后，签名不改写被哈希节 | 签名后 `Test-VsecBaseline=true`；`Get-AuthenticodeSignature=Valid`；签名者 `CN=Verthys, O=K1Super, C=CN` | 通过 |
| S-5 | 干净通过、篡改 KILL/拒绝 | 干净 `vsec_rc=0`、`rhat_mismatches=0`；内存改 `vty_repo_read` 后 `rhat_after_tamper=1`；文件改 `.text` 后进程以 917510 终止 | 通过 |
| S-6 | 自签名通过、patch 副本拒绝 | 干净 `WinVerifyTrust=0x00000000`；patch 副本 `0x80096010`（`TRUST_E_BAD_DIGEST`），退出 5 | 通过 |

复现命令：

```
pwsh -NoProfile -ExecutionPolicy Bypass -File verthys-tauri/verthys-worker/spike-static-link/run_spike.ps1 -BuildDir build_test -Config Release
ctest --test-dir build_test -C Release --output-on-failure
```

### 12.3 发现与处置

**严重（既有，已修复）：`.vsec` 配置态验签被静默跳过**

- 位置：`core/src/security/integrity/integrity.c` 的 `vsec_find_section`
- 现象：函数每次查找都直接从当前文件位置 `fread` DOS 头，未先 `fseek(f, 0, SEEK_SET)`。`iv_verify_file` 在同一 `FILE*` 上依次查找 `.vsec` → `.text` → `.rdata` → `.rhat`；第一次命中 `.vsec` 后文件位置停在节表，后续 `.text/.rdata` 查找必然失败，`ok=0`，`iv_verify_file` 按“基础设施异常不误报”返回 0。
- 触发条件：任何带有非零 `.vsec` 的构建进入 `integrity_verify_startup`。生产构建满足该条件。
- 影响：`.vsec` 基线从未真正参与运行时比对；改写 `.text` 的篡改不会触发 `EMERG_SIG_INTEGRITY_FAIL`。构建期 `Test-VsecBaseline`（PowerShell）只验证文件字节，无法发现运行期跳过，因此该缺陷可长期不被构建门禁发现。
- 证据：修复前 trace 为 `have_vsec=1 ... ok=0 t=0/0 r=0/0`；修复后干净文件 `ok=1 diff=0`，篡改文件 `ok=1 diff=255` 并 KILL。
- 反证条件：若 `vsec_find_section` 在每次调用前已复位文件位置，或调用方每次重新打开文件，则本条不成立；当前代码两者均不满足。
- 最小修法：`vsec_find_section` 入口增加 `fseek(f, 0, SEEK_SET)`；新增测试钩子 `integrity_test_find_sections` 与回归用例 `integrity_find_sections_after_first_match`，在同一 `FILE*` 上连续查找四节。

### 12.4 回归与未覆盖

| 项 | 结果 |
| --- | --- |
| Spike S-1 至 S-6 | PASS（证据见 12.2） |
| Core ctest（`build_test`） | 3/3 passed，379.36s；新增 `.vsec` 节查找回归已注册并通过 |
| `verthys_tests` 过滤 `integrity` | 3 passed，0 failed（含新增回归） |
| worker 全量 | 207 passed，1 ignored，42.74s |
| src-tauri 711 | 本轮 spike 未重跑；代码路径未改动。P1 全量阶段门禁必须重跑 |
| 生产 `build` DLL | 未重建，避免覆盖既有签名与 `.vsec` 基准。P1 阶段门禁必须重建、重新注入 `.vsec` 并执行 W-09/W-10/W-11 |
| 真实静态链接 worker | 未实施；本轮只验证链接与完整性机械链路 |

### 12.5 裁决

S-1 至 S-6 全部通过，P1 全量迁移可以启动。但 12.3 的 `.vsec` 缺陷是生产安全修复，必须作为 P1 的首个交付项：

1. 生产构建重新编译 `verthys.dll` / `verthys-worker.exe`，重新注入 `.vsec`，并对干净与篡改副本执行 W-09/W-10/W-11。
2. 任何全零 `.vsec` 或 `.rhat` 缺失的产物不得发布。
3. 该修复由本轮 spike 实现者参与，独立评审团复审时按第三方视角重新构造反例，不得直接沿用本记录结论。
4. 在修复进入生产前，既有已发布构建的 `.vsec` 运行期防护应视为未生效；发布负责人需评估是否需要撤回或重新发布。

### 12.6 生产配置复验（2026-12-06）

在 `build`（`VERTHYS_REQUIRE_CALLER_SIG=ON`、`VERTHYS_TEST_HOOKS=OFF`）重建 `verthys_core_static` 并重跑同一 spike：

| 检查 | 结果 |
| --- | --- |
| S-1 | 15/15 符号；`.pdata` 1034 条，14 个精确命中，1 个回退 |
| S-2 | `VRHT` v1，count=15 |
| S-3 | `VESC` v2，三槽非零 |
| S-4 | 签名后 `.vsec` 有效；签名者 `CN=Verthys, O=K1Super, C=CN` |
| S-5 | 干净 `vsec_rc=0`、`rhat_mismatches=0`；内存补丁失配=1；文件篡改以 917510 终止 |
| S-6 | 干净 `WinVerifyTrust=0`；patch 副本 `0x80096010` |

复验前后 `build/core/Release/verthys.dll`、`verthys-worker.exe`、`verthys.artifacts.json`、`worker.artifacts.json` 的 SHA-256 未变化；本次只新增静态库，不覆盖既有签名产物。证据：`build/spike-static-link/evidence.json`（生产配置），`evidence-build_test.json`（测试配置）。

生产 DLL/worker 的重建、`.vsec` 重注入、签名、配对记录刷新与 W-09/W-10/W-11 属于 P1-6/P1-7 的首个交付步骤。本轮不执行，避免留下“新 DLL + 旧 worker 绑定”的半迁移状态；P1 阶段门禁必须在发布前完成这一组验证。

### 12.7 独立复审结论（2026-12-06）

审查范围：12.1 列出的 spike 变更；P0 未提交的其它文件不在范围内。两项独立校验均确认以下证据成立。**无阻断项**；`vsec_find_section` 修复与静态链接机械链路通过，但仍有 2 项 P1 发布门禁/迁移设计缺口与 2 项一致性问题。

| 编号 | 级别 | 发现 | 证据 | 处置 |
| --- | --- | --- | --- | --- |
| R-1 | 严重（发布门禁缺口） | 配置态 `.vsec` 的运行期 clean/篡改校验没有进入 core ctest 或 CI。现有测试只覆盖未配置跳过、缓存和四节查找；GATE-09 只检查 `.vsec` 非零与 `.rhat` 存在 | `core/tests/security/test_integrity_verify.c:21-39`；`ci/gates/run_gates.ps1:346-366` | P1 必须把 spike S-5 的运行期 clean/tamper 测试接入 GATE-09 或 build_production；不得只依赖手工 spike |
| R-2 | 严重（迁移设计缺口） | `verthys_core_static` 复用 DLL 对象，包含 `DllMain`。静态 EXE 不调用 `DllMain`，`DisableThreadLibraryCalls` 与主动卸载路径的 `verthys_pepper_deinit` 不会执行；spike 未调用 `Verthys_Init/Deinit`，该差异未验证 | `core/CMakeLists.txt:445-464`；`core/src/api/lifecycle/dllmain.c:37-71` | P1 必须明确 EXE 生命周期：移除/替代 DLL 专用清理路径，W-03/W-14 覆盖静态 worker 的 Init/Deinit/unlock |
| R-3 | 一般 | 设计文档静态 CMake 契约包含 `VERTHYS_STATIC_BUILD=1`，但实现未定义该宏；全仓库代码未使用该宏，`VERTHYS_API` 本就恒为空。文档的 Rust 链接库清单与实际 DLL 链接面不一致（`ole32/shell32` vs `shlwapi/psapi/ncrypt/tbs`） | `docs/vault-boundary/02-worker-identity-and-core.md:157-174`；`core/CMakeLists.txt:445-464`；`core/include/verthys.h:46-57` | 更新 02 文档与实现对齐，或实现该宏并注明无行为差异 |
| R-4 | 建议 | spike 的 `build.rs` 硬编码 15 个 X 清单符号用于 `/INCLUDE`，与 `runtime_hash.h` 的 X-macro 重复；变更时会在 `rhash_gen` 处显式失败 | `verthys-tauri/verthys-worker/spike-static-link/build.rs:18-37`；`core/src/security/integrity/runtime_hash.h:88-103` | spike 可接受（失败显式）；P1 生产实现应移除 `/INCLUDE` 或从 X-macro 生成清单 |

复审裁决：spike 变更可进入 P1 前置基线；R-1/R-2 必须在 P1 阶段门禁前关闭，R-3 在 P1 文档同步时关闭，R-4 在 P1-5 静态链接实现中处理。不得以“spike 已通过”替代发布前运行期验证。

处置裁决（2026-12-06）：R-3 已修复——`02-worker-identity-and-core.md` 的 CMake 与 Rust 链接契约已与实现对齐，移除未使用的 `VERTHYS_STATIC_BUILD=1`，系统库清单与 `VERTHYS_CORE_LIB_DIR` 三库暂存契约同步。R-1/R-2/R-4 转为 P1 阶段门禁项，见 `08-implementation-acceptance.md` §3.4 的 P1-R1/P1-R2/P1-R4。spike 证据保留，P1 门禁通过前不得以 spike 结果替代发布前运行期验证。

### 12.8 P1-5 静态链接实施记录（2026-12-06）

#### 12.8.1 范围

| 变更 | 位置 | 说明 |
| --- | --- | --- |
| 编译期符号表 | `verthys-worker/src/runtime/worker/core_api.rs` | 73 个 `Verthys_*` 符号；缺失在链接期失败，无 `GetProcAddress` 回退 |
| 静态初始化 | `verthys-worker/src/runtime/worker/init.rs` | 取代 `dll.rs`：通知沙盒属性 → `Verthys_Init` → `GetContainerInfo` 版本预检 |
| 调用点收敛 | `runtime/worker/{storage,security,scan,rotate,records,modules,container,import,keyfile}.rs` | 73 处 `lib.get` 全部替换为 `self.api.*`；可选符号分支按静态链接语义简化 |
| 入口收敛 | `main_loop.rs`、`main.rs` | `run(sandbox_attrs)`；不再解析 DLL 路径（host 传参由 P1-9 收敛） |
| 链接配置 | `verthys-worker/build.rs`、`Cargo.toml` | 静态库 + flatccrt/libsodium + 系统库；`/LTCG`、`/INCREMENTAL:NO`、`/MAP:<target>/<profile>/verthys-worker.map`；`/INCLUDE` 由 `runtime_hash.h` X-macro 生成（R-4 关闭）；删除 `libloading` 与 build 依赖 `sha2` |
| 删除 | `runtime/worker/dll.rs`、`runtime/diagnostics.rs` | 动态加载与 `GetLastError` 诊断仅服务于 DLL 路径，随迁移删除 |

#### 12.8.2 发现（严重，已修复）：静态 EXE 启动期 TLS 目录覆盖

- 位置：`core/src/security/layer4_hook_defense/tls_callbacks.c`（原实现定义 `_tls_index` / `_tls_used`）
- 现象：worker 链接静态核心后，任何启动（含测试 harness `--list`）在 `std::rt::lang_start_internal` 以 `0xC0000005` 崩溃。反汇编为 `mov eax, [_tls_index]` → `gs:[58h]` → TLS 槽基址，随后读取 `[rax+0xA9890]` 越界。
- 根因：核心手工定义的 `_tls_used`（`StartAddressOfRawData` / `EndAddressOfRawData` = 0）覆盖了 Rust EXE 由 CRT 提供的 TLS 目录，使镜像 TLS 模板大小为 0；宿主 `#[thread_local]` 变量全部越界。DLL 形态不暴露该缺陷，因为 DLL 自身不使用编译器 TLS。
- 触发条件：该对象被静态链接进任何使用编译器 TLS 的宿主可执行文件。
- 修复：
  1. `_tls_index` / `_tls_used` 拆分至 `tls_directory.c`，仅链接进 `verthys_core` DLL 与直接链接对象库的测试宿主；`verthys_core_static` 不包含该目录覆盖。
  2. 静态库保留 `.CRT$XLB` 回调与显式 `.CRT$XLZ` 终止符（Rust CRT 不提供终止符，缺失时加载器会把后续 `.CRT$XPA` 数据当回调调用）。
  3. `tls_loader.c` 显式引用注册项 `p_tls_callback`：静态库按需链接时强制拉取回调对象；运行期空注册项直接按完整性信号失败。
- 回归：新增 `core_tls_marker_initialized` 测试，调用静态库 `tls_loader_init`，证明静态 EXE 启动时回调已执行、标记为 1。
- 反证条件：若核心对象不定义 `_tls_used`，或静态库不包含该对象，则本条不成立；当前修复后两者均满足。

#### 12.8.3 独立复审发现与处置（2026-12-06）

| 编号 | 级别 | 发现 | 证据 | 处置 |
| --- | --- | --- | --- | --- |
| RV-1 | 阻断（本次引入，已修复） | `tls_directory.c` 只链接进 DLL 后，直接链接对象库的测试宿主（`verthys_tests`、`vty_g0a_crash`、`vty_g0a2_crash`、`verthys_scd_acg_test`、`vty_probe`、`vty_mem_host`）失去 TLS 目录；`tls_loader_init` 按完整性信号 KILL，测试进程被终止 | `core/tests/CMakeLists.txt` 六处对象库链接；`tls_loader.c` 标记校验 | 新增 `verthys_tls_directory_obj` 对象库，链接进 DLL 与上述测试宿主；`verthys_core_static` 保持排除。ctest 3/3 通过 |
| RV-2 | 严重（既有，已修复） | Rust 侧容器探测结构仅 8B，C 端 `Verthys_GetContainerInfo` 每次执行 `memset(sizeof(VerthysContainerInfo))=112B`，越界写栈约 104B；新 `init.rs` 继续携带该写法 | `core/src/api/container/verthys_api_container_inspect.c:19`；`verthys-worker/src/runtime/ffi_types.rs` | 改为完整 `VerthysContainerInfoC` 并增加 x64 尺寸守卫（编译期断言 112B）；`cargo test` 208 passed |
| RV-3 | 一般（已修复） | x86 下终止符 `/INCLUDE:p_tls_callback_end` 缺少前导下划线装饰 | `tls_callbacks.c` | 增加 `_WIN64` 条件分支 |
| RV-4 | 一般（已修复） | X-macro 解析对行尾注释与缺少右括号不稳健；显式库目录的相对路径按进程 CWD 解析，与构建根语义不一致 | `verthys-worker/build.rs` | 解析拒绝非法条目、未终止清单 panic；显式目录统一按仓库根解析 |
| RV-5 | 严重（P1-6 门禁，非本轮缺陷） | `/MAP` 同样作用于 bin 的 test 单元，`cargo test --release` 会用 harness 符号覆盖 `verthys-worker.map` | 复审实测 map 含 `main_loop...tests...` 符号 | P1-6 必须在 bin 链接后立即运行 `rhash_gen`，并在打补丁前校验 map 含全部 X 符号且不含 harness 符号；已写入 08 的 P1-6 完成判据 |

复审裁决：阻断项 RV-1 与严重项 RV-2 已修复并回归；RV-3/RV-4 已修复；RV-5 转 P1-6 门禁。P1-5 可进入下一阶段。

#### 12.8.4 验证证据

| 项 | 结果 |
| --- | --- |
| `cargo check` | 通过 |
| `cargo test` | 208 passed / 1 ignored（含新增 TLS 标记用例） |
| release 空 pin | 构建失败（`build.rs` 拒绝缺 pin，符合 P1-2） |
| release 带 pin | 构建通过；启动在 parent-check 以 `0xE02` 退出（预期） |
| release map 关键符号 | 15/15 X 清单符号命中 |
| release 导入表 | 无 `verthys.dll` |
| 静态核心来源 | `build`（`VERTHYS_REQUIRE_CALLER_SIG=ON`、`VERTHYS_TEST_HOOKS=OFF`）Release |
| core ctest（`build_test`，重建 DLL 与测试宿主） | 3/3 passed，293.79s |

#### 12.8.5 未覆盖与后续门禁

- `Verthys_Init` 之后的真实宿主会话（unlock/scan/rotate/Deinit）未在本轮执行；P1-R2 必须用 host 全流程覆盖。
- DllMain 的 EXE 等价路径与 pepper 清理语义仍未完成（P1-R2 剩余部分）；TLS 加载标记链路已由 12.8.2 关闭。
- 本轮改动了 `tls_callbacks.c`、`tls_loader.c` 并新增 `tls_directory.c`，生产 DLL 尚未重建；P1-6/P1-8 必须重建 DLL、重新注入 `.vsec`、签名并刷新配对记录。
- `build_production.ps1` 尚未设置 `VERTHYS_CORE_LIB_DIR` 单一暂存目录；`worker.artifacts.json` 仍按 worker↔DLL 绑定；分别由 P1-6/P1-8 与 P1-10 收敛。

裁决：P1-5 静态链接实现完成，R-4 关闭；P1-R2 的 TLS 生命周期部分完成，pepper 清理与运行期全流程仍为 P1 门禁项。P1-5 变更在进入下一阶段前必须经过独立复审。

### 12.9 P1-R2 静态 EXE 生命周期（2026-12-06）

#### 12.9.1 实现

| 变更 | 位置 | 说明 |
| --- | --- | --- |
| 进程级清理单一实现 | `core/src/api/lifecycle/process_shutdown.{c,h}` | `verthys_process_shutdown()` = TLS 状态收尾 + 胡椒内存清零；DLL 卸载与静态 EXE 显式关闭共用 |
| DLL 路径收敛 | `core/src/api/lifecycle/dllmain.c` | `DLL_PROCESS_DETACH(lpvReserved==NULL)` 改为调用同一清理函数，删除重复调用 |
| 静态 EXE 接线 | `verthys-worker/src/runtime/worker.rs`、`init.rs`、`core_api.rs` | `Worker::Drop` 在 `Lock → Deinit` 后调用内部符号 `verthys_process_shutdown`；该符号不进入 `.def` 导出面 |
| 回归用例 | `core/tests/security/test_pepper_lifecycle.c` | Init → Deinit 后胡椒仍可用（进程级语义）；显式 shutdown 后 `verthys_pepper_get()==NULL` 且来源为 NONE；用例结束恢复进入前状态 |

#### 12.9.2 验证

| 项 | 结果 |
| --- | --- |
| `verthys_tests.exe pepper_process_shutdown_clears_material` | 1 passed，0 failed |
| core ctest（`build_test`，重建测试宿主） | 3/3 passed，291.53s |
| worker `cargo test` | 208 passed / 1 ignored |

#### 12.9.3 未覆盖

- W-03/W-14 的 host 全流程（真实 `Verthys.exe` 启动 worker、unlock/Deinit）未执行；需 P1-9 参数收敛与 P1-8 打包后由 host E2E 覆盖。
- 静态库中的 `DllMain` 对象未被引用，不参与 EXE 生命周期；其存在性由 P1-R2 复审确认，无启动副作用。

#### 12.9.4 独立复审（2026-12-06）

裁决：可合并（附建议），无阻断/严重项。

| 编号 | 级别 | 发现 | 处置 |
| --- | --- | --- | --- |
| RA-1 | 一般 | 清理用例只断言 `get()==NULL` 与来源 NONE；若清零实现被回退、只改状态标志，用例仍通过 | 保存清理前静态缓冲地址，shutdown 后逐字节断言为 0；恢复副本用易失循环清零 |
| RA-2 | 一般（既有注释） | `verthys_pepper.h` 称“进程退出/Deinit 时清零”，与“Deinit 不清理”的实际语义冲突 | 注释改为仅 DLL detach / `verthys_process_shutdown` 清零 |
| RA-3 | 建议 | Drop 注释未提及进程级清理 | worker.rs/main_loop.rs 注释同步 |

### 12.10 P1-6 worker `.vsec/.rhat` 重建（2026-12-06）

#### 12.10.1 实现

| 项 | 位置 | 说明 |
| --- | --- | --- |
| 静态库暂存 | `build_production.ps1` 阶段 2 | `verthys_core_static.lib` + `flatccrt.lib` + `libsodium.lib` 统一暂存到 `build/worker-libs`，设置 `VERTHYS_CORE_LIB_DIR` |
| map 门禁 | 同上 | 校验 15 个 X 符号全部命中、map 不含 `libtest`（防止 `cargo test --release` 覆盖）；符号清单从 `runtime_hash.h` 派生 |
| `.rhat` 补丁 | 同上 | `rhash_gen --patch worker.exe --map worker.map --xlist core`，失败即构建失败 |
| `.vsec` 注入 | 同上 + `scripts/lib/vsec.ps1` | `.rhat` 之后注入；注入后自校验 |
| 签名顺序 | 同上 | 链接 → `.rhat` → `.vsec` → Authenticode → `.vsec` 复核；签名后失配即构建失败 |
| `-SkipWorker` | 同上 | 复用前校验 DLL/worker 绑定哈希、`.vsec` 基准与 `.rhat` 结构；签名与 `-SkipWorker` 互斥（构建脚本拒绝） |
| 最终交付复核 | `build_production.ps1` 阶段 5 | 对打包路径上的 worker 再次执行 `.vsec` 基准校验 |
| GATE-09 硬化 | `ci/gates/run_gates.ps1` | 优先检查打包产物；`.vsec` 使用与构建期相同的 HMAC 实现；`.rhat` 校验 magic/version/count（count 从 X-macro 派生）与条目边界 |

#### 12.10.2 证据（本地 profile，`-SkipCore -SkipService -SkipTauri`）

| 项 | 结果 |
| --- | --- |
| worker map | 15/15 X 符号；无 `libtest` |
| `.rhat` | `VRHT` v1，count=15；15 函数 / 9373 字节 / 2854 重定位槽位 |
| `.vsec` | 128 字节基准非零（101 个非零字节）；`Test-VsecBaseline=True` |
| 签名顺序 | worker 签名后 `Test-VsecBaseline=True` |
| 篡改副本 | 翻转 `.text` 一字节后 `Test-VsecBaseline=False`（拒绝） |
| GATE-09 | PASS：`.vsec` 基准有效，`.rhat` 覆盖 15 个 X 符号 |
| 产线阶段 | 阶段 2/3/5 全部通过；`build_production.ps1` 退出码 0 |

#### 12.10.3 未覆盖与遗留

- W-11 的运行期 KILL 未执行：手工启动 release worker 会在 parent-check 以 `0xE02` 先退出，无法观测 `integrity_verify_startup`；需 P1-9 后的 host E2E（或签名宿主靶场）验证。
- GATE-02 仍 FAIL（worker 导入/打包资源仍引用 `verthys.dll`），属 P1-7/P1-9 范围；GATE-03 属 P4。
- 本地 profile 未启用 production 更新端点；生产证书/时间戳签名链路需在发布构建中复跑。

#### 12.10.4 独立复审与加固（2026-12-06）

裁决：通过（附建议），无阻断/严重项。以下可验证缺口已在本轮修复：

| 编号 | 级别 | 发现 | 处置 |
| --- | --- | --- | --- |
| RB-1 | 一般 | map 只校验 X 符号存在，未绑定当前 exe；`cargo test --release` 覆盖或旧 map 可能被误用 | 校验 map 头 `Timestamp` 等于 PE `TimeDateStamp`，不一致即构建失败 |
| RB-2 | 一般 | `Find-BuiltArtifact` 递归搜索可能选中 `worker-libs` 暂存或 Debug 库 | 排除 `worker-libs`；三库禁止 Debug；Release/非 Release 配置必须一致 |
| RB-3 | 一般 | `-SkipWorker` 只校验 `.vsec`，未校验 `.rhat` 结构 | 新增 `Test-WorkerRhat`（节边界、magic/version/count、条目与 x_index 唯一性），构建与复用路径共用 |
| RB-4 | 一般 | GATE-09 的 `.rhat` 边界按文件长度而非节 RawSize；未校验 x_index | 按 RawSize 截断；x_index 必须唯一且 `< count` |
| RB-5 | 一般（文档） | 文档称 GATE-09 校验签名顺序/Authenticode，实际由 `build_production.ps1` 固定；签名与 `-SkipWorker` 互斥 | 07/09 表述已改为“GATE-09 校验最终字节有效性，签名顺序由构建脚本保证” |

加固后复跑：`build_production.ps1`（本地 profile）阶段 2/3/5 全通过；`.rhat` VRHT v1 count=15；签名后 `.vsec` 仍有效；GATE-09 PASS；core ctest 3/3 passed（308.47s）；worker cargo test 208 passed / 1 ignored。

### 12.11 P1-9 worker_init 参数收敛（2026-12-06）

#### 12.11.1 实现

| 变更 | 位置 | 说明 |
| --- | --- | --- |
| 命令签名 | `src-tauri/src/controller/vault/worker_controller.rs` | `worker_init(app, state)` 移除 `_dll_path`；删除 DLL 解析、存在性与 SHA-256 完整性预检 |
| 预检收敛 | 同上；`infrastructure/fs/path_resolver/{pe,deps}.rs` | 只校验 worker：x86_64 架构 + 导入依赖（VC++ 运行库/系统 DLL）；`check_dll_dependencies` 合并为 worker 依赖检查的一部分 |
| 进程启动 | `worker/session/lifecycle.rs`、`worker/platform.rs` | `WorkerSession::spawn(worker_exe)` 不再附加 DLL 路径；Release 安装目录归属校验只针对 worker |
| 预检缓存 | `state/worker_lifecycle.rs` | `SetupCache` 删除 `dll_path` / `integrity_verified`，仅保留 worker 路径与依赖结论 |
| 前端 IPC | `src/lib/ipc/worker.ts` | `workerInit()` 无参数；`preloadWorker` 同步；注释移除 DLL 描述 |
| 调用点/测试 | `e2e_rotate.rs`、`worker/e2e_measure/*`、`worker/session/tests.rs` | 移除 `String::new()` 第三参数与 `VERTHYS_WORKER_E2E_DLL` / `VERTHYS_A18_DLL` 依赖 |
| 脚本/文档 | `tests/attack/a18-suspend.ps1`、`scripts/dev/dev_runtime.ps1`、`docs/BUILD.md` | 删除 DLL 环境变量；构建文档改为静态链接 + map/`.rhat`/`.vsec`/签名顺序 |

保留项：更新器健康检查仍使用 `resolve_dll_path` / `verify_dll_integrity` 校验已安装 DLL；该路径的最终去留由 P1-7（移除 DLL 交付）收敛。

#### 12.11.2 验证

| 项 | 结果 |
| --- | --- |
| `cargo check`（src-tauri） | 通过 |
| `cargo check --tests`（src-tauri） | 通过（含 e2e_measure/session 测试模块） |
| `cargo test --lib`（src-tauri） | 710 passed / 2 ignored |
| P1-9 定向用例 | path_resolver 11、worker_init_error 2、setup_cache 1、spawn runtime 1 全通过 |
| 前端 `npx vue-tsc --noEmit` | 通过 |
| 前端 `npm test` | 106 files / 1073 tests passed |
| 真实 worker E2E（无 DLL 参数） | `worker_native_staged_smoke_e2e`：debug worker 以无参数 spawn，完成 `v4_create` → 暂存导入（4.2MB，2 chunks），1.1s；证明宿主不再需要 DLL 路径且 IPC/容器链路可用 |

#### 12.11.3 未覆盖

- W-03/W-14 的真实 host 启动 + unlock E2E 未执行；需在 P1-8 完成安装包/宿主构建后运行。
- `scripts/dev/dev_runtime.ps1` 的 release dev worker 静态库来源（`build_dev` 尚未产出 `verthys_core_static.lib`）未收敛，属 P1-7/开发链路改造。
- GATE-02 仍 FAIL（打包资源仍含 `verthys.dll`），由 P1-7 删除交付物。
- `.github/workflows/{rust-frontend,release-materials,core}.yml` 仍设置 `VERTHYS_DLL_PATH` 且未注入 `VERTHYS_CORE_LIB_DIR` / `VERTHYS_PUBLISHER_SHA256`；release worker 在 CI 会因缺 pin/静态库失败。属 P1-8 CI 门禁改造，本轮未改，禁止把 CI 绿灯当作 P1-9 证据。

#### 12.11.4 独立复审与加固（2026-12-06）

裁决：通过 / 可合并（附建议），无阻断或严重项。已修复：

| 编号 | 级别 | 发现 | 处置 |
| --- | --- | --- | --- |
| R9-1 | 一般 | `tests/e2e/worker-smoke.ps1` 仍把 DLL 作为 worker 位置参数并强制 DLL 存在，P1-7 删除 DLL 后门禁必失败 | 删除 `-Dll` 参数、存在性断言与 `ArgumentList` 项 |
| R9-2 | 一般 | `tests/attack/a18-suspend.ps1` 的 OutJson 残留 `dll = $Dll`（参数已删除，输出 null） | 删除该字段 |
| R9-3 | 一般（文档） | BUILD.md 阶段 3 仍称 worker 编译期绑定 DLL 哈希；CONFIGURATION.md 仍称阶段 2 使用 `VERTHYS_DLL_PATH` | 更新为静态链接 + map/`.rhat`/`.vsec`/签名顺序；worker/核心配对由 P1-10 收敛 |
| R9-4 | 建议 | `DllNotFound`/`IntegrityFailed` 命名与注释仍残留 DLL 语义；setup 预检被描述为启动时执行 | 注释标注历史命名/更新器专用；预检描述改为首次 `worker_init` 惰性执行 |

未修复（已记录为后续门禁）：CI workflows 的静态库/pin 注入（P1-8）、`build_dev` 静态库产物（P1-7）、更新器 DLL 校验去留（P1-7）。

### 12.12 P1-7 删除 DLL 交付（2026-12-06）

#### 12.12.1 实现

| 变更 | 位置 | 说明 |
| --- | --- | --- |
| Tauri 资源 | `src-tauri/tauri.conf.json` | `bundle.resources` 删除 `verthys.dll`；仅保留服务载荷 |
| staging 单一生产者 | `scripts/build/stage_bundle_assets.ps1` | 只部署 worker；删除历史遗留的 `src-tauri/verthys.dll` 与 Tauri target DLL 副本 |
| 打包清单 | `scripts/lib/artifacts.ps1` | schema 2（worker-only）：channel/version/producer/worker hash；删除 DLL、契约与 worker↔DLL 配对字段 |
| Rust 构建门禁 | `src-tauri/build.rs` | 删除 `VERTHYS_DEV_DLL_PATH`、`dll_hash.rs`、DLL 契约读取与 DLL/契约校验；只校验 worker 哈希、通道与 `VERSION` |
| 更新器健康检查 | `src-tauri/src/updater/apply/health.rs` | 删除 `dll_integrity` 项；保留 worker 就绪与 ABI 检查 |
| 路径/诊断 | `path_resolver`、`DiagInfo` | 删除 `resolve_dll_path` / `verify_dll_integrity` / `get_dll_hash_prefix` / `dll_hash` 模块；`DiagInfo` 删除 `dll_exists`/`dll_hash` |
| 产线 | `build_production.ps1` | 阶段 3 只部署 worker；阶段 5 删除 DLL 打包副本校验与清单 DLL 字段；允许签名构建复用 `-SkipWorker`（worker 已不绑定 DLL 摘要） |
| 开发链路 | `dev_runtime.ps1`、`dev_app_launcher.ps1`、`build_dev.ps1` | worker 构建改用 build_dev 静态库并设置 pin；dev stage 只同步 worker；启动器不再要求 dev DLL |
| `-SkipWorker` | `build_production.ps1` | 复用前校验 worker 哈希、`.vsec`、`.rhat` 与签名（签名启用时） |

#### 12.12.2 验证

| 项 | 结果 |
| --- | --- |
| `cargo check` / `cargo check --tests`（src-tauri） | 通过 |
| `cargo test --lib`（src-tauri） | 709 passed / 2 ignored |
| 前端 `npx vue-tsc --noEmit` / `npm test` | 通过；106 files / 1073 tests |
| 产线（`-SkipCore -SkipWorker -SkipService -SkipTauri`） | 阶段 1.1/1.2/2/3/5 通过；`bundle-assets.json` schema 2；worker-only 清单校验通过 |
| GATE-02 | PASS：worker 无 `verthys.dll` 导入 |
| GATE-07 | PASS：发布包不含 DLL/PDB/测试二进制 |
| GATE-09 | PASS：worker `.vsec` 有效，`.rhat` 覆盖 15 个 X 符号 |
| 交付路径 | `src-tauri/verthys.dll`、`binaries/verthys.dll`、`target/{debug,release}/verthys.dll` 均不存在 |

#### 12.12.3 未覆盖

- 完整 Tauri/NSIS 安装包构建与安装后运行未执行（P1-8）；当前验证使用 `-SkipTauri`。
- GitHub Actions 真实执行未验证（临时证书、三库路径、`GITHUB_ENV` 传递）；本地等价链路已验证（§12.12.4）。
- `worker.artifacts.json` 已由 P1-10 收敛为 worker/core 静态库配对（§12.13）。
- `build_dev.ps1` 的完整 dev 启动链路未实跑；dev core 静态库暂存已改为 `build_dev` 三库。

#### 12.12.4 复审与修复（2026-12-06 第二轮/第三轮）

**第二轮独立复审**（交付链路、运行时与门禁，两个只读 Agent）：

- 交付链路裁决「拒绝合并」：2 阻断 + 1 高风险待决。
  - CI 的 worker 测试/clippy step 未继承 `VERTHYS_CORE_LIB_DIR`，dev/test profile 的 `build.rs` 在干净 runner 必 panic。
  - `local-script-smoke` 以无证书 local profile 重建 release worker，`build.rs` 因缺 `VERTHYS_PUBLISHER_SHA256` 必 panic。
  - CI 临时自签证书未入信任库，`Assert-VerthysAuthenticodeSignature` 要求 `Status=Valid`；本地已复现 `UnknownError`（不受信任根）。
- 运行时与门禁裁决「修改后复审」：1 严重 + 2 一般。
  - GATE-09 的 `Get-WorkerBinary` 会回退到开发/测试 worker，可能校验非交付字节。
  - GATE-07 的 PDB 检查因枚举仅含 `.exe/.dll` 成为死代码。
  - dev worker 新鲜度未校验 stamp schema。

**修复**：

| 发现 | 修复 |
| --- | --- |
| CI worker 测试/clippy 缺静态库 | `Stage-VerthysCiWorkerLibs` 将 `VERTHYS_CORE_LIB_DIR` 写入 `$GITHUB_ENV`（UTF-8、`\n` 行尾），后续 step 继承 |
| local 无证书 release worker | worker `build.rs` 增加显式 `VERTHYS_ALLOW_UNSIGNED_RELEASE=1` 放行；`build_production.ps1` 仅在 local 未启用签名时设置并在 release 构建后清除；production 仍 fail-fast |
| CI 自签证书不受信 | `Initialize-VerthysCiSigning` 用 certutil 写入 `CurrentUser Root`；`Remove-VerthysCiSigning` 删除 Root/My/PFX/env；三个 workflow 以 try/finally 清理；初始化中途失败由 catch 就地回收 |
| GATE-09 校验错对象 | `Get-WorkerBinary` 只接受 `src-tauri/binaries` 的 staged worker；缺失即 FAIL；新增与 `bundle-assets.json` 的 `worker.sha256` 一致性校验 |
| CI 完整性链与生产不对称 | `Complete-VerthysCiWorker` 新增 map Timestamp↔PE TimeDateStamp、X 清单符号齐全、`.rhat` magic/version/count/entries 校验；签名后调用 `Assert-VerthysCiWorkerVsec` 复核 `.vsec` |
| 三库配置混用 | CI 暂存优先 Release，仅 Debug 命中即失败 |
| dev stamp schema | `Test-VerthysDevWorkerUpToDate` 增加 `schema == 2` |
| GATE-07 PDB 死代码 | 在 `src-tauri/binaries` 与 `src-tauri/target/release/bundle` 检查 PDB；GATE-07 用 List 构建失败集合 |
| GATE-05/12 PS5.1 差异 | 门禁文本读取统一 `-Encoding UTF8`，PS5.1 与 PS7 结果一致 |
| 新阻断：stage 脚本 PS5.1 解析失败 | `stage_bundle_assets.ps1`（及 `dev_runtime.ps1`、`a18-suspend.ps1`、`product.ps1`）改为 UTF-8 with BOM；PS5.1/PS7 `Parser::ParseFile` 均 0 错误 |
| 健康检查文案/残留 DLL 描述 | `abi_negotiation` 改为「worker 会话存活且已完成就绪握手」；相关 Rust/前端注释改为静态核心/worker |

**第三轮聚焦复审**：原阻断已修复，裁决「可合并（附建议）」；两项一般项（初始化失败清理窗口、`defense.rs` 导入时序注释）与错误码示例已按建议修正。

**最终验证证据**：

| 项 | 结果 |
| --- | --- |
| src-tauri `cargo check --tests` / `cargo test --lib` | 通过；709 passed / 2 ignored |
| worker `cargo test`（`VERTHYS_CORE_LIB_DIR=build/worker-libs`） | 208 passed / 1 ignored |
| 前端 `vue-tsc --noEmit` / `npm test` | 通过；106 files / 1073 tests |
| 产线 local 重建 worker（无 `-SkipWorker`） | 成功；`.rhat` 15 符号、`.vsec` 注入、签名与复核通过；staging + schema 2 清单通过 |
| 产线 skip（`-SkipCore -SkipWorker -SkipService -SkipTauri`） | 成功；manifest 与 worker 哈希一致 |
| GATE PS7 / PS5.1 | 均 PASS=10 FAIL=1（GATE-03 属 P4）SKIP=1（GATE-06 未设 pin） |
| CI helper 本地全链路 | 三库暂存 3 个；map/X 清单/`.rhat`/`.vsec` 校验通过；临时证书签名后 `Status=Valid`，Root/My 清理后无残留 |
| release worker 无 pin 行为 | 未设 allow 时 build.rs panic；`VERTHYS_ALLOW_UNSIGNED_RELEASE=1` 时通过 |
| 交付面 | `src-tauri/verthys.dll`、`binaries/verthys.dll`、`target/{debug,release}/verthys.dll` 均不存在 |

**遗留（不阻断 P1-7，已分配后续阶段）**：

- 完整 Tauri/NSIS 构建、安装后运行与 CI 真实执行未验证（P1-8）。
- GitHub Actions 实跑（临时证书、三库路径、`GITHUB_ENV`）未执行；本地等价链路已验证。
- `worker.artifacts.json` 已由 P1-10 收敛为 worker/core 静态库配对（§12.13）；`ErrorCode::DllNotFound` 命名保留（P1-10 后续命名清理）。
- 更新器健康检查 `check_worker` 的内层 3s 等待与外层 30s 超时不一致（既有，不属 P1-7；交 P1-8 评估）。
- `tests/gate.ps1` 的 release worker 构建未注入静态库/pin（既有，人工门禁，不在 P1-7 CI 链路）。
- PS5.1 下部分未改动的测试脚本仍无 BOM（既有，不在本次范围）。

**裁决**：P1-7 在声明的覆盖范围内「可合并（附建议）」；P1 阶段发布门禁仍以 P1-8 的完整构建与 CI 实跑为最终条件。

### 12.13 P1-10 worker/core 静态库配对（2026-12-07）

#### 12.13.1 实现

| 变更 | 位置 | 说明 |
| --- | --- | --- |
| 绑定记录 schema 2 | `build_production.ps1` | `build/core/worker.artifacts.json` 记录 `core_static_sha256`、`flatccrt_sha256`、`libsodium_sha256`、`worker_sha256`、`rhash_symbols`、`built_at`；删除 `dll_sha256` |
| 统一库解析 | `Get-CurrentWorkerCoreLibs` | worker 构建与 `-SkipWorker` 共用同一函数解析当前 Release 三库并校验同配置；以 `build/core/verthys.artifacts.json` 的 `config` 为权威来源，覆盖 Ninja 单配置 Debug 无法靠路径段识别的情况 |
| 构建期校验 | 阶段 2 | 三库暂存后逐库复算 SHA-256，与源库一致才允许继续构建；链接完成后再次复核暂存库，防止复制校验后、链接期间被改写；清除 `VERTHYS_THIRD_PARTY_LIB_DIR`，防止 build.rs 从暂存目录之外链接第三方库 |
| 复用校验 | 阶段 2 `-SkipWorker` | schema 必须为 2 且六个字段齐全；当前源库哈希、`build/worker-libs` 暂存副本哈希必须与记录一致；`rhash_symbols` 必须等于当前 X 清单；worker 哈希、`.vsec`、`.rhat`、签名仍按原流程校验 |
| 字段完整性 | `Assert-VerthysStampSha256` | 三库与 worker 哈希必须是完整 64 位小写十六进制；短/空字段给出「记录缺失或损坏」而不是 Substring 异常 |
| 失败提示 | 同上 | 任一库/暂存副本/worker 字节变化、旧 schema、缺字段或配置非 Release 均要求去掉 `-SkipWorker` 重建 |

#### 12.13.2 验证

| 项 | 结果 |
| --- | --- |
| 记录生成 | local 产线重建成功；stamp schema 2，三库与 worker 哈希齐全，`rhash_symbols=15` |
| 正常复用 | `-SkipWorker` 连续通过 |
| 源库变化 | 篡改 stamp `core_static_sha256` → 拒绝：`worker 绑定的静态库已变化: verthys_core_static.lib` |
| 暂存副本变化 | 篡改 `build/worker-libs/verthys_core_static.lib` → 拒绝：`静态库暂存副本与绑定记录不一致` |
| 旧 schema | stamp `schema=1` → 拒绝：`worker 绑定记录 schema=1 不支持（需要 2）` |
| worker 变化 | 向 worker 追加字节 → 拒绝：`worker 产物已被改动` |
| 第三方目录污染 | 构建时设置 `VERTHYS_THIRD_PARTY_LIB_DIR` 指向空目录 → 脚本清除后构建成功 |
| 短/空哈希 | stamp `worker_sha256=abc` → 拒绝：`字段 worker_sha256 缺失或损坏` |
| 大小写不符 | stamp 哈希改为大写 → 拒绝：`字段 core_static_sha256 缺失或损坏` |
| 缺诊断字段 | 删除 `rhash_symbols` / `built_at` → 分别拒绝并提示重建 |
| 配置非 Release | 将核心契约 `config` 改为 `Debug` → 拒绝：`核心产物配置不是 Release` |
| 恢复后 | 还原 stamp、暂存库、worker 与契约 → `-SkipWorker` 再次通过 |
| 门禁 | PS7 与 PS5.1 均 PASS=10 FAIL=1（GATE-03 属 P4）SKIP=1（GATE-06 未设 pin） |

#### 12.13.3 未覆盖

- 真实 core 重建导致源库变化的场景用 stamp/暂存篡改模拟同一哈希差异路径，未执行一次完整 core 重建后验证 `-SkipWorker` 拒绝；下次 core 重建时应按同一逻辑生效。
- `Find-BuiltArtifact` 多命中时仍取首个 Release；当前布局每库仅一份源产物，未加唯一性断言，作为构建卫生项保留。
- 完整安装包、CI 实跑与 host E2E 仍归 P1-8。

#### 12.13.4 复审与修复（2026-12-07）

独立复审裁决「修改后复审」：无阻断，1 严重 + 4 一般。已全部处置：

| 发现 | 级别 | 修复 |
| --- | --- | --- |
| `VERTHYS_THIRD_PARTY_LIB_DIR` 未被清除，worker 可能链接暂存目录之外的第三方库而记录仍指向暂存副本 | 严重 | `build_production.ps1`、`ci_signing.ps1`、`dev_runtime.ps1` 在设置 `VERTHYS_CORE_LIB_DIR` 后清除该变量；污染空目录构建实测通过 |
| Ninja 单配置 Debug 无法通过路径段识别 | 一般 | `Get-CurrentWorkerCoreLibs` 读取核心产物契约 `config`，非 `Release` 直接拒绝；契约 Debug 实测拒绝 |
| 短/空哈希在拼接诊断信息时 Substring 越界 | 一般 | 新增 `Assert-VerthysStampSha256`，要求完整 64 位小写十六进制；短哈希实测给出明确错误 |
| `rhash_symbols`/`built_at` 未校验，与「字段齐全」文档不一致 | 一般 | `-SkipWorker` 强制校验 `rhash_symbols == 当前 X 清单条数` 与 `built_at` 非空 |
| `BUILD.md` 参数表仍写「仅校验 worker 存在」 | 一般 | 更新 `-SkipCore`/`-SkipWorker` 行为描述 |
| 建议：复制校验与链接之间仍有 TOCTOU 窗口 | 建议 | 链接完成后、写绑定记录前再次复核三库暂存副本哈希 |

复审未覆盖：真实 core 重建、完整 CI/安装包与 host E2E；建议项（多命中唯一性断言）保留为构建卫生项。

二次聚焦复审裁决「可合并（附建议）」：原严重项与 4 个一般项确认修复，无新增阻断/严重。两条建议已处置——哈希字段改为严格小写校验（`-cnotmatch`），`BUILD.md` 阶段 2 示例补充清除 `VERTHYS_THIRD_PARTY_LIB_DIR`；同时修复 `-SkipService` 同类短哈希诊断越界。

### 12.14 P1-8 完整构建、安装与 host E2E（2026-12-07）

#### 12.14.1 实现与修复

| 项 | 说明 |
| --- | --- |
| 版本 | 根 `VERSION` 采用 5.1.5；`ci/sync_version.ps1` 同步两个 `Cargo.toml`、`package.json`、`package-lock.json`、`src/app/config.ts`；`Cargo.lock` 与 `dep-versions.txt` 随之刷新 |
| 旧 DLL 升级清理 | `installer-hooks.nsh` POSTINSTALL 删除 `$INSTDIR\verthys.dll` 与 `$INSTDIR\binaries\verthys.dll`，使用 `/REBOOTOK`，仍存在时记录警告不阻断升级。实测 5.1.3→5.1.5 覆盖升级后安装目录 DLL 归零 |
| 版本漂移门禁 | `build_production.ps1` 收尾签名与阶段 5 均以启动快照 `$buildVersion` 为准，live `VERSION` 不一致即失败；修复构建期间 VERSION 被改写导致安装包名错配 |
| 供应链 | `url` 2.5.8→2.5.9（RUSTSEC-2026-0592）；npm `ws`→8.23.1（高危 DoS）；`deny.toml` 保留 chrono ignore（unmaintained、无补丁、已用于 updater/log/audit，迁移 time/jiff 前保留）并记录 cookie ignore（RUSTSEC-2026-0594 仅 Unix fork，项目仅 Windows） |
| CI lint 债务 | `clippy -D warnings` 暴露 31 处既有 lint：按最小机械修复（去除多余借用、Result 传播简化、`contains`/`is_multiple_of`/`values_mut`、测试模块移位、类型别名、`trim_end_matches` 字符数组等）；两处 Tauri/进度函数因参数即契约保留定向 `allow(too_many_arguments)` |
| 测试缺陷 | `pepper_process_shutdown_clears_material` 成功路径缺少 `return 0;`，C 函数落空返回未定义值，导致确定性/偶发 FAIL；补显式返回后通过 |
| 服务端静态 worker 认证 | `security-service/src/client_auth.c` 的 `vty_auth_check_module` 原先强制要求客户端加载 `verthys.dll`；静态 worker 无该模块，创建/解锁被服务以 `module-auth` 拒绝（事件 3002）。改为：存在 `verthys.dll` 时仍校验该模块；不存在时回退校验主镜像发布者签名（客户端映像认证已先执行） |

#### 12.14.2 验证

| 项 | 结果 |
| --- | --- |
| 全量构建 | `build_production.ps1 -Profile local -AllowLocal` 成功：核心 Release + 调用方认证门禁 + worker release/debug + P2 服务 + Tauri/NSIS + 更新物料；锁文件门禁通过 |
| 安装包 | `Verthys_5.1.5_x64-setup.exe`，Authenticode `Valid`，文件版本与产品版本均为该次构建的 5.1.5；最终安装包 SHA256=`cc054ad94e5aa8a5f437bf2291b4cac1d048cee4b57268157f4ca9b5bffadd79` |
| 覆盖升级 | 5.1.3→5.1.5 成功；安装目录递归 `verthys.dll` 计数 0；worker 哈希与 staged 一致；app 签名 `Valid`；服务 5.1.5 `Running`；根 CA 存在 |
| 安装完整性 | 安装副本 `Test-VsecBaseline=True`；service-payload exe/根 CA 与构建产物哈希一致 |
| W-03/W-14 | 安装版通过合法 updater 健康标记触发真实 `worker_init`：`子进程启动成功且就绪检测通过`、`worker 子进程已启动: PID=`、`核心版本预检通过 api=0019 fmt=4`、`核心为静态链接，无运行时模块加载` |
| W-14 功能解锁 | 用 `e2e_rotate` 特性宿主（真实 AppHandle/AppState/控制器/安装版静态 worker/已安装 5.1.5 服务）执行完整链路：`worker_init → create → add_record → lock → unlock_recovery → rotate_run_commit → cleanup → rotate_keyfile_attach`，三次连续 `PASS`（11285ms / 11820ms / 12374ms）；服务端 `module-auth` 修复后创建/解锁不再被拒，运行期间无 3002 拒绝。证据：`build/w14-host-e2e.json`、`build/w14-host-e2e-run1.txt`、`build/w14-host-e2e-run2.txt` |
| 服务端单测 | `build_security_service_test -Profile local -TestHooks -RunTests -NoSign`：1/1 passed（含 `test_client_auth` 负向用例；fail-closed 修改后重跑） |
| 服务认证一致性 | 安装服务 SHA256=`2ca3ecd0…df321d` 与构建产物一致；`vty_auth_check_module` 无 DLL 回退主镜像签名、动态 DLL 路径不可读 fail-closed |
| W-11 | 复制安装 exe+worker 到临时目录并翻转 `.text` 字节：`self-signature failed: TRUST_FAILED`，`code=Some(3591)`（0xE07），无 ready，worker 不存活；`resolve_worker` 命中临时副本；恢复后再次 ready。证据：`build/p18-host-e2e-final.json` |
| Rust | src-tauri 709 passed/2 ignored、`clippy -D warnings` 通过；worker 208 passed/1 ignored、`clippy -D warnings` 通过 |
| 前端 | vue-tsc 通过；106 files / 1073 tests 通过；`npm audit --audit-level=high` 通过（剩余 3 moderate 来自 vue-tsc→minimatch，低于阻断阈值） |
| Core | Debug 全量测试目标构建后 `ctest` 3/3 通过（`verthys_tests` 535s、`verthys_scd_acg`、`verthys_scd_dll_acg`） |
| 门禁 | PS7 与 PS5.1 均 PASS=10 FAIL=1（GATE-03 属 P4）SKIP=1（GATE-06 未设 pin） |
| CI 静态等价 | 5 个 workflow YAML 用 PyYAML 解析通过；发布脚本 `node --check` 通过；vendor hash、updater boundary、version check、cargo-deny 两 crate 通过；SBOM 未单独重跑 |

#### 12.14.3 未覆盖与限制

- **W-14 性能未设正式预算**：功能解锁链已通过（11.3s/11.8s/12.4s，含创建、写记录、锁库、恢复码解锁、多次轮换与读回）；未运行独立性能基准套件，也未对每一步设性能阈值。三次运行的 result 归档：`build/w14-host-e2e-run1.txt`、`build/w14-host-e2e-run2.txt`、`build/w14-host-e2e.json`。
- **W-14 内核防护未 armed**：日志显示 `[kernel-guard] 宿主预 ARM 未生效（preferred）: 安全服务拒绝内核命令（状态 5/UNAVAILABLE）`；功能链在非 armed 状态通过，armed 路径未覆盖。服务启动/重装后出现的 3001/3003 与 machine-state 初始化/单测负向用例对应，不是 W-14 拒绝；W-14 运行期间无 3002 `module-auth` 拒绝。
- **W-14 UI 主路径未点击级 E2E**：功能链由 `e2e_rotate` 特性宿主驱动真实控制器与服务，安装版生产二进制不含该特性分支；安装版本身已由 W-03 启动/就绪证据覆盖。
- **真实 GitHub Actions 未运行**：本机无 `gh`/`act`/`actionlint`，用户选择「本地等价 + 静态校验」；workflow 仅在本地按步骤等价执行，未触发远端 runner。
- **卸载 E2E 未执行**：用户选择覆盖升级并保留安装；卸载器服务/CA/ProgramData 清理沿用既有 P2 覆盖，不在本轮重跑。
- 安装器 `Delete /REBOOTOK` 的占用文件延迟删除未在真实占用场景实测。
- E2E 通过临时写入并恢复用户 updater 状态触发健康路径；探针仅在本机临时脚本中，未进入仓库，且以 finally 恢复目录。
- `pin-project-lite 0.2.17` 为 yanked（`yanked="warn"`，既有依赖）；未在本次升级。

#### 12.14.4 复审与处置

独立复审首轮裁决「拒绝合并」：阻断为 npm 更新后 `dep-versions.txt` 未再刷新（fast-uri 3.1.8→3.1.9、ws 8.22.0→8.23.1），已运行 `ci/refresh_dep_versions.ps1` 并核对。严重项为 W-14 证据不足；补跑 `e2e_rotate` 宿主级解锁 E2E 后，暴露并修复服务端仍强制 `verthys.dll` 模块认证的阻断缺陷（静态 worker 创建/解锁被 `module-auth` 拒绝），重新构建/安装服务后 W-14 连续两次 `PASS`。二次复审裁决「可合并（附建议）」：确认无认证绕过；已把动态客户端 `verthys.dll` 路径读取失败改为 fail-closed，并同步 `client_auth.h`、`SECURITY_DESIGN.md`、`05-service-boundary.md` 的认证描述；W-14 两次结果与 kernel guard 未 armed 限制已归档。一般项已处置：安装器清理改 `/REBOOTOK` + 复核警告；chrono ignore 理由改为「直接依赖、unmaintained、无补丁、已用于 updater/log/audit」；E2E 状态恢复风险记录为临时探针限制。

**裁决**：P1-8 的构建、覆盖升级、worker 启动/篡改拒绝、host 级创建/解锁/轮换功能链与 CI 本地等价门禁通过；W-14 未设正式性能预算且未做 UI 点击级 E2E，真实 GitHub Actions 未运行。P1 阶段发布门禁仍需在具备 CI 凭据的环境中补齐真实 Actions 后最终签署。

### 12.15 P1-8 真实 GitHub Actions 闭环（2026-12-07 补记）

远端 Actions 已在 `p1/vault-boundary-5.1.5` 实跑并全绿：

| 工作流 | 运行 | 提交 | 结果 |
| --- | --- | --- | --- |
| `core-build-test` | 47775839972 | `ecdc7dc` | success：`ast-redline` / `build-and-test` / `clang-tidy` |
| `rust-frontend-check` | 47775769328 | `71544f4` | success：`rust-and-frontend` / `local-script-smoke` |
| `docs` | 47698041444 | `d68facf` | success |
| `security-service` | 47698041438 | `d68facf` | success |

`rust-frontend-check` 的最后一个影响其路径的提交是 `71544f4`；`ecdc7dc` 只修改 `core.yml` 触发路径，不改变该流水线输入。`docs` 与 `security-service` 在 `d68facf` 通过后，后续提交只触及 CI 脚本、core 测试与攻击门禁，不改变两条流水线的执行语义。

#### 12.15.1 远端实跑暴露并修复的阻断

| # | 阻断 | 根因与修复 |
| --- | --- | --- |
| 1 | updater 错误码门禁 ENOENT | 门禁仍指向目录重构前的路径；`1e16bab` 改为 `src/updater/infra/error.rs` 与 `src/lib/util/updater_error.ts`，本地 31 个错误码对齐通过 |
| 2 | clang-tidy 隐式声明与测试夹具泄漏 | `1e16bab` 轮换入口补 `vty_repo.h`；`e30a28d` 性能测试补单调时钟声明并在失败路径释放夹具；`0b40afb` 容器测试统一清理出口 |
| 3 | 攻击门禁 A17/A20B 路径漂移 | `44a22d8` 将加密信封 allowlist 改为 `src/lib/crypto/` 目录前缀；A20B 改指拆分后的 `tests.rs`；禁用项扫描范围不缩小 |
| 4 | 无交互 runner 的 Root 信任写入阻塞 | `[ci-sign]` 标记定位到 `X509Store.Add(CurrentUser\Root)` 阻塞 59 分钟；`4b43323` 取消系统信任库写入，CI 临时签名仅在 `VERTHYS_CI_EPHEMERAL_SIGNING=1` 且签名者 SHA-256 等于注入 pin 时接受 `UnknownError/NotTrusted`；生产路径仍要求 `Status=Valid`。本地验证：临时分支签名/验签通过、篡改被拒，生产严格路径拒绝不受信根 |
| 5 | 冷构建超时 | `d10c3ea`：`ast-redline` 15→60 分钟并缓存 worker；`rust-frontend` 50→90 分钟 |
| 6 | `tauri-build` 资源 glob 无匹配 | `service-payload/driver/.keep` 被 `.gitignore` 整体忽略、未入库；`71544f4` 放行并跟踪该占位，干净 checkout 可编译 |
| 7 | 常量生成物漂移 | 手工把生成物中的 `%` 改成 `is_multiple_of` 造成漂移；`71544f4` 对齐生成器模板，`--check` 通过；`ecdc7dc` 把常量生成器/生成物纳入 core 触发路径 |

#### 12.15.2 远端覆盖

Rust 测试（src-tauri 与 worker 全量）、`clippy -D warnings`、前端 vitest/vue-tsc/vite build、npm audit、依赖快照漂移、cargo-deny、vendor hash、导出面白名单、攻击回归（vault standard 与 baseline 正控）、clang-tidy、AST 红线、静态 worker staging/签名/完整性链、SBOM 与 `local-script-smoke`。

#### 12.15.3 仍未覆盖

- W-14 未设正式性能预算；kernel guard 未 armed（状态 5）；W-14 未做 UI 点击级 E2E。
- 卸载 E2E 未执行；`Delete /REBOOTOK` 未在真实占用场景实测。
- `release-materials` 未手动 dispatch。
- 上述均为范围外或后续阶段事项，不改变 P1-8 的通过结论。

**P1-8 签署**：在声明的构建、安装、host E2E 与远端 CI 覆盖范围内通过；P1 阶段发布门禁的真实 Actions 条件已闭环。签署日期 2026-12-07，维护人 K1Super。

### 12.16 P2a 基础网关与默认拒绝（2026-12-07）

范围：`policy.toml` 164 条命令、`classification.md` 85 条 S/W、`policy_parse.rs` 与 `build.rs` 构建期校验、`authorize/args/quota` 授权原语，以及 GATE-04/05/11/12 的门禁强制化。P2b 的运行时接线（逐命令 `authorize`、grant 签发、原生确认、`QuotaCharge` 扣减、前端 IPC、审计、`HardeningState`）不在本轮。

#### 12.16.1 证据

| 项 | 结果 |
| --- | --- |
| 策略一致性 | `policy.toml` 164 = `generate_handler!` 164 = `permissions/app.toml` allow 164；GATE-04/05/12 PASS |
| 分类台账 | 85 条 S/W；GATE-11 对 class/confirm/reduces 逐行比对 PASS |
| 网关单测 | 42 passed：策略解析/不变式、参数校验、授权决策、grant、配额 |
| 全量回归 | src-tauri 737 passed / 2 ignored；`clippy -D warnings` 通过 |
| 本地门禁 | `run_gates.ps1 -Enforce -Only GATE-04,GATE-05,GATE-11,GATE-12` 全 PASS；`run_ci.ps1`（docs/AST/constants）通过；workflow YAML 解析通过 |
| 远端 CI | `e6f7db1`：docs、core-build-test（clang-tidy/ast-redline/build-and-test）、rust-frontend-check（rust-and-frontend/local-script-smoke）全绿；新增 gateway gate 位于 clippy 之后，确保 `gen/schemas/acl-manifests.json` 已生成 |

#### 12.16.2 独立评审与处置

两路独立评审首轮均「拒绝合并」：

- 阻断：网关门禁置于 Rust 构建之前，GATE-12 读取的 `gen/schemas/acl-manifests.json` 在干净 checkout 不存在；已移到 `Clippy gate` 之后并删除 `local-script-smoke` 重复步骤。
- 严重：流式命令缺少 `stream_grant`；三个导入/还原 start 缺 `confirm=true`；GATE-11 未比对台账字段。已分别改为 `photo_full_next/cancel`、`video_stream_close`、`photo_export_cancel`、`photo_restore_cancel` 的 `grant="stream"`，补三个 start 的确认，GATE-11 解析台账三列逐行比对。
- 一般：新增 `allowed_when_locked`（仅 `verthys_wal_recover`）；受限模式拦截 R/W/F/S/U；export/import 补 `args.path="optional"`；`03 §3.9/§4.5` 与 `08 P2a-4` 文档对齐。

复审两路均「通过（P2a 范围内）」。

#### 12.16.3 遗留（P2b）

- `authorize` 尚未被任何命令调用；grant 签发、原生确认、`QuotaCharge` 扣减均未接线。
- `confirm_when`（unlock 的 recovery/rebind、create 的 overwrite）尚未执行。
- `gc_orphan_chunks`/`compact_storage` 是否需启动期调用待 P2b 核实；当前仅 `verthys_wal_recover` 允许锁定态。
- P2b 接线完成后删除 gateway 的 `dead_code` 豁免。

**P2a 裁决**：通过（P2a 范围内）。P2 阶段门禁仍需 P2b 完成 G-01 至 G-19 后签署。

### 12.17 P2b 授权、确认与配额运行时接线（2026-12-07）

范围：`gateway/{runtime,guard,audit,confirm}.rs` 与 `grant/quota/authorize` 扩展、`security_commands/commands/dialog.rs`、约 120 个命令入口的 guard 接线，以及前端 `src/lib/ipc/dialog.ts` 与 unlock/create/会话调用点迁移。目标为 08 §4.2 P2b-1 至 P2b-8；`policy.toml` 由 164 条扩至 170 条，`classification.md` 由 85 条扩至 88 条。

#### 12.17.1 证据

| 项 | 结果 |
| --- | --- |
| 策略一致性 | `policy.toml` 170 = `generate_handler!` 170 = `permissions/app.toml` allow 170；GATE-04/05/11/12 `-Enforce` PASS=4 |
| 分类台账 | 88 条 S/W；GATE-11 字段逐行比对 PASS |
| Rust 回归 | `cargo check --lib` PASS；`cargo check --lib --features e2e_rotate` PASS；`cargo clippy --all-targets -- -D warnings` PASS；`cargo test --lib` 755 passed / 0 failed / 2 ignored |
| 前端回归 | `npx vue-tsc --noEmit` PASS；`npx vitest run` 106 files / 1075 tests PASS；`npm run build` PASS（devtools 排除校验 PASS） |
| 本地 CI | `ci/run_ci.ps1` PASS；第一级 42 条 `println!/eprintln!` 警告为既有非阻断项，第二级 AST 0 错误 |
| grant 单测 | dialog 必填/一次性/操作绑定/过期；path 换路径拒绝；stream 换 stream/方向拒绝；续期要求 10 分钟选择记录且按 unlock/create 分域 |
| 受限模式单测 | `restricted_policy_denies_file_and_sensitive_classes`、`restricted_state_blocks_unlock_and_export` PASS |
| 审计顺序 | `verthys_scan_open/next`、`verthys_scan_summary_open/next` 的配额扣减先于 Success 审计；拒绝时写 Failure 并关闭游标 |

#### 12.17.2 独立复审与处置

两路独立复审在首轮接线后提出以下问题，均已处置并复验：

- 严重：external lock 未清除 `VerthysSessionGuard`，残留 path/stream grant 与文件锁；改为 `release_vestigial_session` + `on_lock`。
- 严重：日志导出使用 `PathOperation::Read`，与写审计不一致；改为 `Write`。
- 严重：G-06 可经 `scan_open`、`enumerate_records_stream` 绕过；已按返回条数逐批 `charge_records`。
- 严重：keyfile 失败重试复用已消费 dialog grant；改为重试前 `verthys_dialog_renew`，create 选择同时登记 READ 记录。
- 一般：视频 Range 请求未复查 stream grant；每个 Range 前调用 `stream_grant_valid`。
- 一般：`append_user_file_chunk` 声明配额但实现跳过；已移除 append 的 `file_write_ops`，流式写入会话只在开始时计一次。
- 一般：`renew` 只校验共享 SELECT 位，unlock 选择可用于 create；已拆为 `SelectUnlock`/`SelectCreate` 分域。
- 一般：`scan_open` 先写 Success 审计再扣配额；已把扣减移到审计之前，拒绝时关闭游标并写 Failure。
- 一般（接受）：`skip_confirm` 只与持久化配置比对；持久化配置即权威状态，运行时无独立来源，不另建缓存。

#### 12.17.3 第二轮复审与处置

第二轮两路独立复审在修复后再次给出严重项，已逐条处置：

- 严重：create 命中已存在文件回退 unlock 时复用 create grant 必失败；改为续期失败时重新走 `openForUnlock` 原生选择器换取 unlock grant，并补两条前端用例（成功重选、取消重选）。
- 严重：`e2e_rotate` 特性仍按旧签名调用 `verthys_create` / `verthys_lock_persist`；已补 dialog grant 与 `app` 实参，`cargo check --features e2e_rotate` 可编译（未运行该 E2E）。
- 严重：全局密钥初始化失败补偿调用 `confirm=true` 命令，自动链会弹原生确认且取消被吞；新增 `verthys_clear_global_key_auto`（sensitive）与 `verthys_reset_global_key_state_auto`（write），均 `confirm=false`、`reduces_protection=false`，前端补偿链改用 auto 入口，用户可见入口仍确认。
- 一般：读取配额超限确认后 `reset_session` 连带清空同会话写入计数；新增 `reset_session_kind`，只重置 `session_read_records`。
- 一般：`unlock_failures` 只有超限审计、没有拦截；新增 `ensure_unlock_failure_budget` 预检，窗口内第 6 次尝试直接拒绝。
- 一般：`video_stream_close` 在 grant 过期/吊销时提前返回，会话与 worker job 无法清理；改为先清理再返回 grant 错误。
- 一般：前端缺 `E_GATEWAY_UNREGISTERED` / `E_GATEWAY_DENIED` 映射；已补枚举、说明与 i18n。
- 一般：保存对话框 create 路径的 `.verthys` 扩展名在签发 grant 后才补齐，导致续期与消费路径失配；改为 host 在签发前补齐，前端不再改写已授权路径。
- 严重：create 回退 unlock 成功后 `pendingIsCreate` 仍为 true，界面继续按“创建”渲染并可能在重试时新建到别处；回退确定切换为打开时同步清除该标志，并以 `isCreate=false` 参与后续重绑提示。
- 一般：create 回退 unlock 误用创建时的 keyfile 保存路径；回退打开清除创建期 keyfile 状态，缺少 keyfile 时复用既有引导选择、写回用户选择并续期 grant。
- 一般（接受）：`ensure_unlock_failure_budget` 的预检与失败扣减非原子，并发尝试可能多放行在途请求；解锁入口已有 1 秒最小间隔与连续失败熔断，实际窗口受限，不为此引入全局串行锁。
- 一般：`verthys_clear_global_key_auto` 归 `sensitive`（confirm=false），与分类规则“保护性操作可免确认但仍归 S”一致。
- 建议：照片导出/还原的签发失败错误码改用 `error.code()`，不再硬编码 `E_GATEWAY_GRANT`。

#### 12.17.4 有界例外与偏离

- M 类命令不做逐条运行时 guard，依赖 GATE-05 注册校验与 Tauri ACL；X 类 dev 命令已加 guard。此边界在 P2b 范围内固定。
- 自动孤儿块回收与预设恢复采用“幂等恢复跳过确认”的受控例外；手动入口仍要求原生确认。
- `session_stop` 仅在锁定态跳过确认，解锁态仍需确认。
- 未引入独立 `QuotaCharge` 类型：导出/导入/写入在网关放行阶段扣减，会话读取由 `charge_records` 扣减，行为等价。
- `stream_bytes` 仅保留策略枚举，当前无命令标记该配额，Batch 2 评估。
- 导出/导入与照片开始命令的路径不绑定 `path_grant`：目标可能是目录或批量多选，现有精确路径哈希模型不可表示；这些命令仍经 class/confirm/quota/审计网关，且路径由 host 原生对话框产生。`verthys_export` / `verthys_import` 当前无前端调用点，接入 UI 时一并收口。
- `skip_confirm` 只与持久化配置比对；持久化配置即权威状态，运行时无独立来源，不另建缓存。

#### 12.17.5 未覆盖

- G-02/G-14：已由 12.17.6 桌面 E2E 覆盖。
- G-05/G-13：已由 12.17.6 桌面 E2E 覆盖。
- G-19：决策层已拒绝受限模式下的 unlock/export 等命令；`HardeningState` 的生产触发点接线属 P3-2。
- 约 120 处命令入口的 guard 接线未逐个做运行时验证；以源码审计、GATE-05 注册一致性与策略单测为证据。
- 本轮未重跑完整 Tauri release/NSIS 安装包与安装后 E2E；P1-8 的打包验证仍有效，但未覆盖 P2b 运行时路径。
- 远端 GitHub Actions 需在提交推送后触发确认。

#### 12.17.6 G-02/G-05/G-13/G-14 桌面 E2E（2026-12-07）

执行方式：`pwsh -NoProfile -File tests/e2e/gateway-host.ps1`。脚本构建 `e2e_gateway` 宿
主与 debug worker，临时替换开发运行时同级 worker，启动 Vite 开发服务器，再启动真实
应用；结束后恢复签名 worker 并删除沙箱。

链路与证据：

- 命令派发：宿主在真实 WebView2 中注入脚本，经 `__TAURI_INTERNALS__.invoke` 调用已
  注册命令，结果写回隔离全局槽位后由宿主轮询取回；不使用进程内直接调用命令函数。
- 文件对话框：脚本按窗口标题定位真实原生保存/打开对话框，写入文件名并点击默认按钮。
- 原生确认：脚本用 Win32 枚举按标题定位 TaskDialog，发送 `TDM_CLICK_BUTTON(IDNO)`
  点击“取消”；不使用任何宿主侧确认注入。
- 用例结果：G-14（无保存 grant 的 create → `E_GATEWAY_GRANT` 且未产生文件）、G-02
  （原生保存创建 → 锁库 → 原生打开 → unlock 成功）、G-05（渲染进程内直接调用
  `verthys_export` → 原生确认取消 → `E_GATEWAY_CONFIRM`）、G-13（`security_session_stop`
  → 原生确认取消 → `E_GATEWAY_CONFIRM`）全部通过。
- 审计：用例开始前记录 `audit.log` 的字节偏移与末条 HMAC；结束时只解析新增段，要求
  新增段逐行是单条可解析记录、从锚点起 `prev_hmac` 衔接且 HMAC 有效，并包含两条由
  本进程会话写入的 `GatewayCommand/Denied`。新增段缺记录、删尾、篡改或截断均判失败；
  历史记录与上一次运行的同名拒绝记录不能作为本次证据。全量 `verify_audit_chain`
  不可用，原因见下条既有缺陷。

既有缺陷（非本次引入，未在本轮修复）：真实审计日志存在 247 行同一条目内多对象拼接
（首处位于第 280 行，时间 2026-11-26），全链 HMAC 校验在首个拼接行失败。桌面 E2E 因此
只校验本次运行尾段。影响：含拼接行的日志无法完成全链防篡改验证；需要独立修复审计
追加写入的原子性与换行边界。

限制：需要交互式桌面会话；使用 debug 宿主与 debug worker，不覆盖 release/NSIS；
审计日志位于系统 `app_config_dir`（不受 `APPDATA` 环境变量影响）；脚本在运行前快照
完整内容，结束后仅当测试前内容仍是当前内容前缀、且新增段每一条都属于本次测试进程
会话时截断回快照长度，其他情况保留原文件并显式报错。

#### 12.17.7 桌面 E2E 独立复审与处置（2026-12-07）

复审裁决：修改后复审（无阻断）。三项发现与处置：

| 级别 | 发现 | 处置 | 证据 |
| --- | --- | --- | --- |
| 严重 | 审计存在性检查扫描全量历史，第二次运行可靠旧记录通过；尾段从首个同 PID 记录起算，删除或截断本轮尾部拒绝记录不会被发现 | 运行前捕获字节偏移与末条 HMAC，只校验新增段；新增段逐行严格单条解析，链从锚点起衔接；两条拒绝必须落在本进程会话的新增段内 | `AuditBaseline::capture/verify_appended`；单测 `audit_baseline_rejects_history_and_missing_denials`、`audit_baseline_rejects_deleted_tail` |
| 一般 | worker 备份位于沙箱内，复制失败时未置位导致原 worker 随沙箱删除；恢复抛错会跳过环境恢复与清理；真实 `audit.log` 永久追加测试记录；沙箱删除失败被静默 | 备份移出沙箱并在移动后立即置位；恢复独立 try/catch，失败保留备份并告警；新增审计快照与“仅本进程新增段”截断恢复，异常时拒绝改写并报错；沙箱删除失败显式报错并判 FAIL | `tests/e2e/gateway-host.ps1` 的 `Restore-AuditLog`、`Test-AuditSegmentOwnership` 与 finally 清理段；E2E 输出“已从真实审计日志移除本次测试记录 7760 字节” |
| 建议 | `e2e_gateway` 特性未限制构建类型，发布构建若启用可能暴露测试入口 | 模块与入口只在 `all(feature = "e2e_gateway", debug_assertions)` 编译；release 启用该特性触发 `compile_error!` | `lib.rs` 编译门禁；`rustc -C debug-assertions=off --cfg feature="e2e_gateway"` 触发预期错误 |

复审后验证（均实际执行）：

- `cargo clippy --all-targets --features e2e_gateway -- -D warnings`：通过
- `cargo test --lib --features e2e_gateway`：757 passed / 0 failed / 2 ignored，含两条审计基线单测
- `pwsh -NoProfile -File tests/e2e/gateway-host.ps1`：PASS（G-14/G-02/G-05/G-13/AUDIT），并恢复真实 `audit.log`
- `cargo clippy --all-targets -- -D warnings`、`cargo test --lib`：755 passed / 0 failed / 2 ignored

复审复核裁决：通过（无阻断、无严重）。复核提出的两项一般项已追加处置：

- `Restore-AuditLog` 的校验与截断原本分两次打开文件，存在第三方写入落在窗口内被删除的
  TOCTOU；改为 `FileShare.None` 独占句柄重读、复验前缀与归属后在同句柄截断。运行前
  不存在的日志截断为空文件而非删除，避免关闭句柄后的删除竞态；空文件与缺失在
  `read_last_hmac` 下等价。
- 审计锚点改为与写入端 `read_last_hmac` 同口径：最后一条非空完整行可按单条记录解析时
  取其 HMAC，否则取全零，避免历史尾行损坏导致新增段衔接假失败。

残余建议（不阻断）：PowerShell 快照未对齐最后一个换行，历史尾部若残留半行会拒绝恢复
并判 FAIL（失败安全，不会误删）；用例主体抛错时不写 `-OutJson` 报告；测试注入审计路径
替代真实日志快照属后续设计改进。

**P2b 裁决**：代码、单测、前端构建、本地门禁、G-02/G-05/G-13/G-14 桌面 E2E 均通过；
G-19 触发点、release/NSIS 打包与远端 CI 未完成前，不签署 P2 阶段门禁。

### 12.18 G-19 生产触发点（P3-2，2026-12-07）

范围：host Tier-1 加固结果接入网关受限状态，关闭 P2b-8 遗留的触发点缺口。

实现：

- 新增 `security/hardening/process.rs`：按 DEP → ExtensionPointDisable → ImageLoad →
  RedirectionTrust → StrictHandle → SignaturePolicy(Audit) → CFG 读回顺序应用；
  Tier-1 任一失败或读回不一致即进入 Restricted，Tier-2 只记录，不阻断启动。
- `run_main_ui` 在创建窗口、加载 WebView2 之前应用策略，并在 `GatewayState` 托管前
  按结果置位；受限后没有恢复 Full 的运行时通道（H-11）。
- `setup` 对 Tier-1 失败写 `HardeningDegraded`（含策略名与错误码）并显示原生提示；
  Tier-2 降级只写审计。
- 网关决策层沿用 P2b-8：受限模式下 R/W/F/S/U 统一返回 `E_GATEWAY_RESTRICTED`。
- 移除巡检线程启动时的旧 mitigation 调用，避免晚于 WebView2 且 ImageLoad 位弱于
  `04 §2` 的集合。

验证（均实际执行）：

- `cargo test`：759 passed / 0 failed / 2 ignored。新增
  `tier1_failure_marks_restricted_with_bitmask`、`any_single_tier1_failure_blocks_full`、
  `tier2_failure_keeps_full`；`authorize` 增加 `verthys_import` 受限断言。
- `cargo clippy --all-targets -- -D warnings`：通过。
- GATE-04/05/11/12：通过。
- `pnpm test`：1075 passed；`pnpm build`：通过。
- 真实宿主启动日志：DEP=0x3、ExtensionPoint=0x1、ImageLoad=0x7、RedirectionTrust=0x1、
  StrictHandle=0x3、SignatureAudit=0xc、CFG=0x1，全部生效；进程保持运行。
- 桌面 E2E `tests/e2e/gateway-host.ps1`：PASS（G-14/G-02/G-05/G-13/AUDIT），证明 Tier-1
  生效后 WebView2 IPC 与网关流程无回归。
- 受限路径实测：StrictHandle 初版按文档只置 `RaiseExceptionOnInvalidHandleReference`
  被 OS 以 `ERROR_INVALID_PARAMETER` 拒绝，宿主按设计进入 Restricted 且不退出，审计写入
  `HardeningDegraded ... strict_handle(code=87)`；该次实测同时验证了触发点与审计接线。

偏离与修正：

- `04 §4.3` StrictHandle 位由 `0b01` 修正为 `0b11`：Windows 11 22631 要求
  `HandleExceptionsPermanentlyEnabled` 同时置位，否则 `SetProcessMitigationPolicy`
  返回 `ERROR_INVALID_PARAMETER`。文档已同步。
- DEP 的 `Permanent` 是独立 `BOOLEAN` 字段，`Flags` bit1 为
  `DisableAtlThunkEmulation`；读回以 `Enable` 与 `Permanent` 判定，避免把 bit1 当作
  永久位。文档已补充说明。

未覆盖 / 待决：

- H-04 原生提示的视觉验收与 E2E-20（受限模式下 unlock/export 的真实 IPC 拒绝）未单独
  驱动；拒绝决策由 `authorize` 单测覆盖，拒绝审计由 `prepare` 的 `audit_denied` 路径
  覆盖（已追踪，未注入 AppHandle 单测）。
- H-10（Restricted 下正常退出无残留）沿用既有退出链，未在受限态单独驱动。
- H-02/H-03/H-05/H-06/H-07 属 P3-3 至 P3-6，未在本次范围。
- 远端 CI 未触发（未提交推送）。

**G-19 裁决**：通过（生产触发点、审计与网关拒绝链已闭合）；P2 阶段门禁仍待
release/NSIS 与远端 CI 等遗留项。

### 12.19 P3-3 worker Tier-1 加固与读回（2026-12-07）

范围：`verthys-worker/src/defense.rs` 与入口 `main.rs`；只做 P3-3，不涉及
P3-4 service、P3-5 CFG、P3-6 兼容性。

实现：

- worker Tier-1 按 `04 §2` 补齐为 7 项：DEP(Permanent)、ExtensionPointDisable、
  ImageLoad(NoRemote|NoLowLabel|PreferSystem32=0x7)、RedirectionTrust(0x1)、
  StrictHandle(0x3)、ChildProcess(0x1)、ACG(ProhibitDynamicCode=0x1)。
- 新增 `Tier`/`PolicySpec`/`TIER1_POLICIES` 分类表与 `MitigationFailure`
  （策略名、级别、Win32 码、读回值、期望掩码）；失败由 `main.rs` 写 stderr 后
  退出 `0xE05`，不进入核心初始化，不存在受限模式分支。
- 每条策略 Set 后立即读回判定：Set 失败但读回已满足期望（父进程/加载器提前置位）
  视为成功；读回缺位、出现禁止位或读回失败均失败关闭。
- ACG 读回额外拒绝 `AllowThreadOptOut(0x2)` 与 `AllowRemoteDowngrade(0x4)`：
  继承后无法由 Set 清除，出现即表示 Tier-1 ACG 可被降级。
- 全部应用完成后按表再次读回全部 Tier-1；7 项全部一致才发布沙盒属性。
- `VERTHYS_WORKER_TEST_SKIP_POLICY` 仅存在于 `#[cfg(debug_assertions)]`；
  release 不编译该函数与字符串，生产二进制无跳过通道。

验证（均实际执行）：

- `cargo test --manifest-path verthys-tauri/verthys-worker/Cargo.toml`：
  221 passed / 0 failed / 1 ignored。新增 Tier 表、ImageLoad 0x7、StrictHandle 0x3、
  DEP Permanent/读回映射、枚举判别值、结构体 ABI 大小、ACG 禁止位与失败信息单测。
- `cargo clippy ... --all-targets -- -D warnings`：通过。
- 真实 debug worker 启动（`--allow-untrusted-parent` + 合法 IPC bootstrap）：
  逐项读回 dep=0x3、extension_point=0x1、image_load=0x7、redirection_trust=0x1、
  strict_handle=0x3、child_process=0x1、dynamic_code=0x1；核心初始化成功并发送
  ready（H-02）。
- debug 跳过 `redirection_trust`：退出 3589（`0xE05`），stderr 含
  `Tier-1 策略 redirection_trust 未生效（observed=0x0, expected=0x1）`，
  未出现核心初始化/ready 日志（H-12）。
- `build_production.ps1 -Profile local -SkipCore -SkipTauri -SkipService`：
  release worker 重建、Authenticode 与 `.vsec/.rhat` 复核通过、打包素材清单一致。
- `cargo test`（src-tauri）：759 passed / 2 ignored；clippy 通过。
- `pnpm test`：1075 passed；`pnpm build`：通过（devtools 排除检查 PASS）。
- GATE-04/05/11/12：PASS。
- 桌面 E2E `tests/e2e/gateway-host.ps1`：PASS（G-14/G-02/G-05/G-13/AUDIT）。

独立复审（2026-12-07，只读）：

- 首轮裁决：可合并（附建议）；无阻断、无严重。
- 一般发现与处置：
  - ACG 读回仅校验 bit0，继承 opt-out/downgrade 位会被误判成功 →
    已增加 `ACG_FORBIDDEN_MASK(0x6)`，Set 与最终读回均拒绝禁止位，并补单测。
  - Set 与读回同时失败时只保留一个错误码 → `MitigationFailure` 增加
    `secondary_code`，Display 同时输出两个码。
  - 单测未覆盖 ABI/枚举映射 → 已补枚举判别值、结构体大小与 DEP 读回映射测试；
    apply→verify 的 OS 接线仍由真实 worker 启动与 H-12 注入覆盖。
- 增量复核裁决：通过（三项修正未引入新缺陷；forbidden 不误伤合法位、
  secondary_code 构造完整、测试非恒过）。

偏离与修正：

- worker 增补 DEP(Permanent)：`04 §2` 矩阵将 DEP 列为 worker Tier-1；
  Rust 链接器默认只保证 Enable，Permanent 必须显式设置，读回按
  `Enable + Permanent` 判定。
- ImageLoad 由 0x3 收紧为 0x7，与 `04 §2` 的 NoRemote/NoLowLabel/PreferSystem32
  一致；System32-only DLL 搜索仍由 `SetDefaultDllDirectories` 固定并提供
  `SANDBOX_ATTR_IMAGE_PREFER_SYS32`。

未覆盖 / 待决：

- H-02 使用 debug worker 与 debug 宿主 E2E 验证；release worker 已重建并通过
  签名/完整性/清单校验，但未以 release 宿主单独驱动 H-02（parent_check 不允许
  独立启动 release worker）。
- RedirectionTrust 生效后未专门回归 Media Foundation 读取 junction/OneDrive 路径；
  启动链与常规媒体解码由桌面 E2E 覆盖。
- `04 §3` 所述三处 Tier-1 集合构建门禁在仓库中未找到，归 P3 阶段门禁
  （需在 P3-4/P3-5/P3-6 完成后统一校验三进程集合）。
- 远端 CI 未触发（未提交推送）。

**P3-3 裁决**：通过（worker Tier-1 集合、失败关闭、读回比对与 H-02/H-12
证据闭合）；P3 阶段门禁仍待 P3-4/P3-5/P3-6、跨进程集合门禁与远端 CI。

### 12.20 P3-4 service Tier-1 加固、读回与 RedirectionTrust（2026-12-07）

范围：`security-service/src/service_main.c`、事件消息表、service 单元/集成测试与
CI 生产二进制扫描；只做 P3-4，不涉及 P3-5 CFG 构建开关与 P3-6 兼容性。

实现：

- service 加固改为表驱动的 apply-and-verify：DEP(Permanent)、DynamicCode(ACG)、
  ExtensionPointDisable、ImageLoad(0x7) 为 Tier-1；CFG 只读回、
  RedirectionTrust(0x1) 为 Tier-2。
- 全部策略应用完成后按表统一 `GetProcessMitigationPolicy` 读回，不依赖 Set 返回值；
  Set 失败但读回满足期望位（父进程/加载器提前置位）按生效处理；读回缺位、出现禁止位
  （ACG 的 AllowThreadOptOut/AllowRemoteDowngrade=0x6）或读回失败按 Tier 处理。
- Tier-1 任一失败：写事件 3006（错误级，含策略名、code、observed、expected）并
  返回非 0；`service_main` 置 `SERVICE_STOPPED` 停止服务。Tier-2 失败只写 3006
  （警告级）。六项读回摘要写事件 1003（信息级）。
- 控制台测试模式新增 `--test-skip-mitigation <name>`，仅
  `VERTHYS_SERVICE_TEST_HOOKS=1` 编译，用于真实构造失败路径；CI 生产二进制字符串
  扫描增加该标志。

验证（均实际执行）：

- Debug test-hooks 构建 + ctest：通过；事件消息表 12 个 ID（含新增 1003/3006）
  均可被 FormatMessage 解析。
- `tests/service/integration.ps1`：64 项 PASS。I13（H-03）读回 dep=0x3、
  dynamic_code=0x1、extension_point=0x1、image_load=0x7、redirection_trust=0x1、
  cfg=0x1，服务在加固生效后可响应 Ping；I14 跳过 redirection_trust 仍启动可响应；
  I15 跳过 image_load 退出码 5、输出 `MITIGATION_FAILED`、无 READY。
- Application 事件日志：1003 属性为
  `dep=0x3 dynamic_code=0x1 extension_point=0x1 image_load=0x7 redirection_trust=0x1 cfg=0x1`；
  3006 错误级记录 `Tier-1 策略 image_load 未生效（code=0, observed=0x0, expected=0x7）`，
  警告级记录 `Tier-2 策略 redirection_trust 未生效（observed=0x0, expected=0x1）`。
  未安装环境下描述文本为空属正常：EventMessageFile 由安装器注册，ID/级别/插入字符串已核验。
- Release 生产构建（TEST_HOOKS=OFF）通过；生产 exe 对 8 个测试钩子字符串扫描 PASS。
- 回归：worker 221 passed / 1 ignored + clippy；src-tauri 759 passed / 2 ignored +
  clippy；前端 1075 passed + build（devtools 排除 PASS）；GATE-04/05/11/12 PASS。
  GATE-03 仍报服务导入表含安装/SCM 符号，属 P4-1 服务拆分范围，报告模式不阻断。

独立复审（2026-12-07，只读）：

- 首轮裁决：可合并（附建议）；无阻断、无严重。
- 一般发现与处置：
  - 失败详情拼接直接使用剩余缓冲 `swprintf_s`，理论上存在格式化截断触发 invalid
    parameter 的风险 → 已改为单条 `_snwprintf_s(_TRUNCATE)` 写入 256 字符临时缓冲，
    再按剩余容量 `wmemcpy` 追加。
  - `--test-skip-mitigation` 可跳过 Tier-1 → 驳回：该开关只在 test-hooks 构建编译，
    生产构建由 CMake 定义与二进制扫描排除；I15 正是用其构造 Tier-1 失败关闭证据，
    与 worker 的 debug-only `VERTHYS_WORKER_TEST_SKIP_POLICY` 同属测试注入模式。
  - CMake BYPRODUCTS 与 messages.mc 数量不一致 → 驳回：messages.mc 共 12 条
    MessageId，BYPRODUCTS 为 MSG00001–MSG00012 共 12 条；构建与消息表断言均通过。
- 增量复核裁决：可合并（附建议，无阻断/严重）；缓冲修正未改变失败分级与读回语义，
  两项驳回成立。残余建议：多条失败详情的拼接路径未单独单测，当前由 I14/I15 的单条
  失败与有界缓冲覆盖，列为后续测试增强。

偏离与修正：

- DEP 由原实现 `Permanent=0` 改为 `Permanent=1` 并按 `Enable+Permanent=0x3` 读回：
  `04 §2` 将 DEP(Permanent) 列为 service Tier-1；host/worker 已在同一平台验证
  Permanent 可用，原注释所述 `ERROR_NOT_SUPPORTED` 未在本机复现。
- CFG 不再尝试运行期 Set，只读回：`04 §2` 明确 CFG 构建期开启、运行期只验证；
  原实现的 Set 分支与文档不符。
- 修正 `00-decisions.md` ADR-05 的 service 行：CFG 从 Tier-1 移到 Tier-2，与
  `04 §2` 及本任务一致。

未覆盖 / 待决：

- H-03 以控制台测试模式（真实进程与真实 API）验证；未安装 SCM 服务单独驱动。
- 本地构建未签名（`-NoSign`）；生产签名与安装 E2E 属发布链，本次未执行。
- 多条策略同时失败的日志拼接与截断表现未单独驱动；单条失败与有界缓冲已覆盖。
- `04 §3` 所述三处 Tier-1 集合构建门禁仍未落地，归 P3 阶段门禁
  （P3-5/P3-6 完成后统一校验三进程集合）。
- 远端 CI 未触发（未提交推送）。

**P3-4 裁决**：可合并（附建议；无阻断、无严重）。Tier-1 读回、Tier-2 记录、
fail-closed 与 H-03 证据闭合；P3 阶段门禁仍待 P3-5/P3-6、跨进程集合门禁与远端 CI。

### 12.21 P3-5 CFG 构建开关与 H-07（2026-12-07）

范围：CMake/Rust 构建配置、worker Tier-2 CFG 读回、`ci/check_cfg.ps1` 与四个
CI 工作流；只做 P3-5，不涉及 P3-6 兼容性。

实现：

- CMake：core 对象/共享库/静态库、`verthys_service_core`、
  `verthys_security_svc`（含 `setup/setup_main.c`）与探针/假服务均经
  `verthys_apply_hardening()` 统一 `/guard:cf` 编译与链接。
- Rust：host/worker 的 `.cargo/config.toml` 保留 `-C control-flow-guard=yes`
  与 `-Clink-arg=/guard:cf`。CI 原先以 `--manifest-path` 从仓库根运行 cargo；
  cargo 只从 cwd 发现配置，CI 产物未带 rustflags。core/rust-frontend/
  release-materials 的 cargo test/clippy/build 改为在 crate 目录执行，配置与
  本地生产构建一致。
- worker 新增 `TIER2_POLICIES`（`control_flow_guard`，Tier-2）与
  `verify_tier2_readback()`：启动后读回并记录，缺位不阻断（04 §2）。
- 新增 `ci/check_cfg.ps1`：`dumpbin /headers` 与 `/loadconfig`，要求
  DLL characteristics 含 Guard CF、Guard CF function table 非零、
  function count > 0。只查链接标志会漏掉“未插桩”的静默退化。脚本兼容新旧
  dumpbin 布局；空输入、缺失文件与解析失败均直接失败。
- CI：core（worker exe、core Release DLL）、rust-frontend（core DLL、worker，
  DLL 必须唯一）、security-service（生产 service exe，paths 增加 `ci/**`）、
  release-materials（worker 与 host exe）。host exe 只在 release-materials
  构建，主线 CI 不构建。

验证（均实际执行）：

- H-07：dumpbin `/loadconfig` 四产物 Guard CF function count：core DLL 0x9A、
  service 0x37、worker 0x90、host 0x12D7；`ci/check_cfg.ps1` 四路径 PASS。
- 负控：对未启用 CFG 的 `python.exe` 运行脚本，header/table/count 均失败并退出 1。
- worker：crate 目录 `cargo test` 223 passed / 1 ignored（含 Tier-2 表、枚举判别、
  ABI 尺寸与运行期 CFG 断言），clippy 通过；`cargo build --release`
  （显式允许本地未签名）通过。
- host：crate 目录 `cargo test` 759 passed / 2 ignored，clippy 通过。
- 四个 workflow 经 PyYAML 解析与重复键检查通过。
- 两处活动文档的 `cargo test --manifest-path` 旧命令改为 crate 目录执行；
  09 §12.19 作为历史记录不改写。

独立复审（2026-12-07，只读）：

- 首轮裁决：修改后复审。严重 S1：门禁只验证 PE 头标志，无法发现“仅链接参数、
  编译期未插桩”的静默退化；一般：空目标静默通过、主线 CI 未校验 host、文档旧命令
  会因新断言失败、DLL 选择不唯一。
- 处置：S1 增加 `/loadconfig` 的 function table/count 非零校验并带新旧格式容错，
  以负控证明可区分；空输入直接失败；security-service paths 加 `ci/**`，host 由
  唯一构建它的 release-materials 校验；两处活动文档改为 crate 目录命令；DLL
  唯一性断言；rust-frontend 增加 CFG 检查。
- 终轮复核：通过（无阻断/严重；Tier-2 非阻断、Setup 经服务目标覆盖、Rust 配置
  未改动、正则容错成立）。

偏离与修正：

- CI 的 cargo 调用改为 crate 目录执行：原 `--manifest-path` 调用不会加载
  `.cargo/config.toml`，CI 产物与本地生产构建的 CFG/remap 标志不一致；修正后
  两条链路一致。
- worker 增加 CFG Tier-2 读回：`04 §2` 将 CFG 列为所有进程的 Tier-2 运行期验证；
  worker 此前只做 Tier-1。

未覆盖 / 待决：

- 远端 CI 未触发（未提交推送）。
- P4 拆分独立 Setup exe 时必须继续调用 `verthys_apply_hardening()`，否则 CFG
  会丢失；当前 Setup 编入服务目标，已被覆盖。
- H-07 验证 PE 标志与函数表，不动态验证 CFG 间接调用拦截效果。
- 09 §12.19 的旧命令按历史记录保留。

**P3-5 裁决**：通过（构建期开关在本地与 CI 路径一致，H-07 证据闭合）；
P3 阶段门禁仍待 P3-6、跨进程 Tier-1 集合门禁与远端 CI。

### 12.22 P3-6 兼容性验收与受限模式桌面 E2E（2026-12-07）

范围：`tests/e2e/compat-host.ps1`、`src-tauri/src/e2e_compat.rs`、
`src-tauri/src/e2e_support.rs`、`tests/lib/VerthysTestAudit.psm1`，以及两处测试专用钩子
（`security/mod.rs` 的 WebView2 配置目录隔离、`hardening/process.rs` 的 StrictHandle 单比特）。
只做 H-05/H-06 与 WebView2 首次启动/重启缓存路径，不改变业务逻辑。

实现：

- 新增 `e2e_compat` 特性（release 由 `compile_error!` 拒绝）与驱动：真实 WebView2 页面判定
  （readyState、`href=http://localhost:1420/`、`title=Verthys`、`#app` 子节点、innerText、
  Tauri IPC）；键盘与鼠标经 `SendInput` 进入系统输入队列，由真实输入法组词并提交，
  不直接写 DOM 值、不使用剪贴板。
- 受限模式：`VERTHYS_E2E_COMPAT_FORCE_TIER1=strict_handle` 时 StrictHandle 只置
  `RaiseExceptionOnInvalidHandleReference`，OS 拒绝或读回缺位，走生产同一条 Tier-1 失败
  判定链进入 Restricted；断言 `GatewayState` 受限、`restricted_code=16`、unlock/export 返回
  `E_GATEWAY_RESTRICTED`、审计新增段含两条拒绝记录，并校验本进程 `HardeningDegraded`
  记录中的 `strict_handle`。
- WebView2 隔离：测试构建下允许 `WEBVIEW2_USER_DATA_FOLDER` 指向沙箱；首次启动断言配置
  目录不存在后由 WebView2 创建；二次启动复用同一目录（标记文件保留、文件数不减、
  WebView2 自有文件在本次启动后仍有写入）。
- 外部脚本用 UIAutomation 读取原生 TaskDialog 主指令与内容（子窗口句柄只有按钮文本），
  经 InvokePattern 或 TDM_CLICK_BUTTON 关闭；审计日志快照/恢复抽为
  `VerthysTestAudit.psm1`，支持多进程会话，前缀或归属不符即拒绝改写。
- `gateway-host.ps1` 的步骤完成 JSON 改为无 BOM UTF-8：PowerShell 5.1 的
  `Set-Content -Encoding utf8` 会写 BOM，Rust 严格 serde 解析会失败；该缺陷在本次回归中
  暴露并修复。

验证（均实际执行）：

- `pwsh -File tests/e2e/compat-host.ps1`：PASS。Full 首启：`FULL_WEBVIEW ready=complete
  href=http://localhost:1420/ title=Verthys`、`FULL_IME value=你好`、配置目录由 0 创建；
  重启：`CACHE_RELAUNCH before=397 after=549 fresh=387 marker=kept`；Restricted：原生提示
  文本核验、`RESTRICTED_IME value=你好`、`RESTRICTED_STATE code=16`、
  `RESTRICTED_GATEWAY unlock/export=E_GATEWAY_RESTRICTED`、`RESTRICTED_AUDIT`、
  `RESTRICTED_HARDENING_AUDIT HardeningDegraded=strict_handle`。
- `pwsh -File tests/e2e/gateway-host.ps1`：PASS（G-14/G-02/G-05/G-13/AUDIT），确认抽取
  `e2e_support.rs` 与审计模块后无回归。
- host 759 passed/2 ignored；worker 223 passed/1 ignored；前端 1075 passed 且构建通过；
  clippy（含与不含 `e2e_compat`）通过；GATE-04/05/11/12 Enforce PASS；CFG 四产物
  0x9A/0x37/0x90/0x12D7；service 单元与集成 64 passed（含 I13–I15）。
- release 构建通过；`cargo check --release --features e2e_compat` 按预期被 compile_error
  拒绝（负控）。

独立复审（2026-12-07，只读，审查者未参与实现）：

- 首轮裁决：可合并（附建议），无阻断/严重。一般：StrictMode 下标量 `.Count`；1420 端口被
  非本仓库前端占用时可能复用。建议：注释中的验收编号、List 拼接方式、结果文件编码。
- 处置：`@()` 包裹计数；端口复用前校验 `<title>Verthys</title>` 与 `id="app"`，应用侧断言
  href/title；注释改为行为描述；`.Add()`；`-Encoding utf8`；补二次启动缓存写入证据。
- 增量复审：通过。遗留建议（不阻断）继续处理：WebView2 自有文件计数与启动后写入校验；
  中文输入前置检查限定 zh-CN/zh-Hans。

未覆盖 / 待决：

- 完整安装更新链路（下载/安装/回滚）未在本次执行，归 E2E-18 与 P4；本次以同一 WebView2
  配置目录二次启动覆盖更新后重启的缓存路径。
- H-05 使用页面内注入的输入框（真实 WebView2 + 真实输入法），未使用业务表单；业务输入框
  的焦点差异风险低但未单独驱动。
- 中文输入依赖本机 zh-CN 输入法；缺失时脚本明确失败，不伪造通过。
- H-10 沿用既有退出链；Restricted 运行以 `app.exit(0)` 正常退出，未单独驱动窗口关闭按钮。

**P3-6 裁决**：通过（H-05/H-06 真实链路成立；受限提示、拒绝、`HardeningDegraded` 与
拒绝审计闭合）；P3 阶段门禁待跨进程 Tier-1 集合校验、H-10 窗口关闭路径与远端 CI 收口。

### 12.23 P3 阶段门禁：跨进程 Tier-1 集合、H-11 恢复与全链路收口（2026-12-07）

范围：`ci/gates/gate_tier1_sets.ps1`（新增）、`ci/gates/run_gates.ps1`、
`.github/workflows/rust-frontend.yml`、`docs/vault-boundary/07-build-gates.md`、
`docs/vault-boundary/08-implementation-acceptance.md` 与 `tests/e2e/compat-host.ps1`。
不改变 host/worker/service 的加固实现与业务逻辑。

实现：

- 新增 GATE-13：直接解析三处源文件，不维护第二份策略表。host 取
  `apply_and_verify` 的策略名与 Tier-1 位（位为 0 即 Tier-2）；worker 解析
  `TIER1_POLICIES`/`TIER2_POLICIES` 的名称与声明条数；service 解析
  `g_mitigations` 的名称、级别与可设置标志。期望集合 host 5 项、worker 7 项、
  service 4 项；service 的 `dep`/`extension_point` 在比较前只做命名归一。
- 固定边界校验：host 不得出现 ACG/ChildProcess 且保留 Tier-2 `signature_audit`；
  service 不得出现 StrictHandle/ChildProcess，RedirectionTrust/CFG 必须为 Tier-2；
  worker 的 CFG 不得进入 Tier-1 且必须保留 Tier-2 `control_flow_guard`。
  文件缺失、调用点或条目解析不到、条目重复、声明条数不符均判 FAIL，无跳过开关。
- `run_gates.ps1` 点引用同一脚本并注册 GATE-13；`rust-frontend.yml` 的
  `-Only` 列表加入 GATE-13，失败由现有 `throw` 阻断 CI。
- 07 增加门禁表行、§14 规则/实现/负控与 B-15，并将 CI 集成、豁免、验收
  依次重编号为 §15–§17；08 的发布预检与 Batch 1 完成定义同步为 GATE-01 至 GATE-13。
- `compat-host.ps1` 在 Restricted 之后增加第四次启动 `full-recovered`：运行前
  清除 `VERTHYS_E2E_COMPAT_FORCE_TIER1`，要求 `FULL_WEBVIEW`/`FULL_IME`/`FULL_STATE`
  并输出 `RECOVERED_FULL`，覆盖 H-11（重启后重新应用全部 Tier-1 才回到 Full）。

验证（均实际执行）：

- `pwsh -File ci/gates/gate_tier1_sets.ps1`：PASS，
  `host=5 worker=7 service=4，三进程集合与策略矩阵一致`。
- `run_gates.ps1 -Enforce -Only GATE-04,GATE-05,GATE-11,GATE-12,GATE-13`：5 项 PASS。
- 负控：临时副本删除 worker `TIER1_POLICIES` 的 `redirection_trust` 名称行后，
  GATE-13 FAIL，`worker TIER1_POLICIES 声明 7 项，解析到 6 项`，退出码 1；
  真实仓库作为正控 PASS。
- `rust-frontend.yml` 经 PyYAML `safe_load` 解析通过。
- `compat-host.ps1 -SkipBuild`：PASS。四次启动依次为 Full 首启、Full 重启、
  Restricted、恢复 Full；恢复运行输出 `RECOVERED_FULL after_restricted=true` 与
  `FULL_STATE gateway=full`，H-11 闭合。
- worker `cargo clippy --all-targets -- -D warnings`：通过（本次无 Rust 变更）。
- P3 全量回归沿用 §12.19–§12.22 已执行证据：host 759 passed/2 ignored、worker
  223 passed/1 ignored、前端 1075 passed + build、service 单元/集成 64 passed、
  CFG 四产物、gateway E2E 与 compat E2E PASS、GATE-04/05/11/12 PASS。

独立复审（2026-12-07，只读，审查者未参与实现）：

- 裁决：可合并（附建议）；无阻断、无严重。未发现 GATE-13 假通过路径或 CI 未红路径；
  点引用、计数/重复/缺失校验与 H-11 断言均成立。
- 建议：归一化只改变命名、不改变级别判定需明确 → 已在脚本补注释；其余为核验描述，
  无需改动。注释变更不触及解析与判定逻辑，未重开裁决。

未覆盖 / 待决：

- 远端 CI 未触发（未推送）；GATE-13 在 GitHub Actions 的首次真实运行待推送后确认。
- H-10 以 Restricted 下的 `app.exit(0)` 正常退出覆盖；窗口关闭按设计隐藏到托盘，
  托盘菜单退出未自动化，属交互路径遗留。
- GATE-13 依赖三处源文件的现有声明结构；结构性重写会让门禁 FAIL，属预期失败安全。
- H-02 仍使用 debug worker 与 debug 宿主 E2E，release 宿主未单独驱动（同 §12.19）。

**P3 阶段门禁裁决**：通过。H-01–H-12 证据链闭合（H-01/H-04 host 读回与受限触发
§12.18、§12.22；H-02/H-12 §12.19；H-03 §12.20；H-05/H-06/H-08/H-09/H-10 §12.22；
H-07 §12.21；H-11 §12.23），跨进程 Tier-1 集合由 GATE-13 固定，全量回归与独立复审
通过。自动进入 P4（Batch 2）。

### 12.24 P4-1 util_identity 拆分为 SID 与特权源（2026-12-07）

范围：`security-service/src/util_identity.c` 删除，新增 `util_sid.c` 与
`util_privilege.c`；`security-service/CMakeLists.txt` 源列表替换。只做文件级职责拆分，
不改变服务/安装器链接结构，静态库与 Setup 目标拆分属 P4-2/P4-3。

实现：

- `util_sid.c`：`vty_get_well_known_sid`、`vty_sid_equal`、`vty_sid_hash`、
  `vty_sid_hash_log_hex` 逐行迁移，仅保留 `service_util.h` 与 `state_crypto.h` 依赖。
- `util_privilege.c`：`vty_enable_privilege` 逐行迁移，仅保留 `service_util.h` 与
  `string.h`（`memset`）依赖。
- `service_util.h` 的公开声明在原位置未改动，调用方（`client_auth.c`、`util_acl.c`、
  `tests/test_acl.c`）无需修改。
- CMake 源列表以两个新源替换 `util_identity.c`；无重复或遗漏。

验证（均实际执行）：

- `scripts/build/build_security_service.ps1 -TestHooks -RunTests`：服务、探针、夹具与
  测试四个目标构建通过；`ctest` 1/1 PASS。
- `scripts/build/build_security_service.ps1 -Config Release -NoSign`：Release 服务、
  探针与夹具构建通过。
- `tests/service/integration.ps1`：64 项 PASS（I1–I15，含加固读回 I13–I15）。
- 仓库检索确认除设计文档中的迁移说明外，无脚本或构建文件仍引用 `util_identity.c`。

独立复审（2026-12-07，只读，审查者未参与实现）：

- 裁决：可合并（附建议）；无阻断、无严重。确认四个 SID 函数与特权函数全部保留、
  函数体等价、include 足够、CMake 无重复/遗漏、调用方无需改动。
- 建议：后续 P4-2/P4-3 把特权源收敛到 Setup 目标；日志十六进制宽度变化需同步
  调用方与测试。均属后续任务约束，不在本次修改。
- 复审记录中关于 `service_util.h` 被修改的描述不准确：该文件本次未改动，
  不影响其裁决与发现。

未覆盖 / 待决：

- 静态库 `verthys_service_runtime`/`verthys_setup_core` 与 `VerthysSetup.exe` 属
  P4-2/P4-3；本次服务目标仍链接特权源，符合迁移顺序。
- 安装/升级/卸载/回退 E2E 属 P4-5/P4 阶段门禁，本次未执行。
- 远端 CI 未触发（未推送）。

**P4-1 裁决**：通过（拆分行为等价，服务与测试目标构建、单测与集成回归均通过）。

### 12.25 P4-2 独立 VerthysSetup.exe 目标（2026-12-07）

范围：新增 `security-service/setup/setup_entry.c`（wmain：固定 DLL 搜索与错误模式后
转发 `vty_service_setup_main`）；`setup_entry.h` 补 `stddef.h` 并更新入口说明；
`CMakeLists.txt` 新增 `verthys_setup_core` 静态库（当前只含 setup 源）与
`verthys_setup` exe（输出 `VerthysSetup.exe`、独立 `setup_version.rc`、CFG hardening）；
`build_security_service.ps1` 构建、签名、复核、复制并记录 Setup 产物。服务 exe 仍按原
方式编译 setup 源，P4-3 才移除。

实现要点：

- setup 源列表提为 `VERTHYS_SETUP_SOURCES`，服务 exe 源集合等价重排，不改变行为。
- 两 target 的版本资源分别 configure；Setup 配置后恢复主服务元数据，避免后续 target
  继承安装器名称。
- Setup 与运行时核心共同链接，当前不引入 `util_acl`/`util_registry`/`util_privilege`
  的重复符号；这三者迁入 setup_core 属 P4-3。
- 构建脚本要求 `VerthysSecuritySvc.exe` 与 `VerthysSetup.exe` 均存在，签名上下文启用时
  两个 exe 分别签名并按发布者指纹复核；artifacts 增加 `setup.sha256`。

验证（均实际执行）：

- Debug `-TestHooks -RunTests`：服务、Setup、探针、夹具与测试目标全部构建，ctest 1/1；
  本地证书对两个 exe 签名并复核。
- Release `-NoSign`：全部目标构建；`VerthysSetup.exe` 版本资源
  desc=`Verthys Setup`、internal=`VerthysSetup`、original=`VerthysSetup.exe`；
  `VerthysSecuritySvc.exe` 仍为服务元数据。
- `ci/check_cfg.ps1 -Path build_security_service\Release\VerthysSetup.exe`：OK
  （functions=0x33）。
- 非提升 shell 执行 `VerthysSetup.exe /status`：退出码 3
  （`administrator privileges required`），证明入口已分发到 setup_main。
- `tests/service/integration.ps1`：64/64 PASS（I1–I15），服务行为无回归。

独立复审（2026-12-07，只读，审查者未参与实现）：

- 裁决：可合并（附建议）；无阻断、无严重、无一般。
- 建议 1：`setup_main.c` 顶部注释仍称由服务 exe 分发 → 已改为
  `VerthysSetup.exe` 直接调用并保留兼容分发表述。
- 建议 2：version.rc 变量在 Setup 配置后未复位，后续 target 可能继承 → 已在
  configure 后恢复主服务元数据，并实测两个 exe 版本资源互不污染。
- 复审未实跑 `/install`（需提升并修改系统），安装/升级/卸载/回退由 P4-5 与阶段门禁覆盖。

未覆盖 / 待决：

- `verthys_setup_core` 目前只含 setup 源；`util_acl`/`util_registry`/`util_privilege`
  迁入与服务移除 setup 源属 P4-3。
- 安装目录同包依赖、NSIS 集成与提权安装属 P4-5。
- 远端 CI 未触发（未推送）。

**P4-2 裁决**：通过（独立 Setup 产物可构建、可签名、可入口分发，服务无回归）。

### 12.26 P4-3/P4-4/P4-5 服务移除安装源与安装器切换（2026-12-07）

范围：`security-service/CMakeLists.txt`、`service_main.c`、`setup_main.c`（注释）、
`installer-hooks.nsh`、`tauri.conf.json`、`build_production.ps1`、`build_dev.ps1`、
两个 CI workflow、`tests/service/e2e-install.ps1` 与构建/部署文档。

P4-3 与 P4-4 的原子性：服务目标移除 setup 源后，`service_main.c` 对
`vty_service_setup_main` 的引用会断链，因此 CMake 与分发分支必须同次移除；
否则任一单独提交都无法构建。P4-5 的钩子迁移与本次同批完成，避免中间状态
出现“安装器调用已删除分支”的断链。

实现：

- 服务 exe 只保留 `service_main.c`、`pipe_server.c` 与运行时核心；安装/卸载/
  修复/状态子命令只由 `VerthysSetup.exe` 承担。
- `service_main.c` 删除 `setup_entry.h` 与首参 `/` 分发；任何额外参数统一返回 2，
  `--test-console` 仍先于参数拒绝处理，SCM 启动 `argc=1` 路径不变。
- 安装钩子 POSTINSTALL/PREUNINSTALL/回退全部调用
  `service-payload\VerthysSetup.exe`；`bundle.resources` 增加 Setup exe。
- 生产构建阶段 3.6 复制清单加入 `VerthysSetup.exe`；载荷目录复制、
  `-SkipService` 复用校验、最终产物预检均加入 Setup 哈希与签名复核，缺失或
  不一致即失败关闭。开发构建与两个 CI workflow 同步暂存 Setup。
- `e2e-install.ps1` 的安装/重装/卸载全部改用 Setup exe；构建、部署、配置、
  测试与安全设计文档更新为 Setup 契约。P2 历史计划文档留待 P4-7 取代标注。

验证（均实际执行）：

- Debug `-TestHooks -RunTests`：服务、Setup、探针、夹具与测试目标构建，
  ctest 1/1；Release `-NoSign`：全部目标构建。
- 服务 exe `--install`、`/install`、`/status` 均退出 2；`VerthysSetup.exe /status`
  非提升退出 3（administrator privileges required）。
- `tests/service/integration.ps1`：64/64 PASS（I1–I15），服务运行时无回归。
- `ci/gates/run_gates.ps1`：GATE-13 PASS；GATE-03 仍 FAIL，禁止符号仅
  `AdjustTokenPrivileges`、`MoveFileExW`，由 P4-6 处理。
- 修改的 PowerShell 脚本经 Parser 通过；`tauri.conf.json` JSON 与两个 workflow
  YAML 解析通过；钩子中无服务 exe 安装调用，Setup 引用 4 处。
- 用 `build_security_service\artifacts` 模拟阶段 3.6 四个文件的复制与
  `security-service.artifacts.json` 的 `setup.sha256` 比对通过。

独立复审（2026-12-07，只读，审查者未参与实现）：

- 第一轮：拒绝合并。阻断为钩子仍调用服务 exe `/install`，移除分发后安装/卸载
  断链；另指出 `e2e-install.ps1` 与文档旧契约。
- 修复：钩子、resources、构建脚本、CI、E2E 与文档全部切换 Setup；新增
  阶段 3.6 的 Setup 复制与失败关闭校验。
- 第二轮：发现新阻断——阶段 3.6 的复制清单漏 `VerthysSetup.exe`，生产构建会
  在载荷复制处必然失败。已把 Setup 加入清单并模拟复制与哈希校验通过。
- 第三轮（增量）：通过；无阻断、无严重、无一般。

未覆盖 / 待决：

- 完整 `build_production.ps1`（Tauri/NSIS/签名全链路）未执行。
- S-02/S-04/S-09/S-10 安装、卸载、升级与回退需提权干净 VM，留 P4 阶段门禁。
- GATE-03 及 S-01 导入表白名单由 P4-6 处理。
- 远端 CI 未触发（未推送）。

**P4-3/P4-4/P4-5 裁决**：通过（服务不再含安装源与分发，安装器契约切换到
`VerthysSetup.exe`，构建与回归通过；安装 E2E 留阶段门禁）。

### 12.27 P4-6 GATE-03 服务导入表白名单通过（2026-12-07）

范围：`security-service/src/util_acl.c`、`util_fs.c`、`setup/setup_acl_force.c`（新增）、
`setup/setup_main.c`、`setup/setup_internal.h`、`CMakeLists.txt`、`tests/CMakeLists.txt`。
目标：常驻服务导入表不含服务控制、特权调整、安装复制与 `MoveFileExW` 等禁止符号，
同时不削弱运行时 ACL、状态持久化与安装器所有权修复。

实现：

- `vty_acl_force_admin_full` 从运行时 `util_acl.c` 迁到 `setup/setup_acl_force.c`；
  `util_privilege.c` 只编入 `verthys_setup_core`。运行时 ACL 的
  `vty_acl_apply_path_ex`/`apply_registry_ex` 不再启用 `SeRestore`：服务以
  LocalSystem 运行，设置 owner 为自身 SID 不需要该特权。
- Setup 在管理员校验后、命令分发前调用 `vty_enable_acl_privileges`，统一启用
  `SeRestore` 与 `SeTakeOwnership`；安装器以提权管理员而非 SYSTEM 运行，改
  owner 为 SYSTEM 必须保留该能力。
- `util_fs.c` 原子写由 `MoveFileExW(REPLACE_EXISTING|WRITE_THROUGH)` 改为同句柄
  `SetFileInformationByHandle(FileRenameInfo, ReplaceIfExists=TRUE)`，临时文件以
  `GENERIC_WRITE|DELETE` 打开，重命名前 `FlushFileBuffers`，重命名后刷新父目录；
  父目录刷盘失败返回错误并注明“重命名已提交、持久性未确认”。
- 测试目标链接 `verthys_setup_core` 以取得安装器专用所有权修复函数；运行时、
  探针与夹具仍只链接运行时核心。

验证（均实际执行）：

- Debug `-TestHooks -RunTests`：全部目标构建，ctest 1/1；`test_state_store` 覆盖
  首次创建与覆盖写，`test_acl` 覆盖 ACL 应用/校验与所有权修复。
- Release `-NoSign`：全部目标构建。
- `tests/service/integration.ps1`：64/64 PASS（I1–I15，含状态持久化、ACL、
  Tier-1/Tier-2 读回与 fail-closed）。
- `run_gates.ps1 -Only GATE-03 -Enforce`：PASS，无禁止符号；GATE-13 同轮 PASS。
- B-03 负控：临时用 `System32\sc.exe` 替换 Release 服务二进制，GATE-03 FAIL 并列出
  `OpenSCManagerW`、`CreateServiceW` 等 7 个符号；恢复后哈希与 artifacts 一致，
  GATE-03 再 PASS。
- `VerthysSetup.exe /status` 非提升退出 3，Setup 入口无回归。

独立复审（2026-12-07，只读，审查者未参与实现）：

- 第一轮：拒绝合并。阻断：删除运行时 `SeRestore` 后，安装器（提权管理员）设
  owner=SYSTEM 会失败，`/install`、`/repair`、`/uninstall` 退出 INSTALL；严重：
  `FileRenameInfo` 缺少 `WRITE_THROUGH`，掉电可能回退旧状态；一般：既有
  非 SYSTEM owner 的运行时接管能力下降。
- 修复：Setup 分发前启用 SeRestore/SeTakeOwnership；重命名后刷新父目录，失败即
  返回错误；运行时 owner=SYSTEM 属自 SID 赋值，无需 SeRestore。
- 第二轮：可合并（附建议），无阻断、无严重、无一般；建议明确“重命名已提交但
  刷盘失败”的语义，已在代码注释中写明按失败处理、重试覆盖同内容。

未覆盖 / 待决：

- 提权 `/install`/`/uninstall`/`/repair` 实跑需干净 VM，与 S-02/S-04/S-09/S-10
  一并留 P4 阶段门禁。
- 非 NTFS 目录的父目录刷盘行为未实测；状态目录固定在 NTFS 本地卷。
- 完整 `build_production.ps1` 与远端 CI 未执行（未推送）。

**P4-6 裁决**：通过（服务导入表白名单收紧且无禁止符号，安装器特权与状态
持久化语义保持，B-03 负控成立）。

### 12.28 P4-7 文档取代标注与 P4 阶段门禁（2026-12-07）

P4-7 实现：

- P2 历史方案顶部标注：安装能力迁移至 `VerthysSetup.exe`、运行时协议不变，
  被 vault-boundary 05–09 与 ADR-06/ADR-15 取代；该文档随后按文档治理删除，
  IPC 契约以 `security-service/include/vty_svc_protocol.h` 为准。
- `docs/ARCHITECTURE_DECISIONS.md` ADR-003 标注 superseded by vault-boundary ADR-01；
  `docs/README.md` 索引与 `docs/ARCHITECTURE.md` 架构图同步，不再把 P2 动态加载
  列为现行。
- 阶段门禁发现 `ci/check_cfg.ps1` 在单路径调用（`& script -Path $string`）下触发
  `.Count` 异常；统一 `$Path = @($Path)` 后，单路径与数组两种调用均通过。

P4 阶段门禁全量回归（均实际执行）：

- 服务：Debug test-hooks 构建 + ctest 1/1；Release 构建；集成 64/64（I1–I15）。
- host：`cargo test` 759 passed / 2 ignored；`clippy --all-targets -D warnings` 通过。
- worker：`cargo test` 223 passed / 1 ignored；clippy 通过。
- 前端：106 个测试文件、1075 tests passed；生产构建通过；devtools-exclusion PASS。
- 门禁：GATE-01–GATE-13 全部 PASS（GATE-06 使用本地签名证书真实发布者指纹）；
  CFG 四产物 `Verthys.exe=0x12D7`、`verthys-worker.exe=0x90`、
  `VerthysSecuritySvc.exe=0x37`、`VerthysSetup.exe=0x33`。
- E2E：gateway 桌面 E2E PASS（G-14/G-02/G-05/G-13/AUDIT）；compat E2E PASS（四次
  启动，含 H-11 恢复 Full）。

独立复审（2026-12-07，只读，审查者未参与实现）：

- 裁决：可合并（附建议）；**实现通过、阶段门禁未通过**（干净 VM 安装链路与完整
  NSIS 未执行，不进入 P5）。复审确认 §12.28 未把未执行项写成通过。
- 一般：README 索引仍标 P2 现行、ARCHITECTURE 与 ADR 索引仍把动态加载列为现行 →
  已同步取代标注。
- 建议：check_cfg 修复描述按实测保留；P4-7 行补记 check_cfg；未跟踪
  `pnpm-lock.yaml` 与已跟踪 `package-lock.json` 双锁为既有刻意排除项，不在本阶段处理。
- 复审未复跑构建/测试/GATE/CFG/E2E，仅静态核对文档与代码；执行记录见本节。

未关闭项（P4 阶段门禁阻塞）：

- S-02/S-04/S-09/S-10：安装、升级、卸载、回退必须在提权干净 VM 上执行
  `tests/service/e2e-install.ps1` 与完整 NSIS 安装包；当前会话非提升
  （`VerthysSetup.exe /status` 返回 3），无干净 VM，未执行。
- 完整 `build_production.ps1`（Tauri/NSIS/签名全链路）依赖发布证书与提权环境，
  未执行。
- 远端 CI 未触发（未推送）。
- P4 门禁因此不能宣告通过，不自动进入 P5；实现与可执行回归已完成，等待提权
  干净 VM 环境补做安装链路。

### 12.29 P4 阶段门禁风险接受与 P5 启动（2026-12-07）

用户决定：当前无干净 VM，明确指示跳过 VM 验证、直接放行 P4 门禁。

审查处理：未将干净 VM 验证记录为“通过”或“已验证”，也不会修改 S-02/S-04/S-09/
S-10 的执行状态。按用户作为项目决策人的明示要求，P4 阶段门禁以“风险已接受”
放行：实现与当前环境可执行的全量回归已通过（§12.28），未执行的安装链路风险由
用户接受，记录如下。

未验证项与残余风险：

- S-02 安装、S-04 升级/回退、S-09/S-10 卸载与清理：未在提权干净 VM 执行
  `tests/service/e2e-install.ps1`，也未运行完整 NSIS 安装包。
- 可能失败的路径：Setup 载荷同目录依赖、根 CA 写入、服务 ACL/所有权修复、
  升级时旧服务恢复、卸载时密钥材料转移与根 CA 清理。
- 影响：安装/升级/卸载/回退缺陷只能在用户机器上暴露；不涉及已通过的运行时、
  导入表、门禁与 E2E 结论。

发布前复核要求（不阻断当前 P5 开发，阻断发布）：

1. 在任何对外发布前，于提权干净 VM 运行 `build_production.ps1` 生成 NSIS 包。
2. 运行 `tests/service/e2e-install.ps1` 覆盖全新安装、升级、卸载、回退。
3. 任一项失败即重开 P4 门禁并停止发布；修复后重新执行。

决策人：用户（项目所有者）；日期：2026-12-07。P5 自此启动。

### 12.30 P5-1 本地链 request_id 关联（2026-12-07）

范围：`verthys-tauri/src-tauri/src/util/security/audit_log.rs`，仅增加跨链关联
字段与生成器，不改变任何既有审计写入路径。

实现：

- `AuditEvent` 新增 `request_id: Option<String>`，`#[serde(default)]` 与空值
  跳过序列化；旧日志重序列化字节不变，HMAC 链验证兼容。
- 新增 `AuditEvent::with_request_id`、`new_request_id() -> Result<[u8;16],String>`
  （getrandom，失败返回 Err，敏感操作 fail-closed）与 `request_id_hex()`
  （32 位小写 hex）。
- request_id 非空时进入事件 JSON，因此参与 HMAC 输入；篡改该字段即链验证失败。

验证（已执行）：

- `cargo test --lib audit_log::tests`：9/9 通过（含新增 3 个）。
- `cargo test --lib`：762 passed / 2 ignored / 0 failed。
- `cargo clippy --all-targets -- -D warnings`：通过。

独立复审（只读，审查者未参与实现）：裁决可合并（附建议），无阻断与严重项。
已核验：老日志字节级兼容、request_id 参与 HMAC 且篡改可检、无敏感信息泄露、
无遗漏构造点。建议在 host 审计写入点生成并使用 request_id，并将服务请求日志
与本地链按 `(session_id, request_id)` 关联——该接线属 P5-3 范围。

K 项状态：K-11 沿用 P2b-7（网关拒绝写本地链）；K-12 的服务请求日志尚未实现，
本轮不宣称 K-12 通过，待 P5-2/P5-3 完成后按服务日志实测补记。

### 12.31 P5-2 服务请求日志与协议 v2（2026-12-07）

范围：`security-service` 协议与请求日志链、服务状态与 Setup 迁移、probe 与集成
测试；host 侧只同步 `PROTOCOL_VERSION = 2`，会签接线留给 P5-3。

实现：

- 协议 v2：新增 `AUDIT_APPEND`（命令值 9）；请求 96B（长度前缀 + magic
  `VTSA` + 版本 + 命令 + request_id/kind/result/object_hash/object_count/
  session_id/timestamp），响应 192B（128B 字段 + 64B ECDSA P-256 签名，
  签名覆盖前 128B）；magic `VTSr`。
- 请求日志：`%ProgramData%\Verthys\Audit\request.log`，记录为
  `u32 payload_len + JSON 行 + HMAC-SHA256(key, JSON 行)`；JSON 含
  `scope=request`、seq、ts、request_id、kind、result、object_hash、
  object_count、session_id、prev_hash；不含路径、口令或密钥。
- 链校验：启动枚举当前文件与 `request.log.<首条序号>`，逐文件验证 HMAC、
  文件内序号连续与 prev_hash 链接，再按首条序号排序验证跨文件 `seq+1`
  与 prev_hash 相接；当前文件非空时必须是链尾；仅当前文件时首序号必须为 1。
- 轮转：单文件 16MB、保留 8 个；当前文件原子重命名为
  `request.log.<首条序号>`，不再多步移位；命名冲突返回 fatal，rename 失败
  按可重试处理。
- 状态与密钥：`security_dir\audit_state.bin` 96B（64B payload + HMAC，
  magic `VTAU`）保存 sequence 与 last_hmac；HMAC 密钥
  `%ProgramData%\Verthys\Security\audit_hmac.key` 生产创建即应用
  `AUDIT_KEY` SDDL（仅 SYSTEM:F），启动清理 `.tmp`。
- 启动校验与失败姿态：末条与状态不一致、日志/状态缺失、密钥缺失或切换
  均写事件 3010、置内存 anomaly、注册表 `AuditAnomaly=1`，但不阻断服务
  启动；AUDIT_APPEND 返回 UNAVAILABLE，其余命令继续。
- 写入失败分级：sequence/payload/HMAC/persist/半写为 fatal；log_size、
  轮转 I/O、未写入任何字节的打开失败为可重试；连续 3 次可重试失败升级为
  anomaly 并按 ERROR 写 3005；成功后清零计数。运行时升级由
  `pipe_server.c` 的 `refresh_audit_anomaly` 补写注册表，正常路径不触碰。
- Setup 迁移：安装替换 exe 后把协议锚点 1→2（仅明确 1→2）；
  `SetupRegistryBackup` 纳入 protocol；回滚先恢复注册表再启动旧服务；
  orphan/reset-state 归档 Audit 目录。
- host：`security_service_client.rs` 的 `PROTOCOL_VERSION` 改为 2。

对 06 §2.3/2.4 的实现细化：

1. 响应由 128B 调整为 192B：128B 字段包含 status、request_id、sequence、
   server_time、prev_hash、hmac 已占满，必须另加 64B 签名；签名覆盖前
   128B，host 验签后再信任字段。
2. 轮转文件名携带该文件首条记录序号，启动按内容与名称一致性、跨文件
   序号连续性校验；允许“轮转完成但新当前文件尚未写入”的崩溃窗口。
3. `audit_state.bin` 用独立 HMAC 状态文件保存链尾，防止只删日志即回到
   旧序号；仅删最旧轮转文件与保留策略等价，不视为篡改。
4. `AuditAnomaly` 为 DWORD 注册表值，启动与运行时异常都会刷新为 1，
   重启成功加载后回到 0。
5. test-console 模式不应用密钥 ACL（临时目录归属当前用户）；生产路径
   由 `vty_write_file_atomic_acl` 在创建时应用 `AUDIT_KEY` SDDL。

验证（已执行）：

- Debug 单测：732 passed / 0 failed / 1 skipped；`test_audit_chain.c` 覆盖
  追加/重载、尾部篡改、删日志、删状态、缺密钥、轮转、轮转文件篡改、
  删中间轮转文件、头部截断、状态 HMAC 篡改、轮转崩溃窗口、非法 kind、
  连续非致命失败阈值（含成功清零与重载恢复）。
- 集成：96 passed / 0 failed；I16 删除日志后启动、I17 篡改日志、I18
  运行时连续失败刷新注册表并在重启后恢复。
- 生产 Debug/Release 构建通过；测试目录 Release ctest 1/1 passed。
- 结构：`audit_chain.c` 有效代码行约 779（总 905 − 空行 76 − 注释行 50，
  PowerShell 计数），单一“服务请求日志”领域，公开面 8 个函数，未达
  800 行预警阈值，本次为新增单一职责文件。

独立复审（只读，审查者未参与实现）：最终裁决「通过」，无阻断、严重、一般
与建议。前一轮「可合并（附建议）」的两项一般问题已修复并经增量复审确认：
运行时注册表刷新无句柄/锁问题、成功清零有回归保护、I18 覆盖运行时而非启动
刷新、恢复语义注释准确。未做 3005 事件级别的运行断言，列为人工核验项。

K 项状态：

- K-06 通过：单测删日志/删状态 + 集成 I16；事件 3010 由单测消息表验证，
  `AuditAnomaly=1` 由集成断言。
- K-07 通过：单测尾部/轮转文件/头部/状态篡改；集成 I17。
- K-15 通过：JSON `scope=request`，无路径、口令与密钥；单测断言日志内容。
- K-14 未宣称通过：ACL 单测与安装断言已就绪，当前会话非管理员令牌，
  AUDIT_DIR/AUDIT_KEY 用例 skipped；待提权环境执行或按环境限制记录风险。
- K-12 未宣称通过：服务端协议已就绪，需 P5-3 host 会签接线后按真实
  unlock/export 请求日志实测。

未覆盖：K-14 管理员 ACL 实测；K-12 真实 unlock/export 会签；3005 事件
级别的运行断言；test-console 模式不覆盖生产密钥 ACL 创建路径。

待决：K-14 在提权环境补跑，或由用户按环境限制记录风险接受（责任人：
用户/作者）。

### 12.32 P5-3 unlock/export 服务请求日志会签（2026-12-07）

范围：host 侧 `AUDIT_APPEND` 客户端、unlock（口令与恢复码）与 export
（整库导出、照片导出）接线、本地链关联字段落地；服务端协议与请求日志沿用
§12.31。

实现：

- 客户端：`security_service_client.rs` 新增 `AuditAppend`/`AuditKind` 与
  `audit_append`。请求 96B（长度、magic `VTSA`、版本、命令 9、
  request_id、kind、result、object_hash、object_count、session_id、
  timestamp、保留区），响应 192B；先校验长度/magic/版本/request_id/
  保留区，再以 HKLM 公钥验签前 128B，验签通过后才按 status 放行，非 OK
  一律返回错误。
- 会签构造：`security/audit_sign.rs` 生成 16B CSPRNG request_id 并返回
  32 位小写 hex；session_id 取会话标识 UTF-8 的 SHA-256 前 16B；
  object_hash 取资源字符串完整 SHA-256；result 0=失败、1=成功。常量
  `VTY_SVC_AUDIT_RESULT_FAILURE/SUCCESS` 同步写入
  `vty_svc_protocol.h`。
- 解锁接线：口令解锁与恢复码解锁在 worker 返回成功后立即会签，位置在
  USB 绑定、key_lifecycle 与 `VerthysSessionGuard` 之前。会签失败时清理
  会话守卫、销毁 worker 并返回“安全审计不可用”，不留下已登记绑定或已
  推进生命周期但无会话的半完成状态；会话守卫创建失败事件携带同一
  session_id/request_id，本地链可与服务日志关联。
- 导出接线：`verthys_export` 在 worker 响应后、`photo_export_start` 在
  导出任务结束后会签；`photo_export_start` 的成功、部分失败与取消都会
  记录 result。会签失败时，成功结果降级为失败（`ok=false`，错误文案
  “安全审计不可用，导出结果未确认”）；原本失败的结果保留原错误。
- 本地链：`write_verthys_audit_signed` 支持显式 session_id 与
  request_id；成功解锁、Guard 创建失败、两类导出均写入会签路径的
  session_id/request_id，服务日志 session_id 可由本地字符串复算。
- 失败姿态边界：本地链写入失败仍为既有 best-effort（K-10/P5-5 范围）；
  `state.send` 或响应解析失败时不尝试会签（未形成完整请求/响应对）。

验证（已执行）：

- host：`cargo test` 769 passed / 0 failed / 2 ignored；`cargo clippy
  --all-targets -- -D warnings` 通过；`cargo build --release` 通过。
- 服务：Release 构建与 ctest 1/1 passed；集成 102 passed / 0 failed；
  I16 新增断言 request.log 的 `scope=request`、seq 1/2、32 位
  request_id、32 位 session_id、64 位 object_hash。
- 结构：`security_service_client.rs` 有效代码约 755 行（复审测量），
  仍属单一“安全服务 IPC 客户端”职责，内核与会签共享同一协议头与传输，
  本次为同职责扩展；`photo_media_controller/export.rs` 约 877 行，处于
  800 行预警区，本次为导出职责内接线，未新增领域。
- 独立复审：首轮「修改后复审」指出的严重项（会签失败发生在 USB 绑定与
  key_lifecycle 之后）已通过调整顺序修复；复审确认原严重项消除，最终
  裁决「可合并（附建议）」，无新增阻断/严重。剩余建议为本地链失败姿态与
  锁持有窗口，前者属 P5-5。

K 项状态：

- K-12 组合验证通过：服务侧 request.log 内容实测含 request_id、seq 与
  session_id/object_hash；host 侧单测覆盖 96B/192B 布局、验签与篡改拒绝；
  接线代码审查确认 unlock/export 成功路径调用会签，失败路径按敏感操作
  失败处理。未做真实应用进程的 unlock/export 端到端：本机 HKLM 安装的
  服务仍为协议 v1（`ProtocolVersion=1`），且当前令牌非管理员，无法替换
  或启动 v2 服务。
- K-16 仅在会签不可用维度提前生效（unlock/export 失败关闭）；完整
  `QUOTA_TAKE` 与 machine_state 配额判据仍归 P5-4。

未覆盖：真实 unlock/export 端到端会签；本地链写入失败的失败姿态（P5-5/
K-10）；`state.send` 失败或响应解析失败路径的服务日志；前端对新增失败
文案的呈现。

待决：在安装协议 v2 服务的环境补跑真实 unlock/export 会签；同类失败姿态
统一到 P5-5 处理（责任人：作者）。

### 12.33 P5-4 export/unlock 持久配额（2026-12-07）

范围：`QUOTA_TAKE` 协议、服务端持久配额状态、host 预检/扣减与会签
request_id 复用；判据 K-08/K-09/K-16。

实现：

- 协议：`VTY_SVC_CMD_QUOTA_TAKE=10`，64B 固定请求（magic、version、
  command、request_id u32 前缀、12..31 保留区、request_id[16]、kind、
  reserved、amount、timestamp）；响应复用标准 128B 签名格式，retry 在
  12、remaining 在 32，nonce 回显 0。decode 校验 magic/version/command、
  保留区、kind 白名单、request_id 非零且前后缀一致、amount≤256、
  timestamp 非零；非法请求返回 BAD_REQUEST。
- 服务状态：新建 `quota_state.c/h`，独立 `quota_state.bin`
  （HMAC-SHA256），16 槽 × (kind, sid_hash) × 256 时间戳；export_starts
  3/3600s、unlock_failures 5/60s；文件缺失为空；损坏 fail-closed 并写
  事件 3001；成功扣减原子替换，写盘失败回滚并返回 INTERNAL；amount=0
  只读查询不落盘；时钟回拨不清除窗口；槽位耗尽 INTERNAL。选择独立文件
  而非扩展 `machine_rate.bin`：保持既有 96B 固定格式与已验证状态链路
  不变，配额可独立轮转/清除；与 06 §3.3 的字面差异在此记录。
- 服务接线：`service_state` 初始化、加载与清理 quota；`pipe_server`
  在客户端认证、模块授权与 fail-closed 检查之后分发 QUOTA。修复集成
  首跑暴露的首启缺口：`first_initialize` 原先只初始化 machine state，
  导致首次启动后所有配额命令 INTERNAL；现在同 key 初始化 quota 并注入
  测试时钟偏移。
- host 客户端：`security_service_client::quota_take` 构造 64B 请求、
  校验响应结构（request_id/nonce/reserved/48..63 全 0）、ECDSA P-256
  验签；仅 OK/LOCKED 为明确应答，其余状态返回错误。`security/quota.rs`
  将 Exhausted 映射为 E_GATEWAY_QUOTA 文案与 retry 秒数，将服务不可用/
  协议异常映射为失败关闭文案；拒绝详情写本地 `GatewayQuota` 事件。
- 票据与接线：`security/audit_sign.rs` 以 CSPRNG request_id 建立
  `AuditTicket`，配额请求与会签共用同一 request_id。口令解锁与恢复码
  解锁在 worker 与口令材料之前 QUOTA_TAKE(unlock_failures, 0) 预检；
  口令域认证失败后 QUOTA_TAKE(..., 1) 计入服务窗口（扣减异常只记日志，
  不改变已确定的失败响应）；`verthys_export` 在 `state.send` 前扣减；
  `photo_export_start` 在 stream grant 成功后、`run_export` 前扣减，
  拒绝时撤销 grant、结束 job 并返回失败，不留下半完成状态。

验证（已执行）：

- 服务：Debug/Release 构建通过；ctest 1/1，879 checks / 0 failed /
  1 skipped（Q1-Q9 覆盖窗口、第 4/6 次 LOCKED、查询不消耗、多扣原子、
  重启保留、损坏失败关闭、SID 隔离、时钟回拨、非法请求、槽位耗尽；
  U1 覆盖 QUOTA 编解码与全部非法字段）。
- 集成：140 passed / 0 failed；I19 实测 3 次 export 后第 4 次 LOCKED
  （retry>0）、5 次 unlock 后第 6 次 LOCKED、重启后两类配额仍 LOCKED、
  服务时钟前移 3601s 后 export 恢复、篡改 quota_state.bin 后配额
  INTERNAL 且非配额命令继续服务。
- host：`cargo test` 773 passed / 0 failed / 2 ignored；`cargo clippy
  --all-targets -- -D warnings` 通过；`cargo build --release` 通过。
- 结构：`security_service_client.rs` 仍为单一“安全服务 IPC 客户端”
  职责，本次为同职责协议扩展；`photo_media_controller/export.rs` 处于
  800 行预警区，本次仅导出职责内接线；新增 `quota_state.c`（约 490 行）
  与 `security/quota.rs`（约 90 行），职责分别为持久配额状态与配额
  错误映射，未引入桶文件或转发壳。
- 独立复审：初裁「修改后复审」列出的 4 条“阻断”均为需确认点，未给出
  可达缺陷路径。逐条核对不成立：QUOTA 在认证、模块授权与 fail-closed
  之后分发（未认证 DENIED、fail-closed UNAVAILABLE，均为失败关闭，
  `take` 不可达）；`init_fail_closed_state` 不初始化 quota 安全，原因
  同上；64B 布局由两端常量、host 单测与 I19 实测共同证明；amount=0
  在已耗尽时返回 LOCKED 由 Q1 覆盖。最终裁决「可合并（附建议）」，无
  有效阻断/严重。

K 项状态：

- K-08：export_starts 3/3600s，第 4 次 LOCKED；host 映射
  E_GATEWAY_QUOTA。服务单测 Q1/Q3、集成 I19 通过。
- K-09：配额写入独立 HMAC 状态文件，服务重启后计数保留；Q4 与 I19
  重启段通过。
- K-16：host 在 unlock/export 前调用 QUOTA_TAKE，服务不可用、签名失败
  或非 OK/LOCKED 状态一律拒绝；配额拒绝写本地链。host 单测覆盖响应
  解码/篡改拒绝，接线审查确认调用顺序。普通读取不经过配额路径，I19
  确认损坏配额下 PING 仍成功。真实应用进程端到端未执行。

未覆盖：真实应用 unlock/export 端到端（本机安装服务为协议 v1 且当前
令牌非管理员）；`QUOTA_TAKE` 自身写入服务 request.log 未实现——同一
request_id 已用于 host 会签与 `AUDIT_APPEND`，06 §2.3“QUOTA_TAKE 在
执行前记录”的日志字段未定义，未擅自扩展；配额独立关闭开关未实现，
当前通过停止服务实现失败关闭，无“无配额继续”路径。

待决：是否要求 QUOTA_TAKE 独立 request.log scope 及字段（默认判断：
下一步与 P5-5 审计失败姿态一并定义；责任人：作者）；在安装协议 v2
服务的环境补跑真实 E2E。

### 12.34 P5-5 审计失败姿态（2026-12-07）

范围：K-10（审计写入失败时敏感操作失败）与 06 §4 失败模式在网关、
解锁/恢复、导出、worker/service 路径的落地；不改服务代码与协议。

实现：

- 网关：`security/gateway/audit.rs` 拆出路径/密钥显式的
  `write_gateway_audit_at`，新增 `enforce_allowed_audit`；
  `guard.rs::finish` 对 W/S/F/U 放行审计失败返回
  `GatewayError::Denied`。拒绝与凭证审计保持 best-effort（不改变已经
  确定的拒绝结果）。
- 本地链成功记录：`verthys_controller/audit.rs` 新增
  `try_write_verthys_audit_signed`（返回 Result），原
  `write_verthys_audit_signed` 保留为告警包装。口令解锁与恢复码解锁
  在 `on_unlock_success` 后写成功记录，失败则销毁 session guard、
  `set_session(None)`、`key_lifecycle.reset_to_no_key()`、
  `gateway::on_lock`，返回“安全审计不可用，解锁已终止”；整库导出
  成功后本地链失败且 `resp.ok` 时返回“导出结果未确认”；照片导出
  成功后本地链失败且 `result.ok` 时降级为失败。
- 未确认路径：新增 `record_unlock_unconfirmed`（口令/恢复解锁）与
  `record_export_unconfirmed`（整库导出），在 worker 通信或响应解析
  失败时提交服务失败会签（`append_unlock_failure_with` /
  `append_export_with(..., false)`）并写本地链失败记录，两链同一
  request_id；会签失败只告警，不改变原失败结果。解锁/恢复在通信或
  解析失败时销毁 worker，避免留下未审计的已解锁进程。
- 服务/配额：服务 `AUDIT_APPEND` 失败返回 UNAVAILABLE/INTERNAL、
  `QUOTA_TAKE` 在状态损坏或不可用时失败关闭，host 侧均按敏感操作
  失败处理（P5-3/P5-4 已实测）；本轮无服务代码变更。
- 文档：06 §2.3 明确 `QUOTA_TAKE` 在执行前持久化到服务配额状态，
  host 本地链记录配额结论；Batch 2 的 `request.log` 只承载
  `AUDIT_APPEND`，两者以同一 request_id 在 host 侧关联，不新增
  quota scope（若需服务侧独立关联另立协议版本）。§4 补充本地链失败
  的具体降级行为。

验证（已执行）：

- host：`cargo test --lib` 775 passed / 0 failed / 2 ignored；
  `cargo test --all-targets` 通过；`cargo clippy --all-targets
  -- -D warnings` 通过；`cargo clippy --all-targets --features
  e2e_gateway -- -D warnings` 通过；`cargo build --release` 通过
  （5m39s）。新增 2 个网关单测：`allowed_audit_failure_denies_command`、
  `audit_write_to_unwritable_target_fails`。
- 服务：Debug `ctest` 1/1 通过；`tests/service/integration.ps1`
  140 passed / 0 failed（服务代码未改，复跑确认无回归）。
- 结构：`security/gateway/guard.rs` 有效行约 1000（预警区），本次为
  网关放行路径内同职责接线，未新增职责；`photo_media_controller/
  export.rs` 有效行约 944（预警区），本次为导出职责内失败姿态；
  其余触及文件均低于 800 行；未新增文件、未新增桶文件或转发壳。
  行数统计排除空行与以 `//`、`/*`、`*` 开头的行。
- 独立复审：初裁「修改后复审」，列出的 3 条“严重”均为实现描述，
  未给出可达缺陷路径。逐条核对：`enforce_allowed_audit` 拒绝映射由
  单测覆盖；`finish` 仅对 W/S/F/U 生效；`try_write_verthys_audit_signed`
  错误由调用方处理。2 条建议不成立：整库导出本地链失败且 `resp.ok`
  时已返回失败（transfer.rs L194-199）；照片导出本地链失败且
  `result.ok` 时已置 `ok=false`（export.rs L342-345）。1 条一般成立
  并修复：worker 通信/响应解析失败路径未清理可能已解锁的 worker，
  已在口令解锁与恢复码路径补 `set_session(None)`。最终裁决
  「可合并（附建议）」，无有效阻断/严重。

K 项状态：

- K-10：网关放行审计失败 → 拒绝执行（单测）；unlock/export 成功
  记录失败 → 操作失败（代码路径审查 + 本地链错误上抛单测）；服务
  请求日志/配额失败关闭沿用 I16–I19。真实磁盘故障注入的桌面 E2E
  未执行。

未覆盖：真实应用 unlock/export 端到端与磁盘/权限故障注入（本机安装
服务为协议 v1 且当前令牌非管理员）；服务侧未新增独立 quota
request.log scope（已在上文定义为 host 侧关联，若需服务侧关联需协议
版本升级）。

待决：无（QUOTA_TAKE 记录语义已定义）；在安装协议 v2 服务的环境补跑
真实 E2E 归 P5-6/P6。

### 12.35 P5-6 声明校验与 P5 阶段门禁（2026-12-07）

范围：K-17 声明校验、08 §7.1 验收声明、P5 阶段门禁全量回归与独立
复审；不改变 P5-1 至 P5-5 的实现与协议。

声明校验：

- 全仓检索 `零口令`：21 处命中全部位于 00/01/06/08/09，均为 Batch 3
  延期、边界声明或“不得宣称”约束，无“已实现 host 零口令”表述；
  00 ADR-07 的“host 内存不出现口令字符串”是 Batch 3 目标，其前置
  条件明确“若 host 仍有代码路径读取或持有容器口令，本决策不成立”。
- 08 新增 §7.1 P5 验收声明：K-01/K-02/K-03/K-04 标注未通过/不适用；
  K-06/K-07/K-15 通过；K-08/K-09/K-16 组合通过；K-10 组合通过；
  K-11 沿用 P2b-7；K-12 组合通过；K-13 代码审查通过；K-14 未验证、
  不宣称；K-17 通过。声明同时明确服务请求日志只证明请求/响应，不是
  权威动作日志；真实 unlock/export E2E 未执行。
- 08 P5-6 行与阶段门禁行同步写明未执行项与“有条件通过”，不再出现
  “全部通过”覆盖未执行 E2E 的表述。

P5 阶段门禁全量回归（均实际执行）：

- host：`cargo test --lib` 775 passed / 0 failed / 2 ignored；
  `cargo test --all-targets` 通过；`cargo clippy --all-targets
  -- -D warnings` 通过（含 `e2e_gateway` 特性）；`cargo build
  --release` 通过。
- worker：`cargo test` 223 passed / 0 failed / 1 ignored；`cargo
  clippy --all-targets -- -D warnings` 通过。
- 前端：`pnpm test` 106 文件 / 1075 tests passed；`pnpm build` 通过，
  devtools-exclusion PASS。
- 服务：Debug/Release 构建通过；ctest 两配置各 1/1 通过；
  `tests/service/integration.ps1` 140 passed / 0 failed。
- 门禁：`ci/gates/run_gates.ps1 -Enforce`，GATE-01–13 全 PASS
  （GATE-06 使用本机发布证书 SHA-256 `cbb8aac9…849`，与
  `build/security-service/security-service.artifacts.json` 记录一致）。
- 桌面 E2E：`compat-host.ps1` PASS（WebView2 首次/重启缓存、IME、
  Restricted 提示与 `E_GATEWAY_RESTRICTED`、`HardeningDegraded`、
  恢复 Full）。`gateway-host.ps1` 失败：驱动返回“安全服务不可用，
  操作已拒绝”（`security/quota.rs` 的 `QuotaDenied::Unavailable`）。
  原因为本机安装服务为协议 v1、host 为协议 v2，`QUOTA_TAKE` 被服务
  拒绝，属于设计上的失败关闭与 host/service 同版本发布约束，不是本
  阶段代码缺陷；该失败同时验证了 v1 服务下敏感操作拒绝路径。

K 项终态（P5 范围 K-06 至 K-17）：

- K-06、K-07、K-08、K-09、K-11、K-12、K-15、K-16、K-17：通过（含
  组合验证）。
- K-10：组合验证通过（网关单测 + 失败路径审查）；真实磁盘故障注入
  未执行。
- K-13：代码审查通过（复用 `E_GATEWAY_QUOTA` 既有错误提示，无新增
  弹窗组件）。
- K-14：未验证、不宣称；ACL 用例在本机非管理员令牌下 skipped，需在
  管理员安装环境补跑。

独立复审（2026-12-07，只读，审查者未参与 P5 实现）：

- 裁决：有条件通过。未发现可复现的代码缺陷或虚假“通过”声明；确认
  K-14 与协议 v2 真实 E2E 必须作为残余项转 P6，不能视为全量完成。
- 严重发现 2 条均指向“P5 阶段门禁全部通过”与未执行 E2E 的表述冲突；
  已把 08 阶段门禁行改为“有条件通过”并列出未执行项，发现处置完毕。
- 其余为核验描述（Batch 3 边界、K-17 依据、GATE 记录），无需改动。
- 复审未复跑构建/测试/E2E，执行记录以本节为准。

残余验证项（转 P6，发布前必须闭合）：

1. 在提权环境安装协议 v2 服务后，运行真实 unlock/export 端到端，
   覆盖 K-12/K-16 与 gateway 桌面 E2E。
2. 在管理员/服务以 SYSTEM 运行的环境补跑 K-14 ACL 实测（密钥文件仅
   `SYSTEM:F`，同用户不可读）。
3. 以真实磁盘/权限故障注入验证 K-10 的桌面行为（当前为单测 + 路径
   审查）。

未覆盖：协议 v2 服务的真实安装与 E2E（本机服务 v1、当前令牌非管理
员）；K-14 管理员 ACL；远端 CI 未触发（未推送）。

待决：无新增；上述残余项归 P6 收口与发布前复核。

### 12.36 P6 收口与阶段门禁（2026-12-08）

> 本节保留管理员环境前的 P6 初版记录与当时的未执行项；协议 v2 服务
> 安装后的残余项闭合、缺陷修复与最终矩阵见 §12.37。

范围：Batch 1/2 收口回归、性能对比、发布预检、文档同步、测试后门
清除与独立复审；不改变实现代码与协议。

本轮 E2E（均实际执行）：

| 脚本/动作 | 结果 | 覆盖 |
| --- | --- | --- |
| `tests/e2e/product.ps1 -BuildDir build_test` | PASS（1/1） | C API 建库→记录→模块→锁→口令解锁→导出→导入→恢复码（E2E-01 核心链、E2E-15/16 部分） |
| `tests/e2e/recovery-reseal.ps1` | PASS（3/3） | 换机恢复重绑、旧口令拒绝、keyfile 缺失拒绝（E2E-16/17） |
| release worker 独立启动 | exit=0xE02，`DIR_MISMATCH` | E2E-04 父进程拒绝 |
| `tests/e2e/compat-host.ps1` | PASS | WebView2/IME、Restricted 提示与 `E_GATEWAY_RESTRICTED`、`HardeningDegraded`、恢复 Full（E2E-13/20） |
| `tests/e2e/gateway-host.ps1` | FAIL（环境） | 本机安装服务协议 v1，`QUOTA_TAKE` 被拒，失败关闭；未到达用例断言 |
| `tests/e2e/rotate-host.ps1` | FAIL（环境） | 创建/锁定/恢复码解锁链到达，`unlock_recovery` 被 `QUOTA_TAKE` 拒绝；轮换未执行 |
| `tests/e2e/worker-smoke.ps1` | FAIL（预期） | release worker 拒绝 pwsh 父进程（`DIR_MISMATCH`/0xE02），脚本不能直连生产 worker |

工件处置（未改源码）：debug host 用本机 `CN=Verthys` 证书重签；
debug worker 以 `build_test` test-hook 核心重建并放到宿主 dev 路径。
签名/父校验与状态隔离因此恢复；gateway 与 rotate 的最终阻塞均为本机
服务协议 v1，不是代码缺陷。

性能（`tests/perf/run.ps1`，6/6 通过）：

| 指标 | P0 基线 | P6 当前 | 变化 |
| --- | --- | --- | --- |
| api scan 10k | 157 ms | 157 ms | 0% |
| api export 1k | 156 ms | 172 ms | +10.3%（≤20%） |
| chunk seal+open 128 MiB | 未归档同口径 | 172 ms（744.2 MiB/s） | 归档为 P6 基线 |
| vault open max | 未归档同口径 | 94 ms | 归档为 P6 基线 |
| module switch max | 未归档同口径 | 79 ms | 归档为 P6 基线 |
| blake3 16 MiB×8 | 未归档同口径 | 94 ms（1361.7 MiB/s） | 归档为 P6 基线 |
| import block batch | 未归档同口径 | 171 ms（187.1 MiB/s） | 归档为 P6 基线 |

P0 只归档了 scan/export 两项同口径数值；其余项的历史
`build_test/Testing/Temporary/LastTest.log` 为不同运行口径（整包
ctest，非 `perf` 过滤），不作为劣化比较基准。当前 6/6 通过并作为
P6 归档基线，发布前复测不得劣化 20%。

发布预检与后门清除：

- `ci/gates/run_gates.ps1 -Enforce`：GATE-01–13 全 PASS（13/13，
  GATE-06 使用本机发布证书 SHA-256 `cbb8aac9…849`）。
- GATE-08/GATE-10：release 无测试后门与绕过字符串。
- GATE-02/07/09：release 无 `verthys.dll`，worker `.vsec/.rhat`
  完整。

E2E 矩阵终态（P6）：

| 编号 | 状态 | 证据/限制 |
| --- | --- | --- |
| E2E-01 | 部分 | product E2E 核心链 PASS；宿主全流程受服务 v1 阻塞 |
| E2E-02 | 组合 | 网关 grant 单测 + P2 历史桌面；本轮 gateway E2E 被服务 v1 阻断 |
| E2E-03 | 组合 | 同上；已解锁边界未重跑 |
| E2E-04 | 通过 | release worker exit=0xE02（本轮实测） |
| E2E-05 | 通过 | GATE-02/07：release 无 `verthys.dll` |
| E2E-06 | 未执行（VM 类） | 用户指示无 VM 放行，风险接受，不记为通过 |
| E2E-07 | 组合 | I19 + host quota 单测；真实第 4 次导出受服务 v1 阻断 |
| E2E-08 | 组合 | 服务单测 + I17；本地链篡改由审计单测覆盖 |
| E2E-09 | 未执行（VM 类） | 用户指示无 VM 放行，风险接受 |
| E2E-10 | 通过（组合） | host 读回（rotate-host 日志）+ worker/service 读回（P3/I13） |
| E2E-11 | 组合 | worker lifecycle 单测 + P1 历史；宿主实链路受服务 v1 阻断 |
| E2E-12 | 未执行 | 锁库销毁 worker 进程（`workerDestroy`），无 K_c/MDEK 驻留；未做内存扫描工具验证 |
| E2E-13 | 通过 | compat E2E IME 输入 `你好` |
| E2E-14 | 未执行 | 1 万张导入/浏览/100 张导出未跑；相关路径/配额由单测覆盖 |
| E2E-15 | 部分 | 创建/锁定/恢复码解锁到达；轮换受服务 v1 阻断；core rotate 测试通过 |
| E2E-16 | 通过（核心链） | recovery-reseal 3/3 PASS；宿主恢复码解锁受服务 v1 阻断 |
| E2E-17 | 通过（核心链） | reseal 用例 PASS；原生确认沿用历史证据 |
| E2E-18 | 未执行（VM 类） | 用户指示无 VM 放行，风险接受 |
| E2E-19 | 组合 | GATE-09 完整性有效 + P1 历史篡改 KILL；本轮未重做 patch KILL |
| E2E-20 | 通过 | compat E2E Restricted/拒绝/审计 |
| E2E-21 | 组合 | path grant 单测 + P2 历史桌面；本轮受服务 v1 阻断 |
| E2E-22 | 组合 | stream grant 单测 + P2 历史桌面；本轮受服务 v1 阻断 |
| E2E-23 | 组合 | I16 request_id/seq/HMAC；真实宿主会签受服务 v1 阻断 |
| E2E-24 | 组合 | 网关配额单测 + I19；真实混合 UI 未跑 |
| E2E-25 | 通过 | GATE-08/10 扫描无绕过字符串 |

文档同步：

- README 状态更新为 P0–P5 已实施、P6 当前环境收口、Batch 3 延期。
- 08 §8 增补 P6 执行结果列与阶段裁决；P5 验收声明维持。
- 09 本节记录 P6；06 §2.3 的 `QUOTA_TAKE` 语义已在 P5-5 明确。
- 宿主零口令仍全部标注 Batch 3，无过度声明（K-17 结论不变）。

独立复审（2026-12-08，只读，审查者未参与 P6）：

- 裁决：有条件通过。确认未执行 E2E 未被写成通过，性能未混用不同
  口径，README 状态准确。
- 必须修正的 3 处表述：08 §8.1/§8.2 的 VM 项未明确“不记为通过”、
  §8.3 完成定义与“有条件通过”存在张力。已分别补“未执行/不记为
  通过”，并明确方案整体不宣称已按 §11.1/§11.2 全部完成。
- 其余为核验描述，无需改动。复审未复跑构建/测试/E2E。

P6 阶段门禁裁决：**有条件通过**。当前环境可执行的全量回归、
GATE-01–13、性能与兼容 E2E 通过；宿主级协议 v2 E2E、K-14 ACL、
E2E-14、E2E-12 与安装链未执行，按用户无 VM 指示与残余项风险接受，
不记为已验证；方案整体完成未达到 11.1/11.2 的全部实机条件。

残余验证项（发布前必须闭合）：

1. 提权安装协议 v2 服务后，重跑 gateway/rotate 与宿主 unlock/export
   链路（覆盖 E2E-01/02/03/07/11/15/16/21/22/23/24）。
2. 管理员/服务以 SYSTEM 运行环境补跑 K-14 ACL。
3. 万张照片主流程（E2E-14）与锁后内存扫描（E2E-12）。
4. E2E-06/09/18 安装与换机场景按用户指示风险接受，仍须在发布前
   的干净 VM 复核；未执行不等于已验证。

未覆盖：本机服务协议 v1（当前令牌非管理员）导致的宿主 E2E；K-14
管理员 ACL；E2E-12/14；远端 CI 未触发（未推送）。

待决：无新增；残余项归发布前复核。

### 12.37 P6 残余项闭合：协议 v2 服务 E2E、K-14 与缺陷修复（2026-12-08）

前提：用户提供提权管理员令牌（elevated=True）。本机已安装服务为
协议 v1；本轮安装本地构建并以 `CN=Verthys`
（SHA-256 `cbb8aac9…849`）签名的协议 v2 服务（local profile，
`REQUIRE_SERVICE_SIG=OFF`），安装后 `/status` 显示
`Protocol version: 2` 且服务运行；v1 二进制与注册表备份在
`build/service-v1-backup-20261208-023152`。

缺陷修复（真实 E2E 首次驱动发现）：

- 阻断：`security_service_client.rs::decode_quota_response` 把
  `raw[48..]` 当作保留零区，实际包含 64..127 的 ECDSA 签名，导致
  host 对真实签名配额响应一律返回“安全服务配额响应格式无效”，
  unlock/export 全部失败关闭。此前的单测夹具把签名区留空，未能
  发现。修复为只校验 48..63，并让单测在 64..127 填充非零签名；
  host 775 tests / 0 failed / 2 ignored、clippy（默认与 e2e_rotate）、
  Release 构建均通过。
- 构建元数据：`build_security_service.ps1` 的 artifacts.json 仍写
  `protocolVersion = 1`，改为 2 并重建产物。
- 测试夹具：审计清理只接受 `pid-<pid>`，P5-3 的会签会话为
  `pid-<pid>-<后缀>`，已放宽为前缀匹配；`integration.ps1` 的
  `Get-RealStateSnapshot` 在 catch 内误用 `$_`（变成 ErrorRecord），
  已先捕获文件名；rotate E2E 在非交互桌面下无法点击原生确认，新增
  仅 `debug + e2e_rotate` 且设置 `VERTHYS_E2E_ROTATE` 时生效的测试
  确认器（release 不编入，GATE-08/10 仍 PASS）。

E2E（真实桌面/真实服务 v2，均实际执行）：

- `gateway-host.ps1`：PASS（G-14 保存对话框、G-02 无手势解锁拒绝、
  G-05/G-13 原生确认取消、AUDIT 审计；真实 WebView2 IPC）。
- `rotate-host.ps1`：PASS（create/add_record、普通会话轮换拒绝、
  module_enable、lock、unlock_recovery、module-locked、cancel、
  run/abort、run/commit、keyfile attach）。
- `product.ps1`、`recovery-reseal.ps1`、`compat-host.ps1`：沿用
  §12.36 的 PASS。
- worker 父校验：release worker 独立启动 exit=0xE02
  （`DIR_MISMATCH`）。

K-14（管理员 ACL 实测）：

- `%ProgramData%\Verthys\Security\audit_hmac.key` 所有者
  `NT AUTHORITY\SYSTEM`，DACL 仅 `SYSTEM FullControl`；提权
  Administrator 读取被拒绝；`integration.ps1` I0 快照记录
  `audit_hmac.key:unreadable`。K-14 通过。
- 服务签名私钥 `service_signing.key` 允许 Administrators 读；管理员
  属 A3 范围，不影响 K-14 的审计 HMAC 密钥结论。

K-12/E2E-23（真实双链关联）：

- 服务 `request.log` 新增 seq 2..5 的 `scope=request` 记录，含
  request_id、session_id、object_hash、prev_hash；本地链存在同一
  request_id 的 `VerthysUnlock` 成功记录，例如
  `5bd4cac4…a787a8`、`89390829…024051`、`e1e6b942…7da0e`。
- 会签只证明请求/响应，不证明动作；结论与 ADR-17 一致。

E2E-12：rotate E2E 的 `lock` 步骤执行 `verthys_lock` +
`worker_destroy` 并通过，worker 进程随锁库销毁，无 K_c/MDEK 驻留
进程可扫描；未使用独立内存扫描工具。

最终 E2E 矩阵（替代 §12.36 初版）：

| 编号 | 状态 | 证据/限制 |
| --- | --- | --- |
| E2E-01 | 通过（组合） | product E2E 核心链 + gateway 真实解锁 + rotate 创建/锁定；宿主导出成功路径由核心链覆盖，确认取消由 G-05 覆盖 |
| E2E-02 | 通过 | gateway G-02：无 dialog_grant 解锁返回 `E_GATEWAY_GRANT` |
| E2E-03 | 通过 | gateway G-14 真实文件对话框 + 随后 unlock 成功 |
| E2E-04 | 通过 | release worker exit=0xE02（`DIR_MISMATCH`） |
| E2E-05 | 通过 | GATE-02/07：release 无 `verthys.dll` |
| E2E-06 | 未执行（VM 类） | 用户指示无 VM 放行，风险接受，不记为通过 |
| E2E-07 | 组合 | I19 + host quota 单测；真实第 4 次导出未驱动（需交互确认） |
| E2E-08 | 组合 | 服务单测 + I17；本地链篡改由审计单测覆盖 |
| E2E-09 | 未执行（VM 类） | 用户指示无 VM 放行，风险接受 |
| E2E-10 | 通过（组合） | host 读回（rotate-host 日志）+ worker/service 读回（P3/I13） |
| E2E-11 | 组合 | worker lifecycle 单测 + rotate 的 lock/unlock_recovery 实链路 |
| E2E-12 | 通过（进程销毁） | rotate `lock` 步骤执行 `verthys_lock` + `worker_destroy`；未用内存扫描工具 |
| E2E-13 | 通过 | compat E2E IME 输入 `你好` |
| E2E-14 | 组合 | `api_perf_scan_export` 10k 扫描/1k 导出 + 10k 上限单测；真实照片 UI 流程未跑 |
| E2E-15 | 通过 | rotate E2E 的 run/abort、run/commit、cancel、keyfile 全部 PASS |
| E2E-16 | 通过 | recovery-reseal 3/3 + rotate `unlock_recovery` 成功 |
| E2E-17 | 通过 | reseal 核心链 PASS + gateway 原生确认取消（G-05/G-13） |
| E2E-18 | 未执行（VM 类） | 用户指示无 VM 放行，风险接受 |
| E2E-19 | 组合 | GATE-09 完整性有效 + P1 历史篡改 KILL；本轮未重做 patch KILL |
| E2E-20 | 通过 | compat E2E Restricted/拒绝/审计 |
| E2E-21 | 通过 | gateway G-02/G-14 覆盖 path/dialog grant 拒绝与放行 |
| E2E-22 | 组合 | stream grant 单测 + P2 历史桌面；本轮未重跑换绑桌面用例 |
| E2E-23 | 通过 | 服务 request.log 与本地链同 request_id 实测匹配 |
| E2E-24 | 组合 | 网关配额单测 + I19；真实混合 UI 未跑 |
| E2E-25 | 通过 | GATE-08/10 扫描无绕过字符串 |

独立复审（2026-12-08，只读，审查者未参与本轮修复）：

- 裁决：有条件通过，无阻断/严重。确认配额解码仍逐项校验
  magic/version/request_id/nonce/保留字段，修复只把签名区交给
  `verify_signature`；`E2eRotateConfirmer` 受 debug + e2e_rotate +
  环境变量三重限制，release 不编入。
- 一般：配额解码需明确其余字段仍受校验 → 已补注释说明 0..48 逐项
  校验、48..63 为零、64..127 交给签名验证。
- 建议：确认器注释需写明 release 不编入 → 已补。
- 复审未复跑构建/测试/E2E，执行记录以本节为准。

P6 门禁最终裁决：**有条件通过**。除 E2E-14 的真实照片 UI 负载链路
（1 万张导入/浏览/100 张导出/分类）与 E2E-06/09/18 的 VM 安装链外，
K-06 至 K-17、宿主协议 v2 E2E、K-14、性能、GATE-01–13 与独立复审
均通过。E2E-14 以数据面 10k 扫描/1k 导出与 10k 上限单测组合覆盖，
未跑真实照片 UI；VM 项按用户指示风险接受，不记为已验证。发布前必须
补跑 E2E-14 UI 与干净 VM 安装链。

验证（均实际执行）：

- host：775 tests / 0 failed / 2 ignored；clippy（默认与 e2e_rotate）
  通过；Release 5m50s 通过。
- 服务：协议 v2 安装成功；`integration.ps1` 140 passed / 0 failed
  （I0 记录真实状态未被污染）。
- 门禁：GATE-01–13 全 PASS（13/13）。
- 真实 E2E：gateway PASS、rotate PASS、product/recovery/compat PASS。

未覆盖：E2E-14 真实照片 UI；E2E-06/09/18 干净 VM；远端 CI 未触发。

待决：无新增；上述归发布前复核。

### 12.38 E2E-14 万张导入吞吐根因修复：60s 看门狗终止批量锚点会话（2026-12-08）

触发：E2E-14 1 万张实跑在约 1200 张后由 ~49ms/张退化到 ~470ms/张；
用户要求立即停止跑批、按根因修复后重跑。

根因（运行时插桩 + 代码追踪，插桩已移除）：

- 修复前 1300 张：前 1024 张 50.0s（~49ms/张），到 1280 张墙钟
  84.2s；`flush_chunk_buffer` 累计 3.8s→27.7s；worker 内单条
  `Verthys_AddRecords` 380–530ms，而 C 层 repo 提交分段 <100ms、
  worker 暂存解析与 IPC <1ms。
- `verthys_import_begin` 的一次性 60s 看门狗调用
  `bulk_import_commit`，在导入仍进行时结束了 C 层 `defer_anchor`
  会话；此后每次保存都执行 TPM 见证轮换（本机 ~0.4–0.6s），
  吞吐跌至 ~2 张/s。1200 张跑批 58.8s 未跨过 60s，故此前未见退化。

修复：

- 看门狗改为每 60s 调用既有 `flush` op（`Verthys_Flush` →
  `vty_vault_save` + `vty_vault_bulk_flush`：提交锚点、重置窗口、
  保留推迟会话），以 `import_id` 守卫确保旧任务不服务新会话；
  循环在会话结束/锁定时退出，收口仍由 end/lock 的 Commit 负责。
- 保留跨照片 meta 攒批（64 张/批）与批量会话锚点代数上限 4096；
  30s 时间上限不变。G0A2 测试钩子只允许调低代数上限（钳制在
  4096，0 恢复），未导出到 DLL。
- 安全边界不变：活跃写入期 C 层每 30s 强制推进锚点；空闲期宿主
  每 60s Flush 推进；flush 提交失败按 C 层既有语义清除会话并锁定
  （fail-closed），不会留下静默滞后。

验证（实际执行）：

- 修复后 1300 张：1280 张 62.6s（~49ms/张），chunk 累计 4.8s，
  仅一次 flush 造成 149ms 单次延迟；E2E PASS。
- E2E-14 最终：10,000 张导入窗口 16:53:39–17:01:55 = 496s
  （~49.6ms/张），浏览 100、导出 100（分类清单，导出目录 100 文件）、
  锁定全部 PASS；整轮墙钟 ~17.1 分钟。最终 host（含 import_id
  守卫）以 50 张冒烟与 host 单测覆盖，10k 在守卫前同一修复路径上
  执行。
- core：`ctest --test-dir build -C Release` 3/3 通过（主测试
  293.82s，含 G0A2 代限/时限/崩溃注入）；host：777 passed /
  0 failed / 2 ignored；clippy 默认与 e2e_photo 通过。

独立复审：只读子代理 + 主审逐行复核；确认 `flush` 保留
`defer_anchor`（core `g0a2_flush_keeps_session` 覆盖）、30s/60s
窗口边界、import_id 守卫与 fail-closed 路径；无阻断/严重。

未覆盖：E2E-06/09/18 干净 VM（按用户指示风险接受）；远端 CI 未触发。



