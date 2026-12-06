# 09 — 评审记录与复审结论

> 本文件记录方案的评审输入、两轮修订、实施前复审清单与未决项。评审结论只对已声明范围负责

---

## 1. 评审角色

| 角色 | 关注点 |
| --- | --- |
| 架构 | 边界是否收敛、是否引入新组件、长期维护成本 |
| 安全 | 攻击链是否闭合、失败姿态是否关闭、残余风险是否诚实 |
| Windows 平台 | WebView2 兼容、mitigation 可用性、服务与驱动生命周期 |
| 构建与发布 | 静态链接、签名、门禁、安装与回滚 |
| 可维护性 | 策略是否单点、文档是否可执行、是否可长期演进 |

评审输入：项目方两轮评审意见，以及本方案输出前的逐文档自查。未引入外部未提供的评审结论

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

结论：见第 5 节。方案内部无阻断性缺陷、无未消解冲突，可进入实施

## 3. 四个前提的落实位置

| 前提 | 落实文档 | 落实方式 |
| --- | --- | --- |
| worker 父进程校验 | 02 | 启动状态机前置，五项校验，失败 0xE02 |
| unlock 敏感化 | 03 | dialog_grant + 授权矩阵 + 审计 |
| 边界补“同用户静默解锁” | 01 | 不能防清单第一条 |
| mitigation 分级 fail-closed | 04 | 三进程矩阵，Tier-1 失败即退出 |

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

未核对或不作为事实依据的内容：

- 容器格式与 KDF 细节不作为本方案修改对象
- 内核驱动内部实现不作为本方案修改对象
- Tauri 框架对应用命令的默认 ACL 行为以实施时官方文档与集成测试为准

## 5. 复审清单

### 5.1 决策覆盖

| 检查项 | 结果 |
| --- | --- |
| 六项结构决策均有对应文档 | 通过 |
| 四个前提均有落实位置 | 通过 |
| 被否方案均有理由 | 通过 |
| 冲突消解表覆盖已识别冲突 | 通过 |

### 5.2 文档一致性

| 检查项 | 结果 |
| --- | --- |
| README 索引的 9 份文档全部存在 | 通过 |
| 错误码一致：`E_GATEWAY_*`、0xE02–0xE06、0xE10 | 通过 |
| 配额阈值一致：50,000 / 3 / 10 / 5 / 100 | 通过 |
| 文件名一致：`verthys_core_static.lib`、`VerthysSetup.exe`、`policy.toml` | 通过 |
| 协议命令一致：`AUDIT_APPEND`、`QUOTA_TAKE` | 通过 |
| 门禁编号一致：GATE-01–08、B-01–08 | 通过 |
| 验收编号唯一：W/G/H/S/K/B/E2E 前缀不重叠 | 通过 |

### 5.3 已消解的冲突

| 冲突 | 消解 |
| --- | --- |
| host 启用 ACG 与 WebView2 JIT | host 不设 ACG，Tier-1 集合按 04 |
| 服务拆分与运行时驱动通信 | 只移出安装能力，IOCTL 保留 |
| unlock 安全与自动解锁体验 | dialog_grant + 启动后一次显式点击 |
| `worker_init` 由前端调用却被归为内部类 | 调整为元数据类，全部审计 |
| `photo_export_*` 未归类 | 归入敏感类 |
| `check_disk_space`/`user_file_stat` 被过度分类 | 归入元数据类 |
| 05 协议清单缺少 `QUOTA_TAKE` | 已补齐 |
| `worker_init` 的 `dllPath` 参数与静态链接冲突 | 02 与 08 增加参数收敛任务 |

### 5.4 可执行性

| 检查项 | 结果 |
| --- | --- |
| 每项决策有文件位置 | 通过 |
| 每项任务有完成判据 | 通过 |
| 每条验收有步骤与期望 | 通过 |
| 每个阶段有回滚方式 | 通过 |
| 未引入新进程、内核组件、原生渲染、TPM | 通过 |

### 5.5 失败姿态

| 检查项 | 结果 |
| --- | --- |
| 父进程校验失败不产生协议输出 | 通过 |
| Tier-1 mitigation 失败即退出 | 通过 |
| 策略缺失即拒绝 | 通过 |
| 审计写入失败时敏感操作失败 | 通过 |
| 配额服务不可用时敏感操作失败 | 通过 |

## 6. 未决项

以下事项不构成文档冲突，但必须在对应阶段开始前确认：

| 编号 | 事项 | 默认判断 | 确认角色 |
| --- | --- | --- | --- |
| O-01 | 配额阈值 50,000 / 3 / 10 / 5 / 100 | 采用默认值，灰度后调整 | 产品 |
| O-02 | SignaturePolicy 切换阻断的时间点 | 连续两个发布周期审计无阻断后切换 | 安全 + 平台 |
| O-03 | ExtensionPointDisable 对输入法的实际影响 | 验收通过则保留 Tier-1；不通过修订 ADR 降级 | 平台 |
| O-04 | Setup 旧安装路径保留周期 | 一个发布周期 | 发布 |
| O-05 | 性能回退阈值 20% | 超过需评审记录并给出优化任务 | 架构 |
| O-06 | 服务链滚动大小 16MB × 8 | 按实际事件量调整 | 后端 |

## 7. 复审结论

- 方案内部无阻断性缺陷
- 方案内部无未消解的决策冲突
- 所有设计项都有可执行的文件位置、完成判据与验收用例
- 残余风险已在 `01-threat-model.md` 第 6 节逐条声明，无“能防”与“不能防”混写
- 未引入超出项目约束的架构组件

结论：可进入实施。实施前置条件为 O-01 至 O-06 的对应确认

## 8. 变更控制

任何偏离本方案的修改必须走以下流程：

1. 在 `00-decisions.md` 提交决策变更，写明背景、方案、被否方案、后果、反证条件
2. 同步修改所有受影响的下游文档与验收用例
3. 在本文件追加变更记录：日期、变更编号、变更内容、批准角色、影响范围
4. 若变更触碰 GATE 门禁或安全不变量，必须重新执行本文件第 5 节复审清单
5. 未完成上述流程的代码变更不得合入

## 9. 复审记录表

| 轮次 | 日期 | 范围 | 结论 | 备注 |
| --- | --- | --- | --- | --- |
| R1 | 2026-12-06 | 六项初稿 | 需补四个前提 | 见第 2 节 |
| R2 | 2026-12-06 | 修订稿 | 可实施 | 修正 host ACG 与 CFG 结论 |
| R3 | 2026-12-06 | 生产方案全量 | 可实施 | 未决项 O-01–O-06 |
