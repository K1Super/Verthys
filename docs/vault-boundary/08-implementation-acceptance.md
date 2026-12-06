# 08 — 实施与验收

> 本文件把前七份设计转化为可执行的任务分解、依赖顺序、回滚方案与端到端验收矩阵

---

## 1. 阶段划分

| 阶段 | 名称 | 产出 | 依赖 |
| --- | --- | --- | --- |
| P0 | 基线准备 | 策略表骨架、共享 crate 骨架、门禁骨架、功能回归基线 | 无 |
| P1 | Worker 身份与静态核心 | 父进程校验、静态链接、删除 DLL | P0 |
| P2 | 命令网关与 unlock | 网关、策略表、dialog_grant、原生确认 | P1 |
| P3 | 进程加固 | host/worker/service 分层 mitigation、CFG | P1 |
| P4 | 服务边界 | Setup 拆分、导入表白名单 | P0 |
| P5 | 密钥、审计与配额 | 宿主零口令、双层审计、配额服务化 | P2 |
| P6 | 收口 | 全量回归、发布预检、文档同步 | P2–P5 |

P3、P4 可与 P2 并行；P5 必须等 P2 的网关与命令分类稳定

## 2. P0 基线准备

| 任务 | 文件/位置 | 完成判据 |
| --- | --- | --- |
| P0-1 建立策略表骨架 | `src-tauri/src/security/gateway/policy.toml` | 能解析，含全部现有命令的占位分类 |
| P0-2 建立共享 crate | `crates/verthys-secret/` | host/worker 可依赖，单元测试通过 |
| P0-3 建立门禁脚本 | `ci/gates/` | 可在当前代码上运行并输出报告（先告警） |
| P0-4 功能回归基线 | `tests/baseline/` | 创建、解锁、读写、导入、导出、轮换、锁定全流程通过 |
| P0-5 性能基线 | `tests/perf/` | 解锁、扫描 1 万条、导出 1 千条有可复现数据 |

P0 不改变行为，只建立度量与骨架

## 3. P1 Worker 身份与静态核心

| 任务 | 文件/位置 | 完成判据 |
| --- | --- | --- |
| P1-1 父进程校验模块 | `verthys-worker/src/runtime/parent_check.rs` | W-01 至 W-03 通过 |
| P1-2 pin 注入 | `verthys-worker/build.rs` | release 空 pin 构建失败 |
| P1-3 静态库目标 | `core/CMakeLists.txt` | 产出 `verthys_core_static.lib` |
| P1-4 Rust 静态链接 | `verthys-worker/build.rs`、`runtime/worker/dll.rs` | worker 不再加载 DLL |
| P1-5 删除 DLL 交付 | `tauri.conf.json`、构建脚本 | 发布包无 `verthys.dll` |
| P1-6 门禁 01/02/07/08 | `ci/gates/` | B-01/02/07/08 通过 |
| P1-7 worker_init 参数收敛 | `src-tauri/src/lib.rs`、`src/lib/ipc/worker.ts` | 不再传递 DLL 路径，现有流程无回归 |

回滚：

- 保留 DLL 目标一个发布周期作为源码级回退，但发布包不得包含
- 若静态链接出现无法定位的崩溃，回退 worker 到动态加载，同时保留父进程校验
- 回退必须记录到 `09-review-record.md`

## 4. P2 命令网关与 unlock

| 任务 | 文件/位置 | 完成判据 |
| --- | --- | --- |
| P2-1 网关核心 | `src-tauri/src/security/gateway/{policy,authorize,grant,confirm,quota}.rs` | 单元测试覆盖四类策略 |
| P2-2 全量策略登记 | `policy.toml` | 与 `generate_handler!` 完全一致 |
| P2-3 app manifest | `src-tauri/build.rs` | 未 allow 的命令被框架拒绝 |
| P2-4 dialog_grant | 网关 + 文件选择封装 | G-01 至 G-04 通过 |
| P2-5 原生确认 | 网关 + Win32 TaskDialog | G-05 通过 |
| P2-6 前端 IPC 封装 | `src/lib/ipc/{internal,dialog,sensitive}.ts` | 现有功能无回归 |
| P2-7 门禁 04/05 | `ci/gates/` | B-04/05 通过 |

回滚：

- 网关以 feature 开关控制一个发布周期，关闭时记录审计并显示“受限模式”
- feature 开关在下一个发布周期删除，不得长期保留
- 关闭网关期间只允许内部测试，不对外发布

## 5. P3 进程加固

| 任务 | 文件/位置 | 完成判据 |
| --- | --- | --- |
| P3-1 host 策略模块 | `src-tauri/src/security/hardening/process.rs` | H-01、H-04 通过 |
| P3-2 worker 补 RedirectionTrust | `verthys-worker/src/defense.rs` | H-02 通过 |
| P3-3 service 补 RedirectionTrust | `security-service/src/service_main.c` | H-03 通过 |
| P3-4 CFG 构建开关 | CMake、`.cargo/config.toml` | H-07 通过 |
| P3-5 兼容性验收 | 输入法、WebView2、更新 | H-05、H-06 通过 |

回滚：Tier-1 不允许运行时关闭；如需回退，只能发布新版本修订 ADR，并在发布说明中标注

## 6. P4 服务边界

| 任务 | 文件/位置 | 完成判据 |
| --- | --- | --- |
| P4-1 拆分 util_identity | `security-service/src/util_sid.c`、`util_privilege.c` | 两个目标均可编译 |
| P4-2 Setup 目标 | `security-service/CMakeLists.txt`、`setup/` | 产出 `VerthysSetup.exe` |
| P4-3 服务移除安装源 | CMake | 服务不再链接 `setup/*.c` |
| P4-4 安装器集成 | `installer-hooks.nsh`、`tauri.conf.json` | S-02、S-04 通过 |
| P4-5 门禁 03 | `ci/gates/` | B-03 通过 |

回滚：保留旧安装路径一个发布周期，Setup 失败时可回退到旧命令；回退期内两个路径不能同时安装驱动

## 7. P5 密钥、审计与配额

| 任务 | 文件/位置 | 完成判据 |
| --- | --- | --- |
| P5-1 共享 crate 完成 | `crates/verthys-secret/` | host/worker 单元测试通过 |
| P5-2 worker 会话密钥 | `verthys-worker/src/runtime/session_secret.rs` | K-05 通过 |
| P5-3 session op | worker 协议与 dispatch | K-02 至 K-04 通过 |
| P5-4 host 删除口令读取 | 六个调用点 | K-01 通过 |
| P5-5 服务审计链 | `security-service/src/audit_chain.c`、`AUDIT_APPEND` | K-06、K-07、K-11 通过 |
| P5-6 配额服务化 | `QUOTA_TAKE`、machine_state 扩展 | K-08、K-09 通过 |
| P5-7 本地链事件 | `audit_log.rs` 新增类型 | K-11 通过 |

回滚：审计链与服务配额可独立关闭；关闭时敏感操作必须失败，不允许“无审计继续”

## 8. P6 收口

| 任务 | 完成判据 |
| --- | --- |
| 全量回归 | 所有 E2E 用例通过 |
| 性能对比 | 不劣于基线 20%；超出需评审记录 |
| 发布预检 | GATE-01 至 GATE-08 全绿 |
| 文档同步 | 本目录与代码一致 |
| 测试后门清除 | GATE-08 通过 |
| 安装/升级/卸载 | 三个场景在干净虚拟机通过 |

## 9. 端到端验收矩阵

| 编号 | 场景 | 步骤 | 期望 |
| --- | --- | --- | --- |
| E2E-01 | 新用户主流程 | 安装 → 创建 → 解锁 → 新增记录 → 读取 → 导出 → 锁定 | 全部成功，审计完整 |
| E2E-02 | XSS 无手势解锁 | 脚本直接调用 unlock，无 dialog_grant | `E_GATEWAY_GRANT` |
| E2E-03 | XSS 有手势解锁 | 用户选择文件后脚本调用 unlock | 成功；属于已解锁边界 |
| E2E-04 | 自建 worker 客户端 | 独立程序启动 release worker 并发送 unlock | worker 退出 0xE02 |
| E2E-05 | DLL 复用 | 尝试 `LoadLibrary verthys.dll` | 文件不存在 |
| E2E-06 | 离线攻击 | 复制容器与 keyfile 到另一台机器 | 无法解锁 |
| E2E-07 | 导出配额 | 一小时内第 4 次导出 | `E_GATEWAY_QUOTA` |
| E2E-08 | 审计篡改 | 修改本地链一条 | 服务链校验不一致并告警 |
| E2E-09 | 服务拆分 | 安装、升级、卸载 | 无残留，T2 查询正常 |
| E2E-10 | 进程加固 | 读回三进程 Tier-1 | 全部为 1 |
| E2E-11 | 崩溃恢复 | 运行中强杀 worker | host 清理会话，重新解锁成功 |
| E2E-12 | 锁定清零 | 锁定后扫描 worker 内存 | 无口令、无 K_c |
| E2E-13 | 中文输入法 | host 加固后输入中文 | 正常 |
| E2E-14 | 照片主流程 | 导入 1 万张 → 浏览 → 导出 100 张 → 分类 | 成功，配额未误伤 |
| E2E-15 | 轮换 | 全库轮换含 keyfile 与模块 | 成功，审计完整 |
| E2E-16 | 恢复码 | 换机恢复 → 重绑 → 再次解锁 | 成功 |
| E2E-17 | 设备重绑 | 介质变化后解锁 | 原生确认后成功 |
| E2E-18 | 更新 | 检查 → 下载 → 锁库 → 安装 → 重启 | 成功，审计完整 |

## 10. 风险登记

| 编号 | 风险 | 影响 | 概率 | 缓解 | 责任角色 |
| --- | --- | --- | --- | --- | --- |
| R-01 | 静态链接 CRT 不一致 | worker 崩溃 | 中 | 统一 `/MD`；长稳测试 | 构建 |
| R-02 | host 加固影响 WebView2/输入法 | 无法使用 | 中 | 验收覆盖；必要时修订 ADR | 平台 |
| R-03 | 网关误伤正常流程 | 功能回归 | 中 | 策略表按现有调用梳理；灰度 | 后端 |
| R-04 | dialog_grant 体验变化 | 用户困惑 | 低 | 保留一次显式点击；不新增说明文案 | 产品 |
| R-05 | 服务拆分导致升级失败 | 安装失败 | 中 | 旧路径保留一个周期；回滚脚本 | 发布 |
| R-06 | 审计双写不一致 | 误报告警 | 低 | 关联序号；启动校验 | 后端 |
| R-07 | 配额阈值不合理 | 误伤批量操作 | 中 | 初始宽松；可配置；性能基线覆盖 | 产品 |
| R-08 | 父进程校验误判 | worker 无法启动 | 低 | 目录规范化测试；错误码可诊断 | 后端 |
| R-09 | CFG 与第三方库冲突 | 链接失败 | 低 | 只对自有目标开启 | 构建 |
| R-10 | 共享 crate 引入循环依赖 | 构建失败 | 低 | 只依赖系统 API 与 zeroize | 架构 |

## 11. 完成定义

同时满足以下条件才算完成：

1. GATE-01 至 GATE-08 全部通过
2. E2E-01 至 E2E-18 全部通过
3. 三进程 Tier-1 读回全部为 1
4. 发布包不含 `verthys.dll`、测试二进制、测试后门字符串
5. host 进程内存扫描无口令、无 K_c
6. 本地链与服务链在全部关键事件上一致
7. 性能不劣于基线 20%
8. 文档与代码一致，无悬空引用
9. 未引入新进程、内核组件、原生渲染、TPM 依赖

## 12. 非目标复核

实施过程中若出现以下内容，视为范围外，必须拒绝并记录：

- 新增常驻进程或服务
- 引入内核驱动变更
- 重写 WebView 为原生渲染
- 引入 TPM/安全桌面/Hello 在场协议
- 全库解密服务化
- 为通过验收而放宽门禁或删除测试
