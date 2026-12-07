# Vault Boundary — 生产实施方案

> 保险库边界收敛方案：在不引入内核组件、不重写渲染层、不新增常驻进程的前提下，把攻击成本从“写个客户端复用解密”抬到“必须注入受加固的已签名进程并留下审计痕迹”
> Last updated: 2026-12-08 · 维护人：K1Super
>
> 状态：Batch 1 P0–P3 与 Batch 2 P4–P5 已实施；P6 收口完成，协议 v2 真实桌面 E2E、K-14 ACL、性能与 GATE-01–13 通过；仅万张照片 UI 负载与干净 VM 安装链留待发布前复核；Batch 3 延期
>
> 适用版本：Verthys 5.x
>
> 文档定位：生产实施方案，不是建议清单；每项决策均带可执行契约、失败模式与验收用例

---

## 1. 方案定位

本方案回答一个问题：在当前项目约束下，如何用最小的架构复杂度获得最大的安全收益，并且长期不退化

约束：

- 不引入内核受保护进程（T1/T2/T3 不在本方案交付）
- 不引入 TPM 密封与安全桌面/Windows Hello 在场协议
- 不重写 WebView 为原生渲染
- 不新增常驻进程、不新增系统服务
- 不做全库解密服务化

目标：

- 关闭“任意进程复用解密能力”的入口
- 关闭“WebView 无交互静默解锁、静默导出”的入口
- 关闭“管道洞直达 SYSTEM 安装能力”的路径
- 让新增功能无法绕过授权策略

## 2. R4 生产裁决

R4 为独立专家评审，不复用方案方自审结论。最终裁决：

- **Batch 1：可实施**。范围是 ADR-01/02/03/04/05/09/10/11/13/14/16/18，含完整性、参数授权、分类、配额 schema 与门禁修订
- **Batch 2：条件实施**。范围是 ADR-06 服务拆分，以及 ADR-08 缩减后的本地审计、服务请求日志与 unlock/export 会签
- **Batch 3：延期**。ADR-07 宿主零口令与全量服务持久配额不在本轮实施

收益口径必须写清：

- 按“关闭低成本复用路径、抬高商品化攻击成本”衡量，Batch 1 的收益与投入成正比
- 按“防住有代码执行的同用户攻击者”衡量，本方案不改变主路径；不得以此口径立项或验收

Batch 1 必须同时满足的修订项：

1. 静态链接后重建 `.vsec/.rhat`，否则不得实施 ADR-01
2. 网关增加参数级授权（dialog/path/stream grant），不只按命令名授权
3. 威胁模型按能力重定义 A1/A2，删除“父进程校验阻断同用户”的过度表述
4. 安全降级命令归入敏感类并要求原生确认，不得归为普通写类
5. 配额 schema 定义单位与消费者，未定义单位不得上线配额
6. 声明取代 ADR-003 与 P2 服务安装方案，避免双事实来源
7. host Tier-1 失败改为受限模式，敏感操作仍 fail-closed
8. 新增完整性、绕过开关、分类、capability 四类构建门禁

阶段门禁：每完成一个核心阶段，必须执行全量构建、全量回归、安全专项测试与独立专家评审团全链路代码复审；未通过不得进入下一阶段。详见 [08-implementation-acceptance.md](08-implementation-acceptance.md) 第 0 节与 [09-review-record.md](09-review-record.md) 第 10 节。

## 3. 四个长期单点

本方案的所有维护成本收敛到四个位置。任何新增能力必须经过这四个单点之一：

| 单点 | 位置 | 作用 |
| --- | --- | --- |
| 持钥进程 | `verthys-worker` | 唯一接触 K_c/MDEK 的进程，密钥生命周期只有一处 |
| 授权网关 | `src-tauri/src/security/gateway` | 所有 Tauri 命令的唯一授权点，策略表唯一真相 |
| 服务边界 | `security-service` 导入表白名单 | 常驻服务能力固定，新增系统能力必须改白名单 |
| 构建门禁 | `ci/` 新增门禁脚本 | 导出面、导入面、能力面、策略覆盖率，回退即构建失败 |

## 4. 文档索引

| 文档 | 内容 |
| --- | --- |
| [00-decisions.md](00-decisions.md) | 十九项架构决策记录、被否方案、冲突消解 |
| [01-threat-model.md](01-threat-model.md) | 资产、攻击者分级、信任边界、能防与不能防 |
| [02-worker-identity-and-core.md](02-worker-identity-and-core.md) | 父进程校验、静态核心、启动状态机 |
| [03-command-gateway.md](03-command-gateway.md) | 命令网关、全量策略表、dialog_grant、原生确认 |
| [04-process-hardening.md](04-process-hardening.md) | 分层 mitigation、CFG、失败姿态 |
| [05-service-boundary.md](05-service-boundary.md) | 常驻服务能力表、Setup 拆分、导入表白名单 |
| [06-key-lifecycle-audit-quota.md](06-key-lifecycle-audit-quota.md) | 宿主零口令、审计链、配额语义 |
| [07-build-gates.md](07-build-gates.md) | 十二道构建门禁的规则与实现 |
| [08-implementation-acceptance.md](08-implementation-acceptance.md) | 任务分解、依赖、回滚、验收矩阵 |
| [09-review-record.md](09-review-record.md) | 专家评审记录、复审结论、未决项 |

## 5. 阅读顺序

- 决策者：README → 00 → 01 → 09
- Batch 1 实施者：02 → 03 → 04 → 07 → 08
- Batch 2 实施者：05 → 06 → 08
- 验收者：08 → 09 → 各文档验收章节

## 6. 术语

| 术语 | 含义 |
| --- | --- |
| 宿主 | `Verthys.exe`，Tauri 主进程，本方案中视为“受限壳” |
| worker | `verthys-worker.exe`，唯一持钥进程 |
| 服务 | `VerthysSecuritySvc.exe`，Session 0 常驻服务 |
| Setup | `VerthysSetup.exe`，一次性安装二进制（本方案新增产物） |
| 网关 | host 内新增的命令授权中间件 |
| 策略表 | 网关使用的命令分类与前置条件声明 |
| dialog_grant | 原生文件对话框回调签发的一次性 unlock/create 授权 |
| path_grant | 原生打开/保存对话框签发的文件面读写授权，绑定路径与操作 |
| stream_grant | 照片/视频/导入导出的流式授权，绑定 session、stream id、方向与路径 |
| 能力令牌 | 网关内部使用的短时授权凭证，不跨进程 |
| Tier-1 | worker/service 必须成功否则退出；host 失败进入受限模式 |
| Tier-2 | 失败记录并上报的加固策略集合 |
| Restricted | host 受限模式；保留界面与诊断，拒绝敏感命令 |
| 服务请求日志 | Batch 2 的 unlock/export 会签日志；只证明请求/响应，不证明动作发生 |

## 7. 路径约定

- 文档中的 `verthys-worker/` 指 `verthys-tauri/verthys-worker/`
- 文档中的 `src-tauri/` 指 `verthys-tauri/src-tauri/`
- `core/`、`security-service/`、`ci/`、`docs/` 均相对仓库根
- 实施任务的路径以仓库实际目录为准；文档路径与代码冲突时以代码为事实来源

## 8. 文档状态与变更规则

- 本目录所有文档与代码同仓维护
- 修改任一决策必须先改 `00-decisions.md`，再同步下游文档，最后更新 `09-review-record.md`
- 实施过程中发现与代码事实冲突，以代码为事实来源，按 `09-review-record.md` 的变更控制流程修订
- 批次边界是硬约束：Batch 1 未通过阶段门禁前不得启动 Batch 2；Batch 3 未重新立项不得实施
- 任何“为了先上线”的临时开关、双路径兼容或门禁豁免，一律视为范围外；确需变更必须修订 ADR 并重新走阶段门禁
