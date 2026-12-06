# Vault Boundary — 生产实施方案

> 保险库边界收敛方案：在不引入内核组件、不重写渲染层、不新增常驻进程的前提下，把攻击成本从“写个客户端复用解密”抬到“必须注入受加固的已签名进程并留下审计痕迹”
>
> 状态：设计评审通过，待实施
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

## 2. 评审裁决摘要

两轮专家评审结论：

- 第一轮：方向正确，但六项方案按原文实施达不到其声称的边界，判定“可实施，但必须先补四个缺口”
- 第二轮：四个前提与三个修正全部接受；另修正一处技术结论——host 进程不能启用 ACG，因为 WebView2 依赖 V8 JIT

最终裁决：**可实施**

四个必须成立的设计前提：

1. worker 父进程身份校验
2. `verthys_unlock` 归入敏感类
3. 边界清单明确写出“同用户可静默解锁”的残余风险
4. mitigation 分级 fail-closed

详见 [09-review-record.md](09-review-record.md)。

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
| [00-decisions.md](00-decisions.md) | 七项架构决策记录、被否方案、冲突消解 |
| [01-threat-model.md](01-threat-model.md) | 资产、攻击者分级、信任边界、能防与不能防 |
| [02-worker-identity-and-core.md](02-worker-identity-and-core.md) | 父进程校验、静态核心、启动状态机 |
| [03-command-gateway.md](03-command-gateway.md) | 命令网关、全量策略表、dialog_grant、原生确认 |
| [04-process-hardening.md](04-process-hardening.md) | 分层 mitigation、CFG、失败姿态 |
| [05-service-boundary.md](05-service-boundary.md) | 常驻服务能力表、Setup 拆分、导入表白名单 |
| [06-key-lifecycle-audit-quota.md](06-key-lifecycle-audit-quota.md) | 宿主零口令、审计链、配额语义 |
| [07-build-gates.md](07-build-gates.md) | 六道构建门禁的规则与实现 |
| [08-implementation-acceptance.md](08-implementation-acceptance.md) | 任务分解、依赖、回滚、验收矩阵 |
| [09-review-record.md](09-review-record.md) | 专家评审记录、复审结论、未决项 |

## 5. 阅读顺序

- 决策者：README → 00 → 01 → 09
- 实施者：02 → 03 → 04 → 05 → 06 → 07 → 08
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
| dialog_grant | 原生文件对话框回调签发的一次性解锁授权 |
| 能力令牌 | 网关内部使用的短时授权凭证，不跨进程 |
| Tier-1 | 必须成功否则进程退出的加固策略集合 |
| Tier-2 | 失败记录并上报的加固策略集合 |

## 7. 文档状态与变更规则

- 本目录所有文档与代码同仓维护
- 修改任一决策必须先改 `00-decisions.md`，再同步下游文档，最后更新 `09-review-record.md`
- 实施过程中发现与代码事实冲突，以代码为事实来源，按 `09-review-record.md` 的变更控制流程修订
