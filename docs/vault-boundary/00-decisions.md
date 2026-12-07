# 00 — 架构决策记录

> 本文件是方案的最高约束层。下游文档与本文件冲突时，以本文件为准；本文件与代码行为冲突时，以代码为事实来源并按变更控制流程修订
> Last updated: 2026-12-06 · 维护人：K1Super
>
> 状态：R4 独立评审修订通过；Batch 1 可实施，Batch 2 条件实施，Batch 3 延期

---

## 决策总览

| 编号 | 决策 | 依赖 | 主要收益 |
| --- | --- | --- | --- |
| ADR-01 | C 核心静态链接进 worker，取消 DLL 分发与导出表 | ADR-02 的父进程校验 | 关闭任意进程复用解密入口 |
| ADR-02 | worker 启动时校验父进程身份，失败即退出 | 无 | 关闭自建 worker 客户端 |
| ADR-03 | host 新增命令网关，四类策略 + 默认拒绝 | ADR-04 | XSS 无法静默解锁/导出 |
| ADR-04 | `verthys_unlock` 归入敏感类，要求 dialog_grant | 无 | 关闭无交互静默解锁 |
| ADR-05 | mitigation 按进程能力分层，worker/service Tier-1 失败即退出；host 受限模式见 ADR-16 | 无 | 提高注入门槛且不破坏 WebView2 |
| ADR-06 | 常驻服务剥离安装能力，运行时 IOCTL 保留 | 无 | 管道洞不再等于 SYSTEM 全能力 |
| ADR-07 | 宿主零口令，口令读取下沉 worker | ADR-02/04 | host 内存无口令字符串（Batch 3 延期） |
| ADR-08 | 审计与配额接入网关；本地链全量，服务仅 unlock/export 会签（Batch 2） | ADR-03 | 批量窃取留痕可取证 |
| ADR-09 | 十二道构建门禁固定上述边界 | 全部 | 长期不退化 |
| ADR-10 | 静态链接后重建 worker 的 `.vsec/.rhat` 完整性链路 | ADR-01 | 静态链接不降低完整性防线 |
| ADR-11 | 网关增加参数级授权，文件面与流式命令绑定 grant | ADR-03/04 | 解锁后也不能越权读写任意路径 |
| ADR-12 | 威胁模型按能力重定义 A1/A2，校准收益口径 | 无 | 不夸大边界，残余风险可审计 |
| ADR-13 | 安全降级命令归入敏感类并要求原生确认 | ADR-03 | 不能从普通写类绕过保护 |
| ADR-14 | 配额定义单位、消费者与计数点 | ADR-08 | 配额可执行、可验收 |
| ADR-15 | 显式取代 ADR-003 与 P2 服务安装方案 | 无 | 单一事实来源，避免双轨实现 |
| ADR-16 | host Tier-1 失败进入受限模式，敏感操作仍 fail-closed | ADR-05 | 可用性与安全边界并存 |
| ADR-17 | 服务链改为服务请求日志，HMAC 密钥存 SYSTEM-only 目录 | ADR-08 | 审计不夸大，密钥保护正确 |
| ADR-18 | 构建门禁扩展到完整性、绕过开关、分类与 capability | ADR-09 | 新边界不会静默回退 |
| ADR-19 | 批次与阶段门禁，未通过复审不得进入下一阶段 | 全部 | 不跳阶段、不降级、不返工 |

---

## 交付批次裁决

| 批次 | 范围 | 裁决 | 理由 |
| --- | --- | --- | --- |
| Batch 1 | ADR-01/02/03/04/05/09/10/11/13/14/16/18；P0/P1/P2/P3 | 可实施 | 关闭 DLL 复用、静默解锁、无参数授权三条低成本路径；配额 schema 与 host 计数在 Batch 1 落地；收益与投入成正比 |
| Batch 2 | ADR-06/08/14/17；P4 与 P5 缩减范围 | 条件实施 | 安装链与审计收益真实，但操作风险高；ADR-14 只做 export/unlock 服务持久化；必须等 Batch 1 稳定并通过阶段门禁 |
| Batch 3 | ADR-07 宿主零口令、全量服务持久配额 | 延期 | 不改变同用户主路径，投入大、边际收益低；重新立项后再评估 |
| 治理项 | ADR-12/15/19 | 立即生效 | 约束所有批次的范围、口径与阶段门禁 |

批次是硬边界：Batch 1 未通过阶段门禁前不得启动 Batch 2；Batch 3 未重新立项不得实施。任何批次不得以“先上线再补”为由降级安全不变量。

---

## ADR-01 静态核心

### 背景

`core/verthys.def` 当前导出 80 个符号，含 `Verthys_V4Unlock`、`Verthys_V4UnlockKeyfile`、`Verthys_V4UnlockRecovery`、`Verthys_Export`。worker 通过 `libloading` 动态加载并调用这些符号。任意同用户进程可 `LoadLibrary` 后直接复用解密能力，无需逆向

### 决策

- C 核心构建为静态库 `verthys_core_static`
- worker 在构建期静态链接该库，删除 `libloading` 加载路径
- 删除 `verthys.dll` 的打包、分发、加载与哈希校验
- `verthys.def` 不再作为交付物

### 后果

- 正向：导出面归零；攻击者必须逆向 worker 二进制才能定位内部函数
- 负向：worker 体积增大；C 与 Rust 的 CRT 必须一致
- 约束：静态链接后核心初始化仍走 `Verthys_Init`，语义不变

### 反证条件

若 worker 仍以任何形式加载外部 `verthys.dll`，本决策未落地

---

## ADR-02 worker 父进程校验

### 背景

worker 入口只解析命令行参数，不校验宿主身份；bootstrap 是公开 JSON，攻击者可自建 master key 启动 worker 并发送 unlock/export 请求。没有本决策，ADR-01 只是把入口从 DLL 换成 worker.exe

### 决策

worker 启动顺序固定为：

```
父进程校验 → bootstrap 读取 → early DLL policy → mitigation → 主循环
```

校验项：

| 项 | 规则 |
| --- | --- |
| 父进程存在 | ppid 非 0，非系统进程 |
| 父进程映像目录 | 规范化后与 worker 自身目录一致 |
| 父进程签名 | WinVerifyTrust 通过，签名者证书 SHA-256 等于编译期 pin |
| 会话一致 | 父进程 SessionId 等于当前进程 SessionId |
| 启动先后 | 父进程创建时间不晚于 worker 创建时间 |

失败动作：`ExitProcess(0xE02)`，不读 stdin、不写 stdout

### 后果

- 正向：“解封 DPAPI + 自建 worker”链路关闭
- 负向：worker 不能再被调试器或测试脚本直接启动；需要 debug-only 测试通道
- 残余：攻击者注入合法 host 后校验仍通过，由 ADR-05 与模块巡检承担

### 反证条件

若 release 构建存在任何参数、环境变量或配置可跳过父进程校验，本决策不成立

---

## ADR-03 命令网关

### 背景

`capabilities/default.json` 只包含插件权限，`build.rs` 未生成应用命令权限，所有 `#[tauri::command]` 对 WebView 可直接调用。解锁后 `verthys_get_record`、`verthys_scan_*`、`verthys_export` 无统一授权语义

### 决策

- 新增 host 内网关模块，所有 Tauri 命令经由网关执行前置检查
- 命令分为八类：元数据、会话读、会话写、敏感、文件面、更新、内部、开发；未登记即拒绝
- 参数级授权见 ADR-11；敏感类按命令声明 dialog_grant/native_confirm；会话读累计条数配额；所有拒绝与超限写审计
- 使用 Tauri app manifest 生成命令权限，capability 逐命令 allow，默认 deny
- 策略表是唯一真相；构建期扫描 `generate_handler!` 比对，未登记命令构建失败

### 后果

- 正向：新增命令必须登记；XSS 无法静默执行敏感操作
- 负向：前端新增命令需要同步策略表；命令调用链多一层
- 约束：网关只做授权，不做业务改写

### 反证条件

若存在绕过网关直接调用命令的注册路径（例如二次 `invoke_handler` 或插件命令暴露同等能力），本决策不成立

---

## ADR-04 unlock 敏感化

### 背景

`verthys_unlock` 不需要用户输入口令，后端从 DPAPI 读取随机口令。若 unlock 归入“已登录即可”，XSS 可先静默解锁再在配额内逐条读取，网关只挡住导出，没挡住读取

### 决策

`verthys_unlock` 归入敏感类，授权矩阵：

| 场景 | 要求 |
| --- | --- |
| 普通解锁 | dialog_grant：原生文件对话框回调签发，绑定规范化路径，一次性，30 秒过期 |
| 恢复码解锁 | dialog_grant + 原生确认 |
| 启动自动解锁 | 改为启动后一次显式点击，不再无交互 |
| 设备重绑后首次解锁 | 两种授权叠加 |

### 后果

- 正向：无用户交互时无法静默解锁
- 负向：自动解锁体验变化，需要一次点击
- 残余：用户刚选择文件后 30 秒内，XSS 可劫持同一授权，属于“已解锁会话内”边界

### 反证条件

若 unlock 可由任何不携带 dialog_grant 的调用路径完成解锁，本决策不成立

---

## ADR-05 分层 mitigation

### 背景

worker 与 service 已 fail-closed；host 仅设置 ImageLoad 与审计态 SignaturePolicy。评审要求 fail-closed，但 host 含 WebView2，不能启用 ACG

### 决策

| 进程 | Tier-1（worker/service 退出；host 受限） | Tier-2（记录并上报） |
| --- | --- | --- |
| host | ExtensionPointDisable、ImageLoad（NoRemote/NoLowLabel/PreferSystem32）、RedirectionTrust、StrictHandle | SignaturePolicy、CFG |
| worker | ACG、ChildProcess、ImageLoad、StrictHandle、ExtensionPointDisable、RedirectionTrust | CFG |
| service | DEP、DynamicCode、ExtensionPoint、ImageLoad | CFG、RedirectionTrust |

- host 不设 ACG，原因是 WebView2 依赖 V8 JIT
- CFG 由构建期开启：CMake `/guard:cf`、Rust `-C control-flow-guard`；运行时策略只验证
- Tier-1 失败：host 进入受限模式并拒绝敏感命令（ADR-16）；worker/service 直接退出

### 后果

- 正向：加固失败不再静默降级
- 负向：worker/service 在特殊环境可能无法启动；host 受限模式需要产品提示
- 约束：不得为了兼容把 Tier-1 降为 Tier-2，除非修订本 ADR

### 反证条件

若 worker/service 的 Tier-1 失败后仍继续运行，或 host 受限模式允许敏感命令，本决策不成立

---

## ADR-06 服务边界

### 背景

`VerthysSecuritySvc.exe` 同时链接 `setup/*.c`，包含 `CreateServiceW`、`ChangeServiceConfigW`、`DeleteService`、驱动安装与 ACL 硬化。常驻服务能力过宽

### 决策

- 保留：管道服务、机器状态、客户端认证、内核策略查询/ARM/REGISTER/DISARM（`DeviceIoControl`）、事件日志
- 移出：SCM 服务管理、驱动安装/升级/回滚、ACL 与注册表硬化、根 CA 导入、`AdjustTokenPrivileges`
- 新增一次性 `VerthysSetup.exe`，由安装器以提权身份调用
- 服务导入表白名单进 CI

### 后果

- 正向：管道洞不再直接提供 SYSTEM 安装能力
- 负向：安装链多一个二进制；构建与签名流程调整
- 明确：运行时驱动通信保留，T2 功能不受影响

### 反证条件

若常驻服务导入表仍出现 SCM/驱动安装/特权调整符号，本决策不成立

---

## ADR-07 宿主零口令

### 背景

`verthys_keyfile_enable`、`verthys_reseal_device`、`verthys_recovery_rotate`、`vault_rotate_bridge` 等命令由 host 从 DPAPI 读取口令后转发

### 决策

- 口令读取下沉到 worker：host 只发送“使用本机会话口令执行 op”的请求
- worker 在解锁会话内持有口令使用能力，不向 host 返回口令
- 锁库、会话销毁、进程退出统一清零

### 后果

- 正向：host 内存不出现口令字符串
- 负向：worker 协议新增会话内命令；host 不再能做口令前置校验
- 兼容：前端 API 形状不变

### 反证条件

若 host 仍有任何代码路径读取或持有容器口令，本决策不成立

---

## ADR-08 审计与配额

### 背景

现有审计已具备 HMAC 链（`src-tauri/src/util/security/audit_log.rs`），但没有覆盖网关拒绝、配额超限与批量读取

### 决策

- 网关所有拒绝、超限、敏感操作接入本地审计链
- Batch 2 只对 unlock/export 做服务请求日志会签；其余事件只写本地链（ADR-17）
- 配额：会话读 50,000 条/会话；导出 3 次/用户/小时；导入 10 次/用户/小时；unlock 失败 5 次/用户/分钟；文件写入 100 次/会话
- 服务请求日志在服务启动时校验完整性，断裂即写事件日志 3010

### 后果

- 正向：批量窃取留痕，可取证
- 负向：审计写入增加少量延迟；配额需要产品确认阈值
- 边界：同用户可删除审计文件，但链断裂可检测，不能阻止删除

### 反证条件

若网关拒绝或配额超限不产生审计事件，本决策不成立

---

## ADR-09 构建门禁

### 决策

十二道门禁，任一失败即构建失败：

1. worker/core 导出表为空（`dumpbin /exports` 无 `Verthys_*`）
2. worker 导入表不含 `verthys.dll`
3. 常驻服务导入表白名单
4. capability 覆盖率：策略表中的命令与 capability 一致
5. 策略覆盖率：`generate_handler!` 中每条命令都在策略表登记
6. 生产签名 pin 非空，且 worker/worker 自签名/service 校验常量一致
7. 发布包不含 `verthys.dll`、PDB、测试二进制
8. release 二进制不含测试后门字符串
9. worker `.vsec` 非零、`.rhat` 存在且覆盖 core，签名顺序正确
10. release 不含网关/完整性/父校验绕过字符串
11. 分类台账：`reduces_protection=true` 的命令必须 S/I + confirm
12. capability 生成机制可重复、输出写入源树并纳入版本控制；集合一致由 GATE-04/05 负责

### 后果

- 正向：架构回退会立即暴露
- 负向：CI 时间增加；新增命令必须同步策略表与 capability

---

## ADR-10 静态链接完整性连续性

### 背景

ADR-01 把 C 核心静态链接进 worker，但核心的完整性校验不是“跟着代码走”的：`integrity.c` 用 `GetModuleHandleExW(FROM_ADDRESS)` 定位自身模块，静态链接后目标会变成 `verthys-worker.exe`；`.vsec` 全零会被当作开发构建跳过；`.rhat` 是 `rhash_gen` 对 `verthys.dll` 的 POST_BUILD 补丁。按原 P1 清单实施，可能在不知情的情况下关闭文件级与函数级完整性防线。

### 决策

- P1 必须先完成“静态链接完整性 spike”，再进入全量迁移
- 目标模块固定为 `verthys-worker.exe`：链接 → `rhash_gen --patch worker.exe --xlist core` → 注入 `.vsec` → Authenticode 签名 → 独立验证
- 签名之后不得再改写 `.text/.rdata/.rhat/.vsec`；构建顺序写入脚本并在 CI 校验
- worker 启动时增加两项自检：release 构建校验自身 Authenticode 签名；核心初始化完成后调用 `Verthys_VerifyIntegrity`，失败按 fail-closed 退出
- 新增 GATE-09：worker `.vsec` 非零、`.rhat` 存在且覆盖 core 清单；篡改 worker 必须触发 KILL 或拒绝启动
- 如果 spike 证明 Rust 链接产物无法生成可用的 `.rhat/.vsec`，停止 P1，重新在“签名 DLL + 加固加载器”与“保留动态加载”之间裁决；禁止带着全零 `.vsec` 发布

### 后果

- 正向：静态链接不降低完整性防线，worker 被补丁后能被检出
- 负向：构建链更复杂，Debug/Release 都要覆盖；Rust map/pdata 与小节布局需要验证
- 约束：`.vsec` 是完整性基准，不是密钥存储；不得把 HMAC 密钥写入该节

### 反证条件

若 `dumpbin /headers` 显示 worker 的 `.vsec` 全零、`.rhat` 缺失，或篡改 worker 后仍能解锁，本决策未落地

---

## ADR-11 参数级授权

### 背景

ADR-03 只按命令名授权。`read_user_file`、`write_user_file`、`photo_full_next`、`video_stream_*` 等命令在解锁后可以携带任意路径或 stream id；原方案的 `authorize_worker_path` 没有定义。XSS 只要在已解锁会话内调用这些命令，就能绕过“导出需要确认”的边界。

### 决策

- 网关授权对象从“命令”扩展为“命令 + 参数 + 授权凭证”
- 四类凭证：
  - `dialog_grant`：unlock 与 create；由 host 原生对话框回调签发，绑定规范化路径哈希、操作、30 秒、一次性
  - `path_grant`：文件面读写；只由 host 原生打开/保存对话框签发，绑定路径哈希、允许的操作集合、过期时间、一次性或会话级
  - `stream_grant`：照片/视频/导入导出流；绑定 `(session_id, stream_id, direction, path_hash)`，禁止中途换路径，关闭或取消即失效
  - `native_confirm`：敏感操作的原生确认；不使用 WebView DOM 对话框
- `policy.toml` 每条命令声明 `class`、`grant`、`confirm`、`quota`、`args` 约束；`args` 约束由网关校验，业务 handler 不得自行决定授权
- 文件面写入、删除、覆盖必须同时具备 `path_grant` 与原生确认；流式写入必须绑定同一 stream id 与目标路径
- 授权凭证只存 host 内存，不落盘、不进日志；同时最多 8 个未消费 grant，超出淘汰最旧
- 拒绝统一返回 `E_GATEWAY_GRANT` 或 `E_GATEWAY_DENIED`，写审计

### 后果

- 正向：解锁后的 XSS 也不能用通用文件命令越权读写，不能通过换 stream id 读取其他会话数据
- 负向：前端必须统一走 grant 封装；文件对话框与业务调用的时序需要测试
- 约束：grant 只证明“用户做过一次原生选择/确认”，不证明用户理解后续每一次业务动作

### 反证条件

若存在任何文件面或流式命令可以在没有匹配 grant 的情况下读写用户未选择的路径，本决策不成立

---

## ADR-12 威胁模型校准

### 背景

原方案把 A1 定义为“同用户、无注入”，又把内存读取归入 A2，并在攻击链 C1 中写“父进程校验阻断”。但 `container_secret.rs` 已明确同用户恶意代码可以解封 DPAPI；同用户进程默认可以用 `PROCESS_VM_READ` 读取未加 DACL 的进程内存；“无注入”不等于“不能读内存或改副本”。这会让读者高估 ADR-01/02/07 的收益。

### 决策

- 攻击者按能力重定义：
  - A1：同用户任意代码，不写入已签名进程；可读用户目录、解封 DPAPI、读 keyfile、在进程 DACL 允许时读内存、复制并 patch 二进制、逆向并重实现协议/格式
  - A2：同用户且可写入/注入已签名进程；可调用合法 API、读内存、改内存代码
  - A3：管理员；A4：内核/供应链
- 收益口径固定为：A0 关闭；A1 抬高成本但不封锁；A2 提高门槛但不承诺阻止；A3/A4 不在范围
- 删除“父进程校验阻断同用户”的表述，改为“阻断未修改的独立 worker 客户端；patch 副本与重实现属于残余”
- 01 增加 C11 重实现核心、C12 patch worker 副本、C13 同用户内存读取三条攻击链
- README、01、09 的“能防/不能防”必须与本条一致

### 后果

- 正向：立项、验收与对外说明口径一致，不再把“抬高成本”包装成“边界”
- 负向：如果产品承诺“防住本机恶意代码”，本方案不足以支撑，必须重新评估 TPM/Hello/PPL/内核选项
- 约束：任何新增安全收益声明必须能归入 A0/A1/A2 的哪一级，并给出反证条件

### 反证条件

若 worker 设置了拒绝 `PROCESS_VM_READ` 的进程 DACL，并证明 patch 副本无法通过自签名与 `.vsec`，则 C12/C13 可降级；DPAPI 解封与重实现仍不可防

---

## ADR-13 安全降级命令分类

### 背景

原策略表把 `security_session_stop`、`security_session_set_hardening` 归为 W 类。前者会停会话守卫，后者可关闭显示器锁定与剪贴板监听；解锁后的 XSS 可以直接调用它们削弱保护，再在无监控状态下读取数据。这不是普通写操作。

### 决策

- 分类规则：任何命令只要能降低保护、解锁模块/密钥、导出数据、改变设备绑定，或在用户未选择路径上写入，就必须归入 S 或 F，并设置 `confirm=true`
- 明确调整：
  - `security_session_stop` → S，`confirm=true`
  - `security_session_set_hardening` → S，`confirm=true`
  - `verthys_module_open` → S，`confirm=true`；`verthys_module_seal` → S，`confirm=false`
  - `verthys_lock`、`verthys_prepare_lock` → S，`confirm=false`
  - `verthys_force_close_import_session`、`verthys_wal_recover`、`verthys_gc_orphan_chunks`、`verthys_compact_storage` → S，`confirm=true`
  - `verthys_module_delete`、`verthys_module_disable`、`verthys_clear_global_key`、`verthys_reset_global_key_state` → S，`confirm=true`
  - `verthys_create` → S，保存对话框 grant；目标已存在时必须原生确认覆盖
- P2a 必须产出“每条 S/W 命令的分类台账”，逐条写明理由；不得用默认 W 处理安全降级命令
- GATE-11 静态检查：标记 `reduces_protection=true` 的命令必须是 S/I 且 `confirm=true`，否则构建失败

### 后果

- 正向：安全降级命令不能从普通写类绕过，XSS 无法静默停守卫
- 负向：少量高频操作会增加一次原生确认；通过台账区分保护性操作与降级操作
- 约束：原生确认文本固定，不含用户可控内容；确认不得被前端缓存

### 反证条件

若任何命令在任意参数组合下都不能降低保护，可保留 W，但必须在台账中给出逐参数论证

---

## ADR-14 配额语义

### 背景

原配额表只有类别与阈值，没有单位与消费者。R 类包含返回记录的命令，也包含返回照片分块与视频流的命令；S 类包含 `verthys_export` 与 `photo_export_start`；unlock 5 次/分钟没有说明失败还是成功；`verthys_create` 没有授权矩阵。按原文实施，配额要么无法执行，要么误伤正常浏览。

### 决策

- `policy.toml` 配额字段：`quota_kind`、`quota_unit`、`quota_amount`、`quota_scope`
- 配额类型与单位：
  - `session_read_records`：记录条数；R 类中返回记录的命令按响应 `records_returned` 计数
  - `export_starts`：次数；`verthys_export`、`photo_export_start` 各计 1 次；诊断/更新日志导出不消耗该配额
  - `import_starts`：次数；`verthys_import`、`photo_import_start`、`file_import_start`、`photo_restore_start` 各计 1 次
  - `unlock_failures`：失败次数；`verthys_unlock` 仅在失败时计数，成功不消耗
  - `file_write_ops`：次数；F 类写入、追加、删除、覆盖各计 1 次
  - `stream_bytes`：字节数；Batch 1 只记账不阻断，Batch 2 再决定是否限额
- 初始阈值：50,000 条/解锁会话、导出 3 次/用户/小时、导入 10 次/用户/小时、unlock 失败 5 次/用户/分钟、文件写入 100 次/会话
- handler 返回 `QuotaCharge { kind, amount }`，由网关统一扣减；业务 handler 不得自行扣减或豁免
- 无法提供 `QuotaCharge` 的命令不得声称受配额保护；必须重新分类或补计数点
- Batch 1 计数在 host 内存；Batch 2 只把导出与 unlock 失败持久化到服务；Batch 3 才评估全量服务持久配额

### 后果

- 正向：配额可执行、可验收，流式/照片/导入导出不再含糊
- 负向：每个返回数据的 handler 要增加计数字段；阈值仍需产品灰度
- 约束：配额是限速，不是防解密；不得把配额当作 A1 边界

### 反证条件

若某条命令无法在响应层提供计数，却仍被标记为受配额保护，本决策不成立

---

## ADR-15 既有决策取代

### 背景

仓库既有 `docs/ARCHITECTURE_DECISIONS.md` 的 ADR-003 明确选择 `libloading` 动态加载；`docs/P2_SECURITY_SERVICE_PLAN.md` 明确把安装并入服务且不交付独立 Setup。本方案 ADR-01 与 ADR-06 分别反向。若不记录取代关系，实施会出现两套事实来源。

### 决策

- ADR-01 取代 ADR-003；实施完成后在 `docs/ARCHITECTURE_DECISIONS.md` 标注“superseded by vault-boundary ADR-01”，并保留历史理由
- ADR-06 取代 P2 方案第 24 条“安装并入服务、不交付独立 Setup”；在 P2 文档标注“安装能力已迁移至 VerthysSetup，运行时协议不变”
- ADR-16 修订 ADR-05 的 host 失败动作；worker/service 的 fail-closed 不变
- ADR-17 修订 ADR-08 的服务链命名与密钥存储
- 任何下游文档引用旧决策时必须同时写明取代关系；禁止双轨实现

### 后果

- 正向：单一事实来源，代码评审可以判断哪条决策有效
- 负向：要同步修改两份既有文档
- 约束：历史 ADR 不删除，只标记取代；保留追溯能力

### 反证条件

若实施后仓库仍存在 `libloading` 加载路径或服务内安装路径，取代未完成

---

## ADR-16 host 受限模式

### 背景

ADR-05 规定 host Tier-1 mitigation 失败直接退出。host 含 WebView2，ExtensionPointDisable、ImageLoad、StrictHandle 在部分输入法、安全软件、辅助功能环境下可能失败；直接退出会让用户完全无法使用应用。对本地保险库，可用性也是安全的一部分。

### 决策

- host 增加 `HardeningState`：`Full` 与 `Restricted`
- host Tier-1 失败：写审计 `HardeningDegraded`，显示原生警告，进入 `Restricted`，不退出
- `Restricted` 下网关拒绝 S/F/U 类命令以及 unlock、export、import、keyfile、rotate、PCR、模块操作；只允许诊断、状态、退出与必要的元数据命令
- worker 与 service 的 Tier-1 失败仍直接退出，不进入受限模式
- 不允许把 `Restricted` 静默恢复为 `Full`；恢复需要重启并重新应用策略
- 验收：H-04 期望进入受限模式；H-09 受限模式下 unlock/export 被拒绝；H-10 退出可用；H-11 无静默降级

### 后果

- 正向：不因兼容性问题把应用变成砖；敏感操作仍 fail-closed
- 负向：需要新增状态与网关前置条件；产品要接受受限模式的存在
- 约束：受限模式不是“降级运行”，而是“拒绝敏感能力”

### 反证条件

若受限模式下任何敏感命令可以执行，或 Tier-1 失败后仍显示 Full，本决策不成立

---

## ADR-17 服务请求日志语义

### 背景

ADR-08 把服务链称为“权威副本”。但服务只收到 host 提交的事件，无法证明动作真实发生；HMAC 密钥放在 DPAPI machine scope 也可能被本机用户解封。这个表述会让取证价值被高估。

### 决策

- 服务链更名为“服务请求日志”，本地链仍是业务审计
- Batch 2 只对 unlock 与 export 做服务会签；其余事件只写本地链
- HMAC 密钥存放在 `%ProgramData%\Verthys\Security`，ACL 仅 SYSTEM 完全控制，与 P2 服务 ECDSA 私钥同级；不使用 DPAPI machine scope
- 请求包含 `request_id` 或 nonce；`QUOTA_TAKE` 在执行前记录，`AUDIT_APPEND` 在执行后记录；服务日志证明“host 请求过并收到响应”，不证明“动作已发生”
- 启动时校验末条记录与本地链序号；断裂写事件日志 3010，不阻断服务启动，但安全面板显示异常
- 同用户可删除本地链；服务日志目录由 ACL 保护，管理员删除属于 A3

### 后果

- 正向：审计语义诚实，密钥保护与既有 P2 信任根一致
- 负向：取证能力仍有限；不能把服务日志当作不可否认证据
- 约束：若未来要让服务独立验证动作，必须把校验下沉服务，另立 ADR

### 反证条件

若服务能在不信任 host 的前提下独立验证动作，可升级表述；在此之前不得称“权威动作日志”

---

## ADR-18 构建门禁扩展

### 背景

ADR-09 原有六道门禁没有覆盖静态链接完整性、网关绕过开关、安全降级分类与 Tauri capability 生成。新边界如果没有门禁，下一次重构就会静默回退。

### 决策

- GATE-09：worker `.vsec` 非零、`.rhat` 存在且覆盖 core 清单；篡改 worker 必须失败
- GATE-10：release 二进制禁止字符串扩展为 `--allow-untrusted-parent`、`VERTHYS_TEST_MACHINE_LIMITER_BYPASS`、`test_ignore_client_auth`、`test_ignore_user_quota`、`test_allow_unsigned`、`VERTHYS_GATEWAY_BYPASS`、`VERTHYS_SKIP_INTEGRITY`、`VERTHYS_SKIP_PARENT_CHECK`、`gateway_disabled`
- GATE-11：策略分类静态检查；`reduces_protection=true` 的命令必须是 S/I 且 `confirm=true`
- GATE-12：capability 生成机制可重复、输出写入源树并纳入版本控制；集合一致由 GATE-04/05 负责，GATE-12 不重复比对
- 所有门禁不提供命令行跳过开关；唯一豁免是修订 ADR 并重新走阶段门禁

### 后果

- 正向：新边界可被构建期固定，评审记忆不再是唯一防线
- 负向：CI 时间增加；新增命令必须同步策略、capability 与分类台账
- 约束：门禁脚本本身要有测试，不能在脚本错误时默认通过

### 反证条件

若任一 release 构建可以在不修改 ADR 的情况下跳过硬性门禁，本决策不成立

---

## ADR-19 批次与阶段门禁

### 背景

全量方案跨 19 个 ADR、160+ 命令、3 个进程、安装链与核心密钥流程，一次性实施会放大回归面，也容易在后半段为了赶进度降级。必须把“最终架构一次设计到位”和“分批实施”分开：接口一次定稿，实施分批验证。

### 决策

- 最终架构一次定稿：策略 schema、grant 模型、事件类型、服务会签 hook、受限模式状态在 Batch 1 设计完成，后续批次只做加法，不改已冻结接口
- Batch 1：P0/P1/P2/P3 与 GATE；Batch 2：P4 与 P5 缩减范围；Batch 3：延期项
- 每个核心阶段完成后执行阶段门禁：
  1. 全量构建（dev + release）
  2. 全量单元、集成、E2E
  3. 安全专项：篡改、绕过、配额、审计、受限模式
  4. 独立专家评审团全链路代码复审
  5. 更新 `09-review-record.md`
- 未通过阶段门禁不得进入下一阶段；不得删除测试、放宽断言、增加 release 临时开关来换取通过
- 性能回退超过基线 20% 必须评审记录并给出优化任务，不得静默接受

### 后果

- 正向：每阶段可验证、可回滚，避免后期架构重做
- 负向：阶段之间需要等待复审，交付节奏变慢
- 约束：批次边界不是功能优先级，而是安全不变量与回归面的边界

### 反证条件

若后续批次需要重写 Batch 1 已冻结的 schema 或重新解释授权语义，说明本决策失败，必须回到 00 重新裁决

---

## 被否方案

| 方案 | 否决理由 |
| --- | --- |
| 五域全量架构（密钥服务化 + 原生渲染 + TPM 在场 + 内核身份） | 成本陡增、收益递减、新增长期维护负担，超出项目约束 |
| TPM 密封 + 安全桌面/Hello 在场 | 体验破坏、实现复杂，且无内核保护时仍拦不住注入 |
| 原生渲染敏感字段 | UI 重写成本最高，维护沉重 |
| 内核 T1/T2/T3 | 依赖驱动交付与测试签名环境，长期维护重 |
| 保留 DLL + 调用者校验 | 同用户可 patch 校验，只是提高门槛，不如静态链接彻底 |
| 全量一次性实施 | 19 个 ADR、160+ 命令、安装链与核心密钥流程同时改动，回归面不可控；改为 Batch 1/2/3 |
| host Tier-1 失败直接退出 | 输入法/安全软件/辅助功能兼容问题会让应用完全无法启动；改为受限模式，敏感操作仍拒绝 |
| DPAPI machine scope 存服务审计 HMAC 密钥 | 本机用户可解封；改为 SYSTEM-only 目录，与 P2 服务私钥同级 |
| release 保留运行时网关 bypass 开关 | 开关本身就是绕过路径；改为 debug-only 编译期开关并纳入 GATE-10 |
| 保留旧安装双路径一个发布周期 | 开发阶段无旧用户，双路径违反一步到位；改为升级失败回退到上一发布包 |
| 以命令名授权代替参数级授权 | 文件面与流式命令可越权；必须绑定 path/stream grant |
| 静态链接但跳过 `.vsec/.rhat` | 等于关闭完整性防线，属于安全回退，禁止 |
| VKFL DPAPI/TPM 包裹 | 破坏可携带语义，且 keyfile 仍需口令组合，不在最短链 |
| 全库解密服务化 | 新增协议、性能与故障面，与 worker 持钥收益重叠 |

---

## 冲突消解

本方案内部出现冲突时按以下优先级裁决：

1. 安全不变量与边界声明
2. 构建门禁
3. 失败姿态（fail-closed 优先）
4. 可执行性
5. 维护成本
6. 性能

已识别的冲突与裁决：

| 冲突 | 裁决 |
| --- | --- |
| host 启用 ACG 与 WebView2 JIT | host 不设 ACG，Tier-1 集合按 ADR-05 |
| fail-closed 与旧系统兼容 | worker/service 保持 fail-closed；host Tier-1 失败进入受限模式，敏感操作仍拒绝（ADR-16） |
| 静态链接与完整性防线 | 先做 P1 完整性 spike；`.vsec/.rhat` 未重建不得实施 ADR-01（ADR-10） |
| 命令级授权与文件面越权 | 增加 path/stream grant，网关按参数授权（ADR-11） |
| 网关默认拒绝与用户体验 | 只有安全降级/敏感操作要求原生确认；普通浏览零打扰；确认不得缓存（ADR-13） |
| 安全降级命令与普通写类 | `session_stop`、`set_hardening` 等归 S 并要求确认（ADR-13） |
| 配额安全收益与可执行性 | 先定义单位与消费者；未定义单位不得声称受配额保护（ADR-14） |
| 服务拆分与 T2 驱动通信 | 只移出安装能力，运行时 IOCTL 保留 |
| 服务拆分与既有 P2 方案 | ADR-06 取代 P2 的“安装并入服务”；运行时协议不变（ADR-15） |
| unlock 安全与自动解锁体验 | 保留自动解锁但改为一次显式点击 |
| 审计防篡改与同用户可删文件 | 接受删除，通过链断裂检测与事件日志留痕；服务链只称请求日志（ADR-17） |
| 审计收益与实施成本 | Batch 2 只做本地链 + unlock/export 服务会签；全量会签延期 |
| 宿主零口令与收益 | Batch 3 延期；不改变 A1 主路径，除非增加进程 DACL/防读 |
| 全量配额与可维护性 | Batch 1 只做已定义单位；全量服务持久配额延期（ADR-14） |
| 批次推进与交付压力 | 阶段门禁优先；未通过独立复审不得进入下一阶段（ADR-19） |

---

## 接口冻结

Batch 1 设计定稿后，以下接口视为冻结，后续批次只允许加法，不得重写：

- `policy.toml` 的 `class/grant/confirm/quota/args` 字段语义
- `dialog_grant`、`path_grant`、`stream_grant` 的生命周期与绑定规则
- `QuotaCharge { kind, amount }` 与网关扣减点
- 网关错误码 `E_GATEWAY_*`
- 审计事件类型命名与 `(session_id, sequence)` 关联
- `HardeningState::Full/Restricted` 与敏感命令拒绝集合
- worker 启动状态机与退出码 `0xE02–0xE07`

需要改冻结接口时，按 ADR-19 回到本文件重新裁决，并重新执行阶段门禁
