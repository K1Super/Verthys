# 00 — 架构决策记录

> 本文件是方案的最高约束层。下游文档与本文件冲突时，以本文件为准；本文件与代码行为冲突时，以代码为事实来源并按变更控制流程修订
>
> 状态：评审通过

---

## 决策总览

| 编号 | 决策 | 依赖 | 主要收益 |
| --- | --- | --- | --- |
| ADR-01 | C 核心静态链接进 worker，取消 DLL 分发与导出表 | ADR-02 的父进程校验 | 关闭任意进程复用解密入口 |
| ADR-02 | worker 启动时校验父进程身份，失败即退出 | 无 | 关闭自建 worker 客户端 |
| ADR-03 | host 新增命令网关，四类策略 + 默认拒绝 | ADR-04 | XSS 无法静默解锁/导出 |
| ADR-04 | `verthys_unlock` 归入敏感类，要求 dialog_grant | 无 | 关闭无交互静默解锁 |
| ADR-05 | mitigation 按进程能力分层，Tier-1 失败即退出 | 无 | 提高注入门槛且不破坏 WebView2 |
| ADR-06 | 常驻服务剥离安装能力，运行时 IOCTL 保留 | 无 | 管道洞不再等于 SYSTEM 全能力 |
| ADR-07 | 宿主零口令，口令读取下沉 worker | ADR-02/04 | host 内存无口令字符串 |
| ADR-08 | 审计与配额接入网关，服务会签关键事件 | ADR-03 | 批量窃取留痕可取证 |
| ADR-09 | 六道构建门禁固定上述边界 | 全部 | 长期不退化 |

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
- 命令分为四类：元数据、会话读、会话写、敏感；未登记即拒绝
- 敏感类要求原生确认；会话读累计条数配额；所有拒绝与超限写审计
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

| 进程 | Tier-1（失败即退出） | Tier-2（记录并上报） |
| --- | --- | --- |
| host | ExtensionPointDisable、ImageLoad（NoRemote/NoLowLabel/PreferSystem32）、RedirectionTrust、StrictHandle | SignaturePolicy、CFG |
| worker | ACG、ChildProcess、ImageLoad、StrictHandle、ExtensionPointDisable | CFG、RedirectionTrust |
| service | DEP、CFG、DynamicCode、ExtensionPoint、ImageLoad | RedirectionTrust |

- host 不设 ACG，原因是 WebView2 依赖 V8 JIT
- CFG 由构建期开启：CMake `/guard:cf`、Rust `-C control-flow-guard`；运行时策略只验证
- Tier-1 失败：host 显示原生错误对话框并退出；worker/service 直接退出

### 后果

- 正向：加固失败不再静默降级
- 负向：旧系统或特殊环境可能无法启动，需要明确的兼容性验收
- 约束：不得为了兼容把 Tier-1 降为 Tier-2，除非修订本 ADR

### 反证条件

若 Tier-1 策略失败后进程仍继续运行，本决策不成立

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

- 网关所有拒绝、超限、敏感操作接入现有审计链
- 关键事件（unlock、export、配额超限、审计链启动校验）由服务会签
- 配额：会话读 50,000 条/会话；导出 3 次/用户/小时；unlock 5 次/用户/分钟；批量导入 10 次/用户/小时
- 审计链在服务启动时校验完整性，断裂即写事件日志

### 后果

- 正向：批量窃取留痕，可取证
- 负向：审计写入增加少量延迟；配额需要产品确认阈值
- 边界：同用户可删除审计文件，但链断裂可检测，不能阻止删除

### 反证条件

若网关拒绝或配额超限不产生审计事件，本决策不成立

---

## ADR-09 构建门禁

### 决策

六道门禁，任一失败即构建失败：

1. worker/core 导出表为空（`dumpbin /exports` 无 `Verthys_*`）
2. worker 导入表不含 `verthys.dll`
3. 常驻服务导入表白名单
4. capability 覆盖率：策略表中的命令与 capability 一致
5. 策略覆盖率：`generate_handler!` 中每条命令都在策略表登记
6. 生产签名 pin 非空，且与 worker/service 校验常量一致

### 后果

- 正向：架构回退会立即暴露
- 负向：CI 时间增加；新增命令必须同步策略表与 capability

---

## 被否方案

| 方案 | 否决理由 |
| --- | --- |
| 五域全量架构（密钥服务化 + 原生渲染 + TPM 在场 + 内核身份） | 成本陡增、收益递减、新增长期维护负担，超出项目约束 |
| TPM 密封 + 安全桌面/Hello 在场 | 体验破坏、实现复杂，且无内核保护时仍拦不住注入 |
| 原生渲染敏感字段 | UI 重写成本最高，维护沉重 |
| 内核 T1/T2/T3 | 依赖驱动交付与测试签名环境，长期维护重 |
| 保留 DLL + 调用者校验 | 同用户可 patch 校验，只是提高门槛，不如静态链接彻底 |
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
| fail-closed 与旧系统兼容 | Tier-1 不允许降级；兼容性通过验收环境解决 |
| 服务拆分与 T2 驱动通信 | 只移出安装能力，运行时 IOCTL 保留 |
| unlock 安全与自动解锁体验 | 保留自动解锁但改为一次显式点击 |
| 审计防篡改与同用户可删文件 | 接受删除，通过链断裂检测与事件日志留痕 |
