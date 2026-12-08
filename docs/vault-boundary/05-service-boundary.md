# 05 — 服务边界

> 本文件对应 ADR-06 与 ADR-15。目标：常驻 SYSTEM 服务只保留运行时必需能力，安装、驱动、SCM、ACL 硬化移入一次性 Setup 二进制
> Last updated: 2026-12-08 · 维护人：K1Super

---

## 0. 批次与取代关系

- 本文件属于 **Batch 2**；Batch 1 未通过阶段门禁前不得实施
- 本文件取代早期 P2 历史方案第 24 条“安装并入服务、不交付独立 Setup”（该方案已按文档治理删除）；运行时协议、机器状态、客户端认证、内核 IOCTL 不变
- 取代标注已在 P2 历史方案中完成，该文档随后按文档治理删除；IPC 字段布局以 `security-service/include/vty_svc_protocol.h` 为准
- 不保留 `VerthysSecuritySvc.exe --install` 兼容别名，不保留双安装路径；开发阶段无旧用户，一步到位
- 升级失败的回滚方式是“回退到上一发布包”，不是“同时保留两条安装路径”

## 1. 能力归属

| 能力 | 常驻服务 | Setup | 说明 |
| --- | --- | --- | --- |
| 命名管道服务 | 保留 | 无 | `\\.\pipe\VerthysSecuritySvc.v1` |
| 客户端 Authenticode 认证 | 保留 | 无 | 发布者钉扎 |
| 机器级限速与状态 | 保留 | 无 | `machine_state` |
| 事件日志 | 保留 | 无 | 消息表已内嵌 |
| 内核策略查询 | 保留 | 无 | `DeviceIoControl` |
| 内核 ARM / REGISTER / DISARM | 保留 | 无 | 运行时生命周期 |
| 目标进程 `OpenProcess` | 保留 | 无 | 客户端身份与内核目标 |
| 服务安装/修改/删除 | 移出 | 保留 | `CreateServiceW` 等 |
| 驱动安装/升级/回滚 | 移出 | 保留 | `.sys` / `.cat` / `.inf` |
| ACL 与注册表硬化 | 移出 | 保留 | `util_acl` / `util_registry` |
| 根 CA 导入 | 移出 | 保留 | `VerthysRootCA.cer` |
| 特权启用（SE_RESTORE / SE_TAKE_OWNERSHIP） | 移出 | 保留 | 仅 ACL 修复使用 |

明确：**运行时驱动通信保留在常驻服务**，T2 内核功能的查询与生命周期命令不受拆分影响

## 2. 产物与构建

### 2.1 目标产物

| 产物 | 内容 | 链接 |
| --- | --- | --- |
| `VerthysSecuritySvc.exe` | `src/` 运行时源 | `verthys_service_runtime` 静态库 |
| `VerthysSetup.exe` | `setup/` 安装源 | `verthys_setup_core` 静态库 |
| `verthys_service_probe.exe` | 测试探针 | 不安装、不分发 |
| `verthys_fake_service.exe` | 测试夹具 | 不安装、不分发 |

### 2.2 静态库拆分

| 库 | 源文件 |
| --- | --- |
| `verthys_service_runtime` | `util_fs.c`、`util_misc.c`、`util_process.c`、`util_eventlog.c`、`state_crypto.c`、`machine_state.c`、`protocol.c`、`service_state.c`、`client_auth.c`、`kernel_guard.c`、`util_identity.c`（仅 SID 与哈希） |
| `verthys_setup_core` | `util_identity.c`（含特权启用）、`util_acl.c`、`util_registry.c`、`setup_main.c`、`setup_common.c`、`setup_service.c`、`setup_fs.c`、`setup_ping.c`、`setup_driver.c`、`setup_commands.c` |

`util_identity.c` 需要拆分为两个源：

- `util_sid.c`：SID 查询、比较、哈希、日志十六进制
- `util_privilege.c`：`vty_enable_privilege`，仅链接进 Setup

## 3. 导入表白名单

### 3.1 常驻服务允许

- `KERNEL32.dll`：文件、进程、管道、同步、`DeviceIoControl`
- `ADVAPI32.dll`：事件日志、令牌查询、注册表读取（仅读取自身配置）
- `bcrypt.dll`：HMAC 状态签名
- `crypt32.dll` / `wintrust.dll`：客户端 Authenticode
- `psapi.dll`：模块枚举
- `SHELL32.dll` / `ole32.dll`：现有依赖保持，若可移除则移除

### 3.2 常驻服务禁止

出现以下任一符号即构建失败：

```
OpenSCManagerW
CreateServiceW
ChangeServiceConfigW
ChangeServiceConfig2W
DeleteService
StartServiceW
ControlService
AdjustTokenPrivileges
SetupDiCreateDeviceInfoList
SetupDiCallClassInstaller
SHCreateDirectoryExW
CopyFileW
MoveFileExW
```

例外：`DeviceIoControl`、`OpenProcess`、`OpenProcessToken`、`LookupPrivilegeValueW` 允许；后者仅用于查询，不启用特权

### 3.3 Setup 允许

Setup 不设导入表限制，但必须满足：

- 自身签名者等于发布者 pin
- 只接受安装包内 `service-payload/` 目录的路径
- 驱动 `.sys` 与 `.cat` 必须同发布者签名，路径必须位于安装目录

## 4. 安装契约

### 4.1 安装流程

```
NSIS 安装器（提权）
  → 解压到安装目录
  → 调用 VerthysSetup.exe --install --install-dir <dir> --channel <channel>
      ├─ 校验自身签名
      ├─ 校验驱动载荷签名（.sys + .cat）
      ├─ 创建/更新服务（binPath = 安装目录\VerthysSecuritySvc.exe）
      ├─ 安装驱动（含 ACL 硬化）
      ├─ 写入注册表配置
      ├─ 导入根 CA
      └─ 启动服务并等待 ready
  → 写安装清单
  → 退出
```

### 4.2 卸载流程

```
NSIS 卸载器（提权）
  → 停止服务
  → 调用 VerthysSetup.exe --uninstall
      ├─ 停止并删除服务
      ├─ 停止并删除驱动
      ├─ 清理安装目录 ACL 与注册表
      └─ 保留用户数据目录
  → 删除安装目录
```

### 4.3 失败与回滚

| 阶段 | 失败动作 |
| --- | --- |
| 自我签名校验 | 退出，不修改系统 |
| 驱动签名校验 | 退出，不安装 |
| 服务创建失败 | 回滚已创建的驱动与注册表 |
| 驱动安装失败 | 回滚服务与已复制文件 |
| 服务启动失败 | 回滚驱动与注册表，保留日志 |
| 用户取消提权 | 安装器清理临时文件并退出 |
| 升级失败 | 安装器回退到上一发布包；不保留双安装路径 |

回滚逻辑复用现有 `setup_commands.c` 的逆序补偿，不新增机制。回退到上一发布包必须同时恢复服务、驱动与注册表版本，不能只替换 EXE。

### 4.4 安装器集成

- `tauri.conf.json` 的 `bundle.resources` 增加 `service-payload/VerthysSetup.exe`
- NSIS `installerHooks` 调用 Setup，替代当前直接调用 `VerthysSecuritySvc.exe --install` 的路径
- 安装包校验：Setup 与 Service 的哈希都写入发布清单
- Setup、Service、驱动载荷必须同一发布者签名；签名顺序与 `.vsec` 注入顺序见构建文档
- 安装器不得接受用户可控的安装目录越界路径；Setup 只接受安装包内 `service-payload/` 与安装目录

## 5. 运行时协议

管道协议保持兼容，但新增消息类型：

- 既有 `PING`/`CHECK` 等请求 64B，响应 128B
- `AUDIT_APPEND` 使用独立长度前缀消息，不复用 64B 固定请求；响应可复用 128B
- `QUOTA_TAKE` 可使用 64B 扩展固定结构；响应 128B
- 协议版本 +1；旧客户端收到未知命令返回 `UNSUPPORTED`，不崩溃、不降级
- 客户端认证：Authenticode 发布者钉扎 + SID；动态客户端额外校验 `verthys.dll` 模块，静态 worker 无该模块时回退校验主镜像发布者签名
- 命令集：`PING`、`CHECK`、`RECORD_FAILURE`、`RESET`、`KERNEL_STATUS`、`KERNEL_ARM`、`KERNEL_REGISTER`、`KERNEL_DISARM`
- 新增 `AUDIT_APPEND` 与 `QUOTA_TAKE`（见 `06-key-lifecycle-audit-quota.md`）

拆分不改变既有命令语义；服务启动时仍校验自身签名（现有 `verify_self_signature`）

## 6. 迁移步骤

1. 拆分 `util_identity.c` 为 SID 与特权两个源
2. 新增 `verthys_setup_core` 与 `verthys_setup` 目标
3. 从 `verthys_security_svc` 移除 `setup/*.c` 与 `util_acl.c`、`util_registry.c`
4. 调整链接库与包含目录
5. 更新 NSIS 安装钩子
6. 增加导入表白名单门禁
7. 运行安装、升级、卸载、回滚四类测试
8. 删除 `VerthysSecuritySvc.exe --install` 分支与相关导入符号
9. 完成 P2 历史方案的取代标注（已完成，该文档已按文档治理删除）

迁移期间保持两个二进制都可独立构建；完成后常驻服务不再包含安装代码，也不保留安装命令别名。

## 7. 验收

| 编号 | 用例 | 期望 |
| --- | --- | --- |
| S-01 | `dumpbin /imports VerthysSecuritySvc.exe` | 无禁止符号 |
| S-02 | 正常安装 | 服务与驱动就绪，T2 查询正常 |
| S-03 | 安装中断（模拟驱动安装失败） | 服务、驱动、注册表回滚干净 |
| S-04 | 卸载 | 服务、驱动、注册表清理，用户数据保留 |
| S-05 | 管道 PING/CHECK/KERNEL_STATUS | 与拆分前一致 |
| S-06 | 未签名客户端连接 | 拒绝 |
| S-07 | 驱动载荷签名不匹配 | 安装失败，系统无残留 |
| S-08 | 服务启动自我签名失败 | 服务不启动，事件日志 3003 |
| S-09 | 从上一发布包升级 | 服务、驱动、注册表升级成功，T2 查询正常 |
| S-10 | 升级中断后回退到上一发布包 | 服务、驱动、注册表恢复到上一版本 |
| S-11 | 调用 `VerthysSecuritySvc.exe --install` | 不存在该分支，调用失败 |
| S-12 | 安装包内 Setup/Service/驱动签名不一致 | 安装失败，系统无残留 |

## 8. 风险

| 风险 | 缓解 |
| --- | --- |
| 拆分导致服务与 Setup 代码分叉 | 共享 `util_fs`/`util_misc`/`util_eventlog`；CI 编译两者 |
| 安装器调用路径变化导致升级失败 | 不保留双路径；用 S-09/S-10 验证升级与回退到上一发布包 |
| Setup 自身被替换 | 自我签名校验 + 发布清单哈希 + 安装包校验 |
| 导入表白名单误报 | 白名单按符号，不按 DLL；CI 先以审计模式运行一个周期，release 必须失败 |
| 驱动通信被误移出 | 文档与 ADR 明确保留；验收 S-02 覆盖 T2 查询 |
| P2 文档与新方案冲突 | ADR-15 取代标注；09 记录变更；禁止双轨实现 |
