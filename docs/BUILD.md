# 构建指南（BUILD）

> 全量/增量构建矩阵、分阶段构建流程、产物落点与常见构建错误的排查修复。
>
> Last updated: 2026-11-17 · 维护人：K1Super

构建由根目录 `build_production.ps1`（生产）与 `build_dev.ps1`（开发）驱动，另有两支 core 专用脚本：`scripts/build/build_core.dev.ps1`、`scripts/build/build_core.release.ps1`。本文件聚焦生产构建链路，依赖安装见 [GETTING_STARTED.md](GETTING_STARTED.md)。

## 1. 仅 Windows 平台

Verthys 仅支持 Windows / MSVC / x64。工具链来源有两种：本地 `VERTHYS_*` 变量显式注入（CMake Visual Studio 生成器，`VERTHYS_VS_GENERATOR` 默认 `Visual Studio 18 2026`，`-A x64`）；或复用已注入的 MSVC 开发者环境（CI `ilammy/msvc-dev-cmd@v1`、`arch: x64`、开发者命令提示符），此时由 `env.load.ps1` 反推路径并经 `vswhere` 探测真实 VS 版本。生成器选择按脚本职责：`build_production.ps1` 在注入环境下用 Ninja 单配置，`build_core.release.ps1` 与 `build_core.dev.ps1` 始终用 Visual Studio 多配置（`core.yml` 的 Release 步骤依赖 `build/core/Release/verthys.dll`）。产物命名含 `x86_64-pc-windows-msvc`；不存在其他平台的构建脚本。

## 2. 构建矩阵（参数定义见 `build_production.ps1` 的 `param` 块）

| 参数组合 | 适用场景 |
|---|---|
| （无参数） | 全量：stage 0/0.5/0.6 前置 + C 核心 + worker(release+debug) + 部署复制与哈希校验 + 前端类型检查 + Rust 检查 + NSIS 打包 + 产物校验 |
| `-Clean` | 显式全量清理构建产物与打包暂存（`build/`、worker `target/`、`src-tauri/target/`、`service-payload/`、`build_security_service/` 与 staging 三件）；发布构建时使用 |
| `-SkipCore` | C DLL 已存在且无需重编（跳过阶段 1 的编译；仍执行 `.vsec` 注入、签名、契约刷新与调用方认证门禁） |
| `-SkipWorker` | 跳过 worker 重建；复用前校验 schema 2 绑定记录、当前源库与 `build/worker-libs` 暂存副本三方一致，并校验 worker 哈希、`.vsec`、`.rhat` 与签名 |
| `-SkipTauri` | 仅构建组件、不打包（`build_dev.ps1` 预检回调即用此参数） |
| `-NoPause` | 失败/成功后不暂停等待 Enter（CI 场景；双击运行不传以查看输出） |

## 3. 分阶段流程

### 前置步骤（阶段 0 / 0.1 / 0.2 / 0.5 / 0.6）

1. `阶段 0`：仅终止可执行文件位于本仓库内的 `cargo/rustc/Verthys/verthys-worker` 进程（避免误伤其他项目与 IDE），并清理 `.cargo-lock` 锁文件。
2. `阶段 0.1`：更新域边界门（`ci/check_updater_boundary.ps1`）：WebView 不得获得安装类命令权限。
3. `阶段 0.2`：版本载体同步（`ci/sync_version.ps1`），根 `VERSION` 与各载体漂移即失败。
4. `阶段 0.5`：探测已注入的 MSVC 环境（`VCToolsInstallDir` + `INCLUDE` + `LIB` + PATH 中的 `cl.exe`）。已注入则沿用并选 Ninja；未注入时 dot-source `scripts/lib/env.load.ps1`（`VERTHYS_*` 四变量，选 Visual Studio 生成器）。
5. `阶段 0.6`：清理旧 `build_err.log`、校验 `node_modules`（缺失时以 `package-lock.json` 为唯一事实源执行 `npm ci`）、校验 `keyboard-types-patched` 本地补丁、只读校验 Cargo 锁文件中的本地补丁条目。

### 阶段 1：C 核心安全 DLL（CMake Release）

```powershell
# 已注入 MSVC 环境（CI）：Ninja 单配置
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build

# 本地 VERTHYS_* 路径：Visual Studio 多配置
& $VERTHYS_CMAKE_EXE -S . -B build -G $VERTHYS_VS_GENERATOR -A x64
& $VERTHYS_CMAKE_EXE --build build --config Release
```

编译加固 `/O2 /GL /GS /guard:cf`；`rhash_gen` POST_BUILD 注入 `.rhat` 运行时哈希表。DLL 位置由 `build/core/verthys.artifacts.json` 契约给出（Ninja 为 `build/core/verthys.dll`，Visual Studio 为 `build/core/Release/verthys.dll`），脚本不按生成器猜路径。

### 阶段 1.1：.vsec 完整性基准注入 + Authenticode 签名 + 契约刷新

`build_production.ps1` 在 DLL 产出后统一调用 `scripts/lib/vsec.ps1` 的 `Update-VsecBaseline`（与 `scripts/build/build_core.release.ps1` 共用同一实现），把 `.text / .rdata / .rhat` 的文件内容 HMAC-SHA256 写入 DLL 的 `.vsec` 只读节。启用发布签名时，随后由 `scripts/lib/release_signing.ps1` 对 DLL 做 Authenticode 签名并复核签名者指纹；签名只追加 PE 安全目录，不改写 `.vsec` 覆盖的节。最后按最终字节重生成产物契约（`scripts/lib/artifacts.ps1` 的 `Write-VerthysArtifactContract`），校验 SHA256、版本、格式版本与生成器一致。

`.vsec` 全零会被运行时视为开发构建而跳过验签，所以生产链路不允许跳过此步；`-SkipCore` 同样执行（注入幂等）。两条生产链路（一键打包与独立 core Release 脚本）使用同一注入器、同一签名实现与同一契约写入器，口径完全一致。

### 阶段 1.2：调用方认证功能门禁

启用发布签名时，构建在契约刷新后执行正负对照：未签名宿主加载签名 DLL 必须返回 `INIT result=0x00000016`（UNAUTHORIZED）；用发布者证书签名的临时宿主副本必须返回 `INIT result=0x00000000`。临时宿主只用于门禁，结束后删除，不进入仓库与交付物。

### 状态隔离与攻击回归

熔断/回滚状态固定落在 `SHGetKnownFolderPath(FOLDERID_LocalAppData)\Verthys\Security`，生产构建不接受任何环境变量改写。攻击回归使用 `build_core.release.ps1 -TestHooks -RequireTestIsolation` 构建的测试 DLL，由 `tests/security/run.ps1 -Suite vault -Profile standard` 调度的 `tests/attack/run.ps1` 设置 `VERTHYS_TEST_STATE_DIR` 指向临时目录；缺少隔离目录时测试构建拒绝初始化。dev 启动器使用 `-TestHooks`（不加强制隔离），使 dev 应用可打开/创建真实容器。测试见证域按隔离目录派生，多个攻击子进程共享同一轮测试域、不同轮次互不影响。生产构建显式传 `-DVERTHYS_TEST_HOOKS=OFF`，生产 DLL 中不存在该代码路径（可用字符串扫描复核）。

### 阶段 2：verthys-worker（Rust release + debug）

```powershell
$env:CARGO_INCREMENTAL = "0"
$env:VERTHYS_CORE_LIB_DIR = <verthys_core_static.lib + flatccrt.lib + libsodium.lib 统一暂存目录>
Remove-Item Env:VERTHYS_THIRD_PARTY_LIB_DIR -ErrorAction SilentlyContinue   # 禁止绕过暂存目录
$env:VERTHYS_PUBLISHER_SHA256 = <发布者证书 SHA-256>   # release 必填
cargo build --release      # 阶段 2 主线
cargo build                # debug（开发环境用，失败仅告警不影响打包）
```

`$env:CARGO_INCREMENTAL = "0"` 为阶段 2 内的纵深防御，与 `Cargo.toml [profile.dev] incremental=false` 共同规避 LNK1181。worker 静态链接 `verthys_core_static.lib`，不再加载 DLL、不再固化 DLL 摘要；构建后按顺序执行 map 校验 → `rhash_gen` 补丁 → `.vsec` 注入 → Authenticode → `.vsec` 复核，然后才复制打包。

`local` profile 未解析到发布证书时，`build_production.ps1` 会设置 `VERTHYS_ALLOW_UNSIGNED_RELEASE=1`，允许生成未钉扎 release worker 供本机复现；该产物不可分发。`production` 缺少发布者 pin 时仍由 worker `build.rs` 直接失败。

### 阶段 3：部署打包素材（单一生产者）

- 由 `scripts/build/stage_bundle_assets.ps1` 统一完成：复制 `verthys-worker.exe` → `src-tauri/binaries/verthys-worker-x86_64-pc-windows-msvc.exe`，同步 worker 到 Tauri `target/{release,debug}/`，逐文件哈希复核后写入 `bundle-assets.json`；同时清理历史遗留的 `src-tauri/verthys.dll` 与 target 目录 DLL 副本。
- 清单记录通道（dev/production）、版本与 worker 哈希（schema 2）；`build.rs` 据此拒绝通道错配与过期素材。worker 已静态链接核心，发布包不再交付 `verthys.dll`；worker 与静态核心的配对由 `build/core/worker.artifacts.json`（schema 2）固化，`-SkipWorker` 复用前对源库、暂存副本与记录做三方比对。
- 同一脚本被 `build_dev.ps1` 与两个 CI 作业调用；禁止再手工 `Copy-Item` 部署打包素材。

### 阶段 4：Tauri 打包（NSIS 安装包，含两个前置门）

> 阶段 3.6 先构建并分发 P2 服务载荷，详见 §7。

1. 前端类型检查：`npx vue-tsc --noEmit`。
2. Rust 编译检查：`cargo check`（在 `src-tauri/`）。
3. Tauri 打包：`npm run tauri build`，NSIS 安装包落到 `src-tauri/target/release/bundle/nsis/*.exe`。
4. 启用发布签名时，生成的 profile 覆盖层注入 `bundle.windows.signCommand`：打包器在写入 bundle type 补丁（会改写 PE、使既有签名失效）之后，按 package type 调用发布者签名入口，对主程序、NSIS 卸载器、安装包与 NSIS 插件副本签名并复核，随后生成 updater `.sig`。构建完成后，`build_production.ps1` 再以钉扎指纹复核安装包 Authenticode，并在安装包被改写时重新生成 `.sig`。禁止改用 `beforeBundleCommand`：它早于补丁执行，签名必然在安装包内变为 `HashMismatch`。

### 发布签名前置条件

production 构建必须能解析发布者代码签名证书，缺失即 fail-fast；local 构建未提供证书时显式关闭调用方认证并告警，产物禁止作为发布候选。

| 环境变量 | 用途 |
|---|---|
| `VERTHYS_SIGNING_THUMBPRINT` | 证书库指纹（`CurrentUser\My` 或 `LocalMachine\My`，需含私钥），推荐方式 |
| `VERTHYS_SIGNING_PFX` + `VERTHYS_SIGNING_PFX_PASSWORD` | PFX 路径与口令；私钥经 `EphemeralKeySet` 只驻留进程内存 |
| `VERTHYS_PUBLISHER_SHA256` | 可选显式钉扎；必须与证书 DER SHA-256 完全一致，不一致即失败 |
| `VERTHYS_SIGNING_TIMESTAMP_URL` | 可选 RFC 3161 时间戳服务；未设置时签名无时间戳并在构建日志告警 |

证书必须被目标系统信任：运行期调用方校验使用 `WinVerifyTrust`，链不受信会按 fail-closed 拒绝启动。

## 4. 产物落点与命名

| 产物 | 路径 |
|---|---|
| C 核心 DLL（不随包交付） | `build/core/verthys.dll`（Ninja）或 `build/core/Release/verthys.dll`（Visual Studio）；仅用于调用方认证门禁与核心测试 |
| worker 打包产物 | `verthys-tauri/src-tauri/binaries/verthys-worker-x86_64-pc-windows-msvc.exe` |
| worker（release） | `verthys-tauri/verthys-worker/target/release/verthys-worker.exe` |
| worker（debug） | `verthys-tauri/verthys-worker/target/debug/verthys-worker.exe` |
| DLL 打包副本 | 不存在；发布包与 `src-tauri/` 不得再部署 `verthys.dll` |
| NSIS 安装包 | `verthys-tauri/src-tauri/target/release/bundle/nsis/*.exe` |
| 前端产物 | `verthys-tauri/dist/`（`tauri.conf.json` 的 `frontendDist` 指向 `../dist`） |

## 5. 常见构建错误（症状 → 根因 → 修复，注明脚本阶段而非易漂移的行号）

| 症状 | 根因 | 修复 | 来源 |
|---|---|---|---|
| 双击构建脚本窗口一闪而过、无任何错误（`ParseError`） | 脚本未保存为 UTF-8 with BOM，PowerShell 5.1 按 ANSI/GBK 解码，中文注释乱码破坏字符串/括号配对；解析错误发生在任何代码执行前，`try/catch` 与 `Read-Host` 失效 | 用支持 BOM 的编辑器将脚本另存为 UTF-8 with BOM，确认文件头 3 字节 `EF BB BF` | `build_production.ps1` 头注释；三支 core 脚本与 `scripts/lib/*.ps1` 同 |
| cl 链接报 `LNK2019`：`vswhom_find_visual_studio_and_windows_sdk` 未解析 | `cl.exe` 不在 PATH，cc crate 无法编译 `vswhom-sys` 的 C++ 源 | 先 dot-source `scripts/lib/env.load.ps1`（设置 CC/CXX=cl.exe 及 INCLUDE/LIB/PATH），覆盖 vswhere/注册表探测 | `scripts/lib/env.load.ps1`；`build_dev.ps1` 阶段 0；`build_production.ps1` 阶段 0.5 |
| `LNK1181`：无法打开输入文件 `windows.0.52.0.lib` / `windows.x.xx.x.lib` | dev profile 增量编译与 raw-dylib 导入库生成竞态：增量编译复用缓存 metadata 时 build script 的 `rustc-link-search` 输出未生效 | `[profile.dev] incremental=false`（主修复）+ `$env:CARGO_INCREMENTAL=0`（纵深）+ `.cargo/config.toml` 的 `--cfg=windows_raw_dylib` | `build_production.ps1` 阶段 2；`verthys-worker/Cargo.toml` 的 `[profile.dev]`；`src-tauri/Cargo.toml`；`src-tauri/.cargo/config.toml` |
| cargo 构建因残留锁文件异常 | 上次未正常退出的 `.cargo-lock` 残留 | 构建已自动清理（阶段 0 + 阶段 5 收尾） | `build_production.ps1` 阶段 0 预清理与收尾 |
| `npm ci` 触发“stderr 被包装为 ErrorRecord”导致脚本终止 | `$ErrorActionPreference="Stop"` 下 npm 把进度/警告写到 stderr | 已改为变量捕获模式（先捕获再逐行处理） | `build_production.ps1` 阶段 0.6 |
| `keyboard-types-patched 目录缺失` / 补丁内容不完整 | `Cargo.toml [patch.crates-io]` 指向 `../keyboard-types-patched`，用于修复 bitflags! 内 serde 派生语法 | 确保该目录及 `Cargo.toml`、`src/modifiers.rs` 存在 | `build_production.ps1` 阶段 0.6 |
| 前端 vite 构建报“文件被另一进程占用” | `node`/`esbuild` 残留进程持有 `dist/` 或缓存文件句柄 | 定位占用进程并结束：`Get-Process node,esbuild`，找到后 `Stop-Process -Id <PID> -Force`，再重试；与阶段 0 杀死僵尸进程同源机制 | 通用诊断法；关联 `build_production.ps1` 阶段 0 |
| dev 模式“worker 就绪信号超时” | `src-tauri/target/{debug,release}/` 下存在旧版 worker 副本被旧 `resolve_worker_path` 优先匹配 | 阶段 3 已把新 worker 同步到 target 树并做哈希校验，覆盖 fallback 路径 | `build_production.ps1` 阶段 3 |
| CI 构建与本地行为差异 | CI 的 core Release 步骤走 `build_core.release.ps1` → Visual Studio 多配置（`build/core/Release/verthys.dll`）；`build_production.ps1` 注入环境走 Ninja；本地 `VERTHYS_*` 路径为 Visual Studio 多配置；测试 exe 布局随生成器不同 | 按各自上下文使用对应命令；产物路径一律以 `build/core/verthys.artifacts.json` 为准 | `.github/workflows/core.yml`；`scripts/lib/env.load.ps1` 来源 2 |
| worker 启动报 `.vsec`/签名错误 | worker 未完成 `.rhat` 补丁、`.vsec` 注入或签名顺序错误 | 用 `build_production.ps1` 重建；阶段 2 会校验 map/`.rhat`/`.vsec` 与签名顺序 | `build_production.ps1`；`verthys-worker/build.rs` |
| production 构建提示“生产签名缺少发布者证书” | 未注入 `VERTHYS_SIGNING_THUMBPRINT` / `VERTHYS_SIGNING_PFX` | 按发布签名前置条件注入证书后重试；local 复现可改用 `-Profile local` | `scripts/lib/release_signing.ps1` |
| 自建 CA 签名复核返回 `UnknownError` / `NotTrusted` | 构建机未安装 Verthys 根证书，证书链无法验证 | 安装根证书到 `Cert:\CurrentUser\Root`（管理员可用 `LocalMachine\Root`）后重建 | `scripts/signing/Install-VerthysRootTrust.ps1` |

## 6. 相关文档

- 依赖安装：`GETTING_STARTED.md`
- 打包/分发/签名现状：`DEPLOYMENT.md`
- 测试分层与跑法：`TESTING.md`

## 7. P2 安全服务构建与随包安装

```powershell
# 本地测试构建（测试钩子 + 单元测试 + 探针）
pwsh -NoProfile -File scripts/build/build_security_service.ps1 `
  -BuildDir build_security_service_ci -Profile local -TestHooks -RunTests -NoSign

# 生产构建（强制发布者证书、根 CA 指纹与签名）
pwsh -NoProfile -File scripts/build/build_security_service.ps1 -Profile production
```

- 独立 CMake 工程 `security-service/`，不进入根 `add_subdirectory`；静态 CRT、`/guard:cf`、`/NXCOMPAT`、CET 等加固由 `cmake/VerthysHardening.cmake` 统一施加。
- 生产构建已接入 `build_production.ps1` 阶段 3.6（Tauri 打包之前）：构建并签名服务 exe，导出根 CA，计算服务/根 CA 双 SHA-256 并写 artifacts；`-SkipService` 可显式跳过。
- 服务安装逻辑（`/install`、`/uninstall`、`/repair`、`/reset-state`、`/repair-keys`、`/status`）编入独立 `VerthysSetup.exe`；`VerthysSecuritySvc.exe` 只承载运行时，不再包含安装分支。
- 阶段 3.6 将 `VerthysSecuritySvc.exe`、`VerthysSetup.exe` 与 `VerthysRootCA.cer` 复制到 `src-tauri/service-payload`；Tauri perMachine 安装器通过 `installer-hooks.nsh` 在 POSTINSTALL 调用 `VerthysSetup.exe /install /quiet`，PREUNINSTALL 调用 `/uninstall /quiet`。
- 事件日志消息表由 `mc.exe` 编译进服务 exe；构建机需具备 Windows SDK `mc.exe`。
- 产物落点 `build_security_service/<Config>/`；分发副本与带 `service`、`rootCa`、`rootCaSha256` 的 `security-service.artifacts.json` 在 `build_security_service/artifacts/`。
- 生产构建禁止 `-NoSign`；服务 exe 使用发布者证书与时间戳签名，根 CA 指纹在 CMake 配置前注入。
- 应用安装包内不得包含独立服务安装器；阶段 5 会校验 payload 哈希、根 CA 哈希与“无 setup exe”。