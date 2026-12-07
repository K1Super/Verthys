# 配置项说明（构建 / 运行 / 打包）
> 全部构建环境变量、脚本参数、Tauri 配置与运行时开关的含义、默认值与影响。
>
> Last updated: 2026-11-17 · 维护人：K1Super

本文档覆盖 `scripts/lib/env.load.ps1`（环境变量唯一来源）、根 `build_production.ps1` /
`build_dev.ps1`（参数）、`verthys-tauri/src-tauri/tauri.conf.json`、`verthys-tauri/package.json`
以及 C/Rust 源码中读写的运行时环境变量。每项标注 **构建期 / 运行期 / 仅 Windows**。

## 1. 构建环境变量（`scripts/lib/env.load.ps1`，零硬编码）

`env.load.ps1` 只从系统环境变量读取，脚本内不含绝对路径/版本号/密钥/镜像 URL；两种来源均不可用时立即 fail-fast。

### 1.1 环境来源 1：`VERTHYS_*` 显式注入（本机定制安装，构建期，仅 Windows）
| 变量 | 含义 | 默认值 | 缺失行为 |
|---|---|---|---|
| `VERTHYS_VS_ROOT` | Visual Studio 安装根目录 | 无（与来源 2 二选一） | 两种来源都缺失时抛出并拒绝构建 |
| `VERTHYS_MSVC_VER` | MSVC 工具链版本号 | 无（与来源 2 二选一） | 同上 |
| `VERTHYS_SDK_ROOT` | Windows SDK 安装目录 | 无（与来源 2 二选一） | 同上 |
| `VERTHYS_SDK_VER` | Windows SDK 版本号 | 无（与来源 2 二选一） | 同上 |

### 1.1.1 环境来源 2：已注入的 MSVC 开发者环境（CI / 开发者命令提示符）
检测条件：`VCToolsInstallDir` 非空、`INCLUDE` 与 `LIB` 非空、PATH 中可解析
`cl.exe`。满足时不覆盖 INCLUDE / LIB / PATH，仅反推 VS / MSVC / SDK 路径；
生成器由 `vswhere` 探测（如 `Visual Studio 17 2022` / `Visual Studio 18 2026`），
CMake 优先使用 VS 内置副本，缺失时回退 PATH。两种来源按“显式注入优先”选择。

### 1.2 可选环境变量
| 变量 | 含义 | 默认值 | 影响 |
|---|---|---|---|
| `VERTHYS_GH_MIRROR` | GitHub 镜像（Tauri 下载 NSIS/WiX 工具用，国内可设 ghproxy） | 空（不生效） | 非空时写出 `TAURI_BUNDLER_TOOLS_GITHUB_MIRROR` |
| `VERTHYS_VS_GENERATOR` | MSVC 生成器名（CMake `-G`） | 来源 1：`Visual Studio 18 2026`；来源 2：`vswhere` 探测真实 VS 版本 | `build_core.*.ps1` 的 CMake 生成器；`build_production.ps1` 在注入环境下固定 Ninja，不使用该值 |

### 1.2.1 发布签名环境变量（构建期，仅 Windows）

production 构建必须能解析发布者证书，否则在 CMake 配置前 fail-fast；local 构建未提供时不启用调用方认证并告警。

| 变量 | 含义 | 默认值 | 影响 |
|---|---|---|---|
| `VERTHYS_SIGNING_THUMBPRINT` | 发布者证书指纹（`CurrentUser\My` / `LocalMachine\My`，需含私钥） | 空 | 与 PFX 二选一；指纹由证书 DER 派生并注入 DLL |
| `VERTHYS_SIGNING_PFX` | 发布者证书 PFX 路径 | 空 | 与指纹二选一；私钥经 `EphemeralKeySet` 只驻留进程内存 |
| `VERTHYS_SIGNING_PFX_PASSWORD` | PFX 口令 | 空 | 仅 PFX 模式使用；不落盘、不打印 |
| `VERTHYS_PUBLISHER_SHA256` | 显式钉扎指纹（64 位十六进制） | 空 | 非空时必须与证书 DER SHA-256 完全一致，否则构建失败 |
| `VERTHYS_ALLOW_UNSIGNED_RELEASE` | 本机复现放行未钉扎 release worker | 空 | 仅 `build_production.ps1 -Profile local` 未解析到发布证书时由脚本设置 `1`；产物禁止分发。`production` 在证书解析阶段 fail-fast，不能借此绕过 |
| `VERTHYS_SIGNING_TIMESTAMP_URL` | RFC 3161 时间戳服务地址 | 空 | 非空时签名附带可信时间戳；为空时告警 |

自建 CA 场景：`VERTHYS_SIGNING_THUMBPRINT` 指向叶证书，构建机必须先把根证书安装到 `Cert:\CurrentUser\Root`（管理员可用 `LocalMachine\Root`）；建议同时设置 `VERTHYS_SIGNING_TIMESTAMP_URL`，否则证书到期后签名失效。

### 1.3 内部派生变量（脚本拼接，非环境输入；仅 Windows）

来源 1 按下表规则拼接；来源 2 直接由已注入环境反推（`MSVC_ROOT` = `VCToolsInstallDir`，CMake 优先 VS 内置、缺失回退 PATH，且不覆盖现成 INCLUDE / LIB / PATH）。

| 变量 | 派生规则 |
|---|---|
| `VERTHYS_MSVC_ROOT` | `{VS_ROOT}\VC\Tools\MSVC\{MSVC_VER}` |
| `VERTHYS_CMAKE_EXE` | `{VS_ROOT}\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe` |
| `VERTHYS_CL_EXE` | `{MSVC_ROOT}\bin\Hostx64\x64\cl.exe` |
| `VERTHYS_LINK_EXE` / `VERTHYS_LIB_EXE` | `{MSVC_ROOT}\bin\Hostx64\x64\link.exe` / `lib.exe` |
| `VERTHYS_INCLUDE` / `VERTHYS_LIB` | MSVC + Windows SDK 的 include/lib 路径（um/ucrt/shared） |
| `VERTHYS_PATH_PREFIX` | MSVC `bin\Hostx64\x64` + SDK `bin\{SDK_VER}\x64` |

### 1.4 应用到进程的变量（env.load 内 `$env:*` 写出，构建期）
| 变量 | 值来源 | 用途 |
|---|---|---|
| `INCLUDE` / `LIB` / `PATH` | 1.3 派生 | cl.exe 头文件/库/工具查找 |
| `CC` / `CXX` | `VERTHYS_CL_EXE` | 强制 cc crate（vswhom-sys 的 C++ 源）用 cl.exe，规避 vswhere/注册表探测失败 |
| `LD` / `AR` | link.exe / lib.exe | 链接/归档工具 |
| `CMAKE_C_COMPILER` / `CMAKE_CXX_COMPILER` | `VERTHYS_CL_EXE` | CMake 编译器固定 |
| `TAURI_BUNDLER_TOOLS_GITHUB_MIRROR` | `VERTHYS_GH_MIRROR`（非空时） | Tauri bundler 工具下载镜像 |

> 注：`VERTHYS_CMAKE_EXE` 是**派生**变量（非用户直接设置），由 `build_production.ps1` 的 CMake 配置步骤以
> `& $VERTHYS_CMAKE_EXE -S ... -B ... -G $VERTHYS_VS_GENERATOR -A x64` 消费。

## 2. 构建脚本参数

### 2.1 `build_production.ps1`（生产一键构建，构建期）
用法：`powershell -ExecutionPolicy Bypass -File build_production.ps1 [-Clean] [-SkipCore] [-SkipWorker] [-SkipTauri] [-SkipService] [-NoPause] [-Profile local|production] [-UpdaterEndpoint <url>] [-AllowInsecureUpdater] [-AllowLocal] [-ReleaseNotes <text>] [-CompatAbiMin <hex>] [-CompatAbiMax <hex>]`
| 参数 | 含义 |
|---|---|
| `-Clean` | 显式全量清理构建产物与打包暂存（build/、worker target/、src-tauri/target/、service-payload/、build_security_service/ 与 staging 三件）；发布构建时使用 |
| `-SkipCore` | 跳过 C 核心 DLL 构建（DLL 已存在时） |
| `-SkipWorker` | 跳过 worker 构建（二进制已存在时）；启用发布签名时禁止使用 |
| `-SkipTauri` | 跳过 Tauri 打包（仅构建组件时） |
| `-SkipService` | 跳过阶段 3.6 的 P2 服务构建与分发；与 `-Clean` 互斥，且复用载荷必须与服务产物记录一致 |
| `-NoPause` | 失败/成功不暂停等待 Enter（CI 场景） |
| `-Profile production` | 默认值；要求发布者证书，启用调用方认证与三件签名 |
| `-Profile local` | 本机复现；未提供证书时显式关闭调用方认证并告警 |
| `-UpdaterEndpoint` | 更新清单端点覆盖；默认读取 `VERTHYS_UPDATER_ENDPOINT` |
| `-AllowInsecureUpdater` | 放行 HTTP + IP 自建更新端点 |
| `-AllowLocal` | 允许 local profile 的回环明文端点 |
| `-ReleaseNotes` | 写入发布物料的版本说明 |
| `-CompatAbiMin` / `-CompatAbiMax` | 清单兼容 ABI 区间，默认 min `0x000B`、max 取当前 ABI |

流程：阶段 0 清进程 → 0.1 更新域边界门 → 0.2 版本载体同步 → 0.5 加载 env → 0.6 依赖/补丁校验 → 1 C 核心 DLL → 1.1 `.vsec` 注入 + DLL 签名 + 契约刷新 → 1.2 调用方认证功能门禁 → 2 worker（静态链接核心；map 校验 → `.rhat` → `.vsec` → 签名 → 复核）→ 3 部署二进制 + 哈希校验 → 3.6 P2 服务构建与分发 → 4 Tauri（打包前签名主程序 + NSIS）→ 5 产物校验。构建期额外设置 `$env:CARGO_INCREMENTAL="0"`（纵深防御 LNK1181）与 `$env:VERTHYS_CORE_LIB_DIR`（三库统一暂存目录）；worker 不再接收 `VERTHYS_DLL_PATH`。

### 2.2 `build_dev.ps1`（开发启动器，构建期 + 运行期）
无命令行参数。步骤：加载 env → 清残留进程 → 检查端口 1420 → 校验依赖/补丁 → 校验核心二进制
（缺失时回退 `build_production.ps1 -Profile local -AllowLocal -SkipTauri -NoPause`）→ `npx tauri dev`。
开发运行期消费生产构建产物：`verthys-worker/target/{release,debug}`；发布包不再交付 `verthys.dll`。

### 2.3 `scripts/build/build_core.release.ps1`（独立 Release DLL，构建期）
用法：`powershell -ExecutionPolicy Bypass -File scripts/build/build_core.release.ps1 [-Clean] [-NoPause] [-ReleaseSigning] [-TestHooks] [-RequireTestIsolation]`
`-ReleaseSigning` 启用调用方认证并对 DLL 做 Authenticode 签名，需要与 `build_production.ps1` 相同的证书环境变量；未传时始终产出未签名 DLL（即使环境里残留证书变量，也只提示不启用），保证 CI 质量门的未签名口径不漂移。
`-TestHooks` 仅用于攻击回归测试：允许 `VERTHYS_TEST_STATE_DIR` 覆盖熔断/回滚状态目录，测试见证域按该目录派生；不可与 `-ReleaseSigning` 同时使用。生产构建（`build_production.ps1`）显式传 `VERTHYS_TEST_HOOKS=OFF`，生产 DLL 不含该代码。
`-RequireTestIsolation` 必须与 `-TestHooks` 同时使用：缺少隔离目录时拒绝初始化，供自动化测试构建使用；dev 启动器构建不传，允许 dev 应用操作用户真实容器。

## 3. Tauri 配置（`src-tauri/tauri.conf.json`）

| 键 | 值 | 说明 |
|---|---|---|
| `productName` | `Verthys`（品牌仅 Verthys） | 安装包/窗口名 |
| （无 `version` 字段） | 不承载 | 构建期自动继承 `src-tauri/Cargo.toml` 的 crate 版本；唯一手改点为根 `VERSION` 文件（`ci/sync_version.ps1` 同步其余载体） |
| `identifier` | `com.verthys.app` | 包标识 |
| `build.devUrl` | `http://localhost:1420` | 开发服务器（Vite） |
| `build.frontendDist` | `../dist` | 前端产物目录 |
| `build.beforeDevCommand` | `npm run dev` | 开发前命令 |
| `build.beforeBuildCommand` | `npm run build` | 打包前命令 |
| `app.windows[0]` | 1100×720，min 900×600，`decorations:false`，`transparent:true`，`resizable:true`，`center:true`，`devtools:false` | 主窗口（无边框透明） |
| `app.security.csp` | `default-src 'self'` 等（见源码） | 内容安全策略，仅 Windows WebView2 |
| `bundle.active` | `true` | 启用打包 |
| `bundle.targets` | `["nsis"]` | 仅 NSIS 安装包（Windows） |
| `bundle.createUpdaterArtifacts` | `true` | 生成更新签名与物料 |
| `bundle.windows.allowDowngrades` | `true` | 允许安装器降级（更新清单另有闸门） |
| `bundle.windows.nsis.installMode` | `perMachine` | 全机安装到 `%ProgramFiles%\Verthys`，一次 UAC |
| `bundle.windows.nsis.installerHooks` | `./installer-hooks.nsh` | POSTINSTALL/PREUNINSTALL 服务安装与卸载 |
| `bundle.useLocalToolsDir` | `true` | 使用本地工具目录 |
| `bundle.icon` | 32/128/128@2x PNG + icns + ico | 图标 |
| `bundle.resources` | `service-payload/VerthysSecuritySvc.exe` + `service-payload/VerthysSetup.exe` + `service-payload/VerthysRootCA.cer` | 打包 P2 服务与安装器载荷（从 src-tauri/ 查找）；发布包不再包含 `verthys.dll` |
| `bundle.externalBin` | `["binaries/verthys-worker"]` | 外部 worker 二进制（src-tauri/binaries/） |

## 4. 前端脚本（`verthys-tauri/package.json`，构建期/开发期）
| script | 命令 | 用途 |
|---|---|---|
| `dev` | `vite` | 启动 Vite 开发服务器 |
| `build` | `vue-tsc --noEmit && vite build` | 类型检查 + 前端产物构建 |
| `preview` | `vite preview` | 本地预览构建产物 |
| `tauri` | `tauri` | 调用 `@tauri-apps/cli`（`npm run tauri build` 打包） |

## 5. 运行时环境变量（运行期）

**结论：产品运行路径不读取任何 `VERTHYS_` 前缀的运行时环境变量**；仅测试钩子构建读取 `VERTHYS_TEST_*`（如 `VERTHYS_TEST_STATE_DIR`、`VERTHYS_TEST_MACHINE_LIMITER_BYPASS`、`VERTHYS_TEST_SERVICE_*`），生产构建不包含这些分支。测试钩子构建分两种：dev 运行构建（`build_dev`）未设置隔离目录时回落生产状态路径，用于打开/创建真实容器；自动化测试构建（`VERTHYS_TEST_REQUIRE_ISOLATION=ON`）缺少隔离目录即拒绝初始化。也不对 WebView2 / GPU 参数做任何运行时环境变量写出。运行时读取的环境变量仅有以下事实：

- 运行期**读取**的标准系统变量（仅 Windows 相关路径/指纹逻辑，非 VERTHYS_ 前缀）：
  `HOME` / `XDG_DATA_HOME`（非 Windows 路径分支）、`USERPROFILE`、`APPDATA`、`ProgramFiles`、
  `ProgramFiles(x86)`、`HOSTNAME`、`SystemRoot`、`PATH`、`TEMP`（`std::env::temp_dir`）。
- `core/src/crypto/pepper/verthys_pepper.c` 的 POSIX 路径分支读取 `HOME`（Windows 不使用）。
- 便携模式：数据目录由 Cargo feature `portable_mode`（编译期固化，**禁用**运行时环境变量切换 `%LOCALAPPDATA%`），
  仅接受受信命令行参数 `--data-dir`（入口层校验）。命令行参数解析见 `src/main.rs` / `middleware/context.rs`。

## 6. 更新域参数（构建期 / 运行期）

| 参数 | 默认值 | 说明 |
|---|---|---|
| 构建 profile | `production` | 默认 production，端点默认 HTTPS；`-AllowInsecureUpdater` 可放行 HTTP + IP；local 需显式 `-AllowLocal`，允许回环明文 |
| 更新渠道 | 配置值 | 基础配置 `stable`，local 覆盖为 `local`；运行时从配置读取，前端不传参 |
| 清单端点 | 无（基础配置） | `tauri.local.conf.json` 与 production 注入配置分别提供；运行期审计协议与主机 |
| Authenticode | 关闭 | 更新器侧附加校验默认 `require=false`；构建发布签名由 `build_production.ps1 -Profile production` 强制 |
| 证书钉扎 | 可选 | `authenticode.subject` 与 `authenticode.thumbprint`（40 位十六进制）同时支持 |
| 下载重试 | 最多 3 次重试（2 / 5 / 10 秒） | 由 Rust 更新服务执行，失败归 `E_UPDATER_NETWORK` |
| 检查超时 | 30 秒 | 插件检查清单 |
| 下载连接超时 | 15 秒 | 单次连接 |
| 下载总超时 | 10 分钟 | 含重试 |
| 磁盘余量 | 安装包大小 × 2 + 100 MB | 预检阈值 |
| 健康自检超时 | 20 秒 | worker 就绪；DLL 与 ABI 由 worker 初始化覆盖 |
| 最大安装包 | 512 MB | 超过即拒绝，避免内存耗尽 |
| 日志保留 | 7 天 / 单文件 5 MB | 更新事件 JSONL |
| 发布前置 | `ci/release_preflight.ps1` | production 要求端点可达与干净工作区；HTTP + IP 需 `-AllowInsecureUpdater`；发布前置不校验代码签名证书，构建签名由 `build_production.ps1` 强制 |
| 兼容 ABI | 默认 min `0x000B`，max 取当前 ABI `0x0014` | 清单 `compatibility.abi` 必须覆盖当前值 |
| 兼容容器 | 当前格式（`VERTHYS_CONTAINER_FORMAT_VERSION=4`） | 清单 `compatibility.container` 必须覆盖当前值 |

## 7. 交叉引用

- 依赖版本与升级：`THIRD_PARTY.md`。
- 构建产物/部署：根 `build_production.ps1` 注释；`GETTING_STARTED.md`。
- 安全边界：`SECURITY_DESIGN.md`。