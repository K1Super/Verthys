use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

include!("src/security/gateway/policy_parse.rs");

fn main() {
    validate_gateway_policy();
    tauri_build::build();

    let out_dir = std::env::var("OUT_DIR").unwrap();

    // ===== 1. 前端资源哈希校验 =====
    // 计算 dist 目录中所有文件的 SHA-256，生成 resource_hashes.rs
    let dist_dir = PathBuf::from("../dist");

    // 修复修复：release 模式下强制校验 dist/ 存在且包含 index.html
    //
    // 根因：用户用 `cargo build --release` 直接构建（跳过 `tauri build` 的
    // beforeBuildCommand），若 dist/ 缺失或为空，tauri::generate_context!()
    // 嵌入空资源 → EXE 运行时 WebView2 白屏/浏览器错误页。
    //
    // 修复：release 模式下 dist/ 缺失或缺 index.html 时编译失败，
    // 引导用户先执行 `npm run build` 或使用 `tauri build`。
    if !dist_dir.exists() {
        if !cfg!(debug_assertions) {
            panic!(
                "❌ 前端 dist 目录不存在！\n\
                 请先执行 `npm run build`（或 `yarn build`）构建前端资源，\n\
                 或直接使用 `tauri build`（会自动执行 beforeBuildCommand）。\n\
                 详见 tauri.conf.json → build.beforeBuildCommand"
            );
        }
        println!("cargo:warning=前端 dist 目录不存在，跳过哈希生成（dev模式）");
        generate_empty_hashes(&out_dir);
    } else if !dist_dir.join("index.html").exists() {
        if !cfg!(debug_assertions) {
            panic!(
                "❌ 前端 dist 目录缺少 index.html！dist 目录可能不完整。\n\
                 请重新执行 `npm run build`（或 `yarn build`）构建前端资源。"
            );
        }
        println!("cargo:warning=前端 dist 目录缺少 index.html（dev模式跳过）");
        generate_empty_hashes(&out_dir);
    } else {
        let mut entries: Vec<(String, String)> = Vec::new();
        collect_hashes(&dist_dir, &dist_dir, &mut entries);
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut code = String::new();
        code.push_str("/// 自动生成：前端资源 SHA-256 哈希清单\n");
        code.push_str("/// 由 build.rs 在编译时计算，用于运行时完整性校验\n");
        code.push_str("pub static RESOURCE_HASHES: &[(&str, &str)] = &[\n");
        for (path, hash) in &entries {
            code.push_str(&format!(
                "    (\"{}\", \"{}\"),\n",
                path.replace('\\', "/"),
                hash
            ));
        }
        code.push_str("];\n");

        let dest = PathBuf::from(&out_dir).join("resource_hashes.rs");
        fs::write(&dest, code).expect("写入 resource_hashes.rs 失败");
        println!("cargo:rerun-if-changed=../dist");
    }

    // ===== 2. 打包素材清单校验（通道 + worker 哈希） =====
    // P1-7 起发布包不再交付 verthys.dll：worker 静态链接核心，打包路径只有
    // src-tauri/binaries/verthys-worker-*.exe。清单（bundle-assets.json，schema 2）
    // 记录通道、版本与 worker 哈希；不再有 DLL 哈希、契约或 worker↔DLL 配对。
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let repo_root = manifest_dir
        .parent()
        .expect("无法定位 verthys-tauri 目录")
        .parent()
        .expect("无法定位仓库根目录")
        .to_path_buf();
    let is_release = !cfg!(debug_assertions);

    let bundle = load_bundle_manifest(&manifest_dir);
    verify_bundle_assets(&manifest_dir, &repo_root, is_release, bundle.as_ref());

    // ===== 3. 核心版本常量（清单兼容门的事实来源） =====
    // 兼容判定若与真实核心版本脱节，会表现为“不兼容也能安装”或“兼容却被拒绝”。
    // 版本常量在编译期直接来自 C 核心头文件；头文件缺失或格式变化时构建失败，
    // 不允许回退到任何手写数值。
    let (core_api_version, core_container_version) = load_core_versions(&repo_root);
    let core_versions_code = format!(
        "/// 编译期从核心 API 头文件解析出的当前接口集版本。\n\
         pub const CORE_API_VERSION: u32 = 0x{:04X};\n\
         /// 编译期从容器头文件解析出的当前容器格式版本。\n\
         pub const CORE_CONTAINER_VERSION: u32 = {};\n",
        core_api_version, core_container_version
    );
    fs::write(
        PathBuf::from(&out_dir).join("core_versions.rs"),
        core_versions_code,
    )
    .expect("写入 core_versions.rs 失败");
}

/// 读取核心头文件中的版本宏；任一缺失即阻断构建，避免兼容门使用过期数值。
fn load_core_versions(repo_root: &Path) -> (u32, u32) {
    // 版本语义唯一事实源：API 版本与容器格式版本同处 verthys_version.h。
    let version_header = repo_root.join("core/include/verthys_version.h");
    println!("cargo:rerun-if-changed={}", version_header.display());

    let text = fs::read_to_string(&version_header).unwrap_or_else(|error| {
        panic!(
            "无法读取核心版本头文件 {}: {error}",
            version_header.display()
        )
    });

    let api = parse_define_u32(&text, "VERTHYS_API_VERSION")
        .unwrap_or_else(|| panic!("核心 API 版本宏缺失或格式非法: {}", version_header.display()));
    let container = parse_define_u32(&text, "VERTHYS_CONTAINER_FORMAT_VERSION")
        .unwrap_or_else(|| panic!("容器格式版本宏缺失或格式非法: {}", version_header.display()));
    (api, container)
}

/// 解析形如 `#define NAME 0x000E` 或 `#define NAME 3u` 的整型宏。
fn parse_define_u32(text: &str, symbol: &str) -> Option<u32> {
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() != Some("#define") || parts.next() != Some(symbol) {
            continue;
        }
        let raw = parts.next()?.trim_end_matches(&['u', 'U'][..]);
        return if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
            u32::from_str_radix(hex, 16).ok()
        } else {
            raw.parse::<u32>().ok()
        };
    }
    None
}

/// 计算文件 SHA-256（十六进制小写）。文件不可读时返回空串（由调用方处理）。
fn sha256_file(path: &Path) -> String {
    match fs::read(path) {
        Ok(data) => {
            let mut hasher = Sha256::new();
            hasher.update(&data);
            format!("{:x}", hasher.finalize())
        }
        Err(_) => String::new(),
    }
}

/// 递归收集目录下所有文件的最新修改时间（用于源码新鲜度校验）。
///
/// 返回 None 表示目录不存在；Some(instant) 为其中最新的 mtime。
fn newest_mtime(dir: &Path) -> Option<std::time::SystemTime> {
    let mut newest: Option<std::time::SystemTime> = None;
    let stack = &mut vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        if let Ok(readdir) = fs::read_dir(&current) {
            for entry in readdir.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if let Ok(meta) = entry.metadata() {
                    if let Ok(mtime) = meta.modified() {
                        if newest.is_none_or(|n| mtime > n) {
                            newest = Some(mtime);
                        }
                    }
                }
            }
        }
    }
    newest
}

/// 打包素材清单 schema：worker-only 语义（schema 2）。
const BUNDLE_SCHEMA: u32 = 2;
/// 打包素材清单文件名（位于 src-tauri/）。
const BUNDLE_MANIFEST_FILE: &str = "bundle-assets.json";
/// 打包路径是 Tauri 配置的固定入口。
const CANONICAL_WORKER: &str = "binaries/verthys-worker-x86_64-pc-windows-msvc.exe";

/// 打包素材清单：由 staging 脚本按实际字节生成，记录通道、版本与 worker 哈希。
#[derive(serde::Deserialize)]
struct BundleManifest {
    schema: u32,
    channel: String,
    version: String,
    producer: String,
    worker: BundleWorker,
}

#[derive(serde::Deserialize)]
struct BundleWorker {
    path: String,
    #[allow(dead_code)]
    source: String,
    sha256: String,
    #[allow(dead_code)]
    built_at: String,
}

/// 构建脚本产出的 JSON 可能被 Windows PowerShell 以带 BOM 的 UTF-8 写回；
/// serde_json 不接受 BOM，读取侧统一剥离，避免清单写入者差异阻断构建。
fn strip_utf8_bom(text: &str) -> &str {
    text.strip_prefix('\u{feff}').unwrap_or(text)
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// 读取打包素材清单。缺失返回 None，由门禁按构建模式决定警告或阻断；
/// 存在但格式/字段非法一律 panic：清单只允许构建脚本生成，手工改坏没有合法场景。
fn load_bundle_manifest(manifest_dir: &Path) -> Option<BundleManifest> {
    let path = manifest_dir.join(BUNDLE_MANIFEST_FILE);
    println!("cargo:rerun-if-changed={}", path.display());
    let text = fs::read_to_string(&path).ok()?;
    let manifest: BundleManifest = serde_json::from_str(strip_utf8_bom(&text)).unwrap_or_else(|error| {
        panic!(
            "❌ 打包素材清单格式非法：{}\n{error}\n\
             修复：重新运行 build_production.ps1 或 build_dev.ps1 生成清单",
            path.display()
        )
    });
    if manifest.schema != BUNDLE_SCHEMA {
        panic!(
            "❌ 打包素材清单 schema 不支持：{}（期望 {}）\n\
             修复：重新运行 build_production.ps1 或 build_dev.ps1",
            manifest.schema, BUNDLE_SCHEMA
        );
    }
    if manifest.channel != "dev" && manifest.channel != "production" {
        panic!(
            "❌ 打包素材清单通道非法：{}\n修复：重新运行 build_production.ps1 或 build_dev.ps1",
            manifest.channel
        );
    }
    if manifest.worker.path != CANONICAL_WORKER {
        panic!(
            "❌ 打包素材清单 worker 路径非法：{}（期望 {}）",
            manifest.worker.path, CANONICAL_WORKER
        );
    }
    if manifest.version.trim().is_empty() {
        panic!("❌ 打包素材清单 version 为空");
    }
    if !is_sha256_hex(&manifest.worker.sha256) {
        panic!(
            "❌ 打包素材清单 worker.sha256 不是 64 位十六进制哈希：{}",
            manifest.worker.sha256
        );
    }
    Some(manifest)
}

/// 打包素材门禁：按清单校验打包路径上的 worker 字节与版本。
///
/// 校验链（任一失配即阻断）：
///   1. 通道与构建语义匹配：release 只能是 production
///   2. worker 实际哈希与清单一致
///   3. 清单 version 与仓库 VERSION 一致
///   4. production 通道额外校验 worker 源码新鲜度
///
/// 清单缺失时：release 阻断；dev 仅警告（尚未部署打包素材的首次编译）。
fn verify_bundle_assets(
    manifest_dir: &Path,
    repo_root: &Path,
    is_release: bool,
    bundle: Option<&BundleManifest>,
) {
    let staged_worker = manifest_dir.join(CANONICAL_WORKER);
    println!("cargo:rerun-if-changed={}", staged_worker.display());

    let Some(bundle) = bundle else {
        if is_release {
            panic!(
                "❌ 打包素材清单缺失：src-tauri/{BUNDLE_MANIFEST_FILE}\n\
                 修复：生产打包先运行 build_production.ps1；开发环境运行 build_dev.ps1"
            );
        }
        println!(
            "cargo:warning=打包素材清单缺失（src-tauri/{BUNDLE_MANIFEST_FILE}），\
             跳过素材一致性校验；运行 build_dev.ps1 或 build_production.ps1 生成"
        );
        return;
    };

    if is_release && bundle.channel != "production" {
        panic!(
            "❌ 打包素材通道错误：release 构建要求 channel=production，实际 channel={}（producer={}）\n\
             修复：运行 build_production.ps1 重新部署打包素材",
            bundle.channel, bundle.producer
        );
    }

    if !staged_worker.is_file() {
        panic!(
            "❌ 打包素材缺失：{}\n修复：运行 build_production.ps1 或 build_dev.ps1 重新部署",
            staged_worker.display()
        );
    }
    let actual = sha256_file(&staged_worker);
    if actual != bundle.worker.sha256 {
        panic!(
            "❌ 打包素材与清单不一致：verthys-worker（清单={}… 实际={}…）\n\
             修复：重新运行 build_production.ps1 或 build_dev.ps1 生成素材与清单",
            &bundle.worker.sha256[..16.min(bundle.worker.sha256.len())],
            &actual[..16.min(actual.len())]
        );
    }

    let version_path = repo_root.join("VERSION");
    println!("cargo:rerun-if-changed={}", version_path.display());
    let version = fs::read_to_string(&version_path)
        .unwrap_or_else(|error| panic!("无法读取 VERSION {}：{error}", version_path.display()));
    if version.trim() != bundle.version {
        panic!(
            "❌ 打包素材版本与仓库 VERSION 不一致（清单={}，VERSION={}）",
            bundle.version,
            version.trim()
        );
    }

    // worker 源码新鲜度只在生产通道校验：dev worker 由独立 target 目录构建，
    // 与 verthys-worker/target/release 无关。
    if bundle.channel == "production" {
        let worker_dir = manifest_dir
            .parent()
            .expect("无法定位 verthys-tauri 目录")
            .join("verthys-worker");
        let worker_release_exe = worker_dir.join("target/release/verthys-worker.exe");
        let worker_src_dir = worker_dir.join("src");
        println!("cargo:rerun-if-changed={}", worker_src_dir.display());
        println!(
            "cargo:rerun-if-changed={}",
            worker_dir.join("Cargo.toml").display()
        );
        if worker_src_dir.exists() {
            if let Some(src_newest) = newest_mtime(&worker_src_dir) {
                let cargo_toml = worker_dir.join("Cargo.toml");
                let build_script = worker_dir.join("build.rs");
                let lock_file = worker_dir.join("Cargo.lock");
                println!("cargo:rerun-if-changed={}", build_script.display());
                println!("cargo:rerun-if-changed={}", lock_file.display());
                let mut src_newest = src_newest;
                for extra in [&cargo_toml, &build_script, &lock_file] {
                    if let Ok(t) = extra.metadata().and_then(|m| m.modified()) {
                        if t > src_newest {
                            src_newest = t;
                        }
                    }
                }
                let exe_mtime = worker_release_exe
                    .metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or_else(|error| {
                        panic!(
                            "❌ 生产打包缺少 worker release 产物或无法读取时间戳：{}（{error}）\n\
                             修复：运行 build_production.ps1（不要使用 -SkipWorker）",
                            worker_release_exe.display()
                        )
                    });
                if src_newest > exe_mtime {
                    panic!(
                        "❌ worker 源码已更新但未重新编译！\n\
                         修复：运行 build_production.ps1（不要使用 -SkipWorker）"
                    );
                }
            }
        }
    }
}

fn collect_hashes(base: &Path, dir: &Path, entries: &mut Vec<(String, String)>) {
    if let Ok(readdir) = fs::read_dir(dir) {
        for entry in readdir.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_hashes(base, &path, entries);
            } else if path.is_file() {
                let rel = path.strip_prefix(base).unwrap();
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                if let Ok(data) = fs::read(&path) {
                    let mut hasher = Sha256::new();
                    hasher.update(&data);
                    let hash = hasher.finalize();
                    let hash_hex = format!("{:x}", hash);
                    entries.push((rel_str, hash_hex));
                }
            }
        }
    }
}

fn generate_empty_hashes(out_dir: &str) {
    let dest = PathBuf::from(out_dir).join("resource_hashes.rs");
    fs::write(
        &dest,
        "pub static RESOURCE_HASHES: &[(&str, &str)] = &[];\n",
    )
    .expect("写入 resource_hashes.rs 失败");
}

fn require_arg_requirement(value: Option<&str>, command: &str, key: &str) -> &'static str {
    match value {
        None => "none",
        Some("required") => "required",
        Some("optional") => "optional",
        Some(other) => panic!("命令 {command} 的 args.{key} 非法: {other}"),
    }
}

/// 命令网关策略表构建期校验。
///
/// policy.toml 是命令清单唯一真相；此处校验字段枚举、降级不变式与
/// permissions/app.toml 集合一致，避免把漂移留到运行期或 CI 才暴露。
fn validate_gateway_policy() {
    let manifest_dir = PathBuf::from(
        std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR 缺失"),
    );
    let policy_path = manifest_dir.join("src/security/gateway/policy.toml");
    println!("cargo:rerun-if-changed={}", policy_path.display());
    let text = fs::read_to_string(&policy_path).unwrap_or_else(|error| {
        panic!(
            "无法读取命令网关策略表 {}: {error}",
            policy_path.display()
        )
    });
    let entries = parse_policy_toml(&text)
        .unwrap_or_else(|error| panic!("命令网关策略表解析失败: {error}"));
    if entries.is_empty() {
        panic!("命令网关策略表为空: {}", policy_path.display());
    }

    let mut names = HashSet::new();
    for entry in &entries {
        if !names.insert(entry.name.clone()) {
            panic!("命令网关策略表命令重复: {}", entry.name);
        }
        if !matches!(
            entry.class.as_str(),
            "metadata" | "read" | "write" | "sensitive" | "file" | "update" | "internal" | "dev"
        ) {
            panic!("命令 {} 的 class 非法: {}", entry.name, entry.class);
        }
        if !matches!(entry.grant.as_str(), "none" | "dialog" | "path" | "stream") {
            panic!("命令 {} 的 grant 非法: {}", entry.name, entry.grant);
        }
        if let Some(confirm_when) = &entry.confirm_when {
            if !matches!(confirm_when.as_str(), "recovery_or_rebind" | "overwrite") {
                panic!("命令 {} 的 confirm_when 非法: {}", entry.name, confirm_when);
            }
        }
        let confirm_configured = entry.confirm || entry.confirm_when.is_some();
        let confirm_action = entry.confirm_action.as_deref().unwrap_or("").trim();
        let confirm_detail = entry.confirm_detail.as_deref().unwrap_or("").trim();
        if confirm_configured {
            if confirm_action.is_empty() || confirm_detail.is_empty() {
                panic!(
                    "命令 {} 会弹原生确认但缺少 confirm_action/confirm_detail",
                    entry.name
                );
            }
        } else if !confirm_action.is_empty() || !confirm_detail.is_empty() {
            panic!(
                "命令 {} 不弹原生确认却配置了确认文案",
                entry.name
            );
        }
        if confirm_action.chars().count() > 40 {
            panic!("命令 {} 的 confirm_action 超过 40 字", entry.name);
        }
        if confirm_detail.chars().count() > 200 {
            panic!("命令 {} 的 confirm_detail 超过 200 字", entry.name);
        }
        if entry.reduces_protection && entry.class != "sensitive" {
            panic!(
                "命令 {} 标记 reduces_protection 但不是 sensitive",
                entry.name
            );
        }
        let path_req = require_arg_requirement(
            entry.args.as_ref().and_then(|args| args.path.as_deref()),
            &entry.name,
            "path",
        );
        let stream_req = require_arg_requirement(
            entry
                .args
                .as_ref()
                .and_then(|args| args.stream_id.as_deref()),
            &entry.name,
            "stream_id",
        );
        match entry.grant.as_str() {
            "dialog" | "path" if path_req != "required" => {
                panic!("命令 {} 的 grant 需要 args.path = required", entry.name);
            }
            "stream" if stream_req != "required" => {
                panic!(
                    "命令 {} 的 stream grant 需要 args.stream_id = required",
                    entry.name
                );
            }
            _ => {}
        }
        if let Some(quota) = &entry.quota {
            if !matches!(
                quota.kind.as_str(),
                "session_read_records"
                    | "export_starts"
                    | "import_starts"
                    | "unlock_failures"
                    | "file_write_ops"
                    | "stream_bytes"
            ) {
                panic!("命令 {} 的 quota.kind 非法: {}", entry.name, quota.kind);
            }
            if !matches!(quota.scope.as_str(), "session" | "user_hour" | "user_minute") {
                panic!("命令 {} 的 quota.scope 非法: {}", entry.name, quota.scope);
            }
            if quota.amount == 0 {
                panic!("命令 {} 的 quota.amount 必须大于 0", entry.name);
            }
            if quota.unit.is_empty() {
                panic!("命令 {} 的 quota.unit 为空", entry.name);
            }
        }
    }

    let app_path = manifest_dir.join("permissions/app.toml");
    println!("cargo:rerun-if-changed={}", app_path.display());
    let app_text = fs::read_to_string(&app_path).unwrap_or_else(|error| {
        panic!("无法读取 permissions/app.toml {}: {error}", app_path.display())
    });
    let marker = "commands.allow = [";
    let start = app_text
        .find(marker)
        .unwrap_or_else(|| panic!("permissions/app.toml 缺少 commands.allow"));
    let rest = &app_text[start + marker.len()..];
    let end = rest
        .find(']')
        .unwrap_or_else(|| panic!("permissions/app.toml 的 commands.allow 未闭合"));
    let mut app_names = HashSet::new();
    for part in rest[..end].split(',') {
        let name = part.trim().trim_matches('"');
        if !name.is_empty() {
            app_names.insert(name.to_string());
        }
    }
    if app_names != names {
        let mut missing_in_app: Vec<_> = names.difference(&app_names).cloned().collect();
        let mut extra_in_app: Vec<_> = app_names.difference(&names).cloned().collect();
        missing_in_app.sort();
        extra_in_app.sort();
        panic!(
            "permissions/app.toml 与 policy.toml 不一致: 缺少 allow {missing_in_app:?}; 多余 allow {extra_in_app:?}"
        );
    }
}
