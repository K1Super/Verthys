/*
 * build.rs — verthys-worker 构建期契约
 *
 * 职责：
 *   1. 从核心版本头文件派生 worker 默认接口集版本（生成 worker_api_version.rs）；
 *   2. 生成发布者证书指纹 pin（Release 必须由构建脚本提供）；
 *   3. 配置静态核心链接：verthys_core_static + flatccrt + libsodium + 系统库；
 *   4. 生成 /MAP 与 /INCLUDE 参数，保证 rhash_gen 能定位关键函数边界。
 *
 * 边界：只读取构建产物与头文件，不修改它们；链接产物缺失即构建失败，
 * 禁止产出未绑定静态核心的 worker。
 */

use std::path::{Path, PathBuf};

/// 运行时哈希关键函数清单头文件（与 C 侧 X-macro 单一事实源）
const RUNTIME_HASH_HEADER: &str = "core/src/security/integrity/runtime_hash.h";

/// 系统库：与 core/CMakeLists.txt 中对象库/静态库的依赖保持一致
const SYSTEM_LIBS: &[&str] = &[
    "user32", "wintrust", "crypt32", "shlwapi", "psapi", "bcrypt", "ncrypt", "tbs",
    "advapi32",
];

/// 从核心版本头文件读取 `VERTHYS_API_VERSION`，避免硬编码值与 C ABI 脱节。
fn read_core_api_version(path: &Path) -> String {
    let text = std::fs::read_to_string(path).unwrap_or_else(|error| {
        panic!("无法读取核心版本头文件 {}: {}", path.display(), error)
    });
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() != Some("#define") {
            continue;
        }
        if parts.next() != Some("VERTHYS_API_VERSION") {
            continue;
        }
        let raw = parts
            .next()
            .unwrap_or("")
            .trim_end_matches(['u', 'U']);
        if raw.is_empty() {
            break;
        }
        return raw.to_string();
    }
    panic!(
        "核心版本头文件缺少 VERTHYS_API_VERSION: {}",
        path.display()
    );
}

/// 写入发布者证书指纹常量。
///
/// Release 构建必须由构建脚本提供 `VERTHYS_PUBLISHER_SHA256`；为空即构建
/// 失败，禁止产出缺少签名钉扎的 worker。仅本机复现可在未解析到发布证书时
/// 显式设置 `VERTHYS_ALLOW_UNSIGNED_RELEASE=1` 生成不可分发的未钉扎产物。
/// Debug 构建允许为空，自签名校验在 debug 下跳过。
fn write_publisher_pin(out_dir: &Path, profile: &str) {
    let raw = std::env::var("VERTHYS_PUBLISHER_SHA256").unwrap_or_default();
    let trimmed = raw.trim();
    let has_pin = !trimmed.is_empty();
    let allow_unsigned = std::env::var("VERTHYS_ALLOW_UNSIGNED_RELEASE")
        .map(|value| value.trim() == "1")
        .unwrap_or(false);
    if !has_pin && profile == "release" && !allow_unsigned {
        panic!(
            "Release 构建缺少 VERTHYS_PUBLISHER_SHA256（64 位十六进制发布者证书 SHA-256）；\
             仅本机复现可显式设置 VERTHYS_ALLOW_UNSIGNED_RELEASE=1"
        );
    }

    let mut bytes = [0u8; 32];
    if has_pin {
        let normalized = trimmed.to_ascii_lowercase();
        if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
            panic!("VERTHYS_PUBLISHER_SHA256 必须是 64 位十六进制");
        }
        for index in 0..32 {
            bytes[index] = u8::from_str_radix(&normalized[index * 2..index * 2 + 2], 16)
                .expect("VERTHYS_PUBLISHER_SHA256 十六进制解析失败");
        }
    }

    let literal = bytes
        .iter()
        .map(|byte| format!("0x{:02X}", byte))
        .collect::<Vec<_>>()
        .join(", ");
    let content = format!(
        "#[allow(dead_code)]\npub(crate) const PUBLISHER_SHA256: [u8; 32] = [{}];\n\
         #[allow(dead_code)]\npub(crate) const HAS_PUBLISHER_PIN: bool = {};\n",
        literal, has_pin
    );
    std::fs::write(out_dir.join("publisher_pin.rs"), content)
        .expect("写入 publisher_pin.rs 失败");
}

/// 从 runtime_hash.h 的 X-macro 清单提取需强制保留的函数符号。
///
/// 静态链接下 /OPT:REF 可能丢弃仅被哈希清单引用的函数；rhash_gen 要求
/// 清单全命中，缺失即构建失败。此处与 C 侧共用同一份清单，禁止在 Rust
/// 侧维护第二份符号列表。
fn parse_runtime_hash_funcs(path: &Path) -> Vec<String> {
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("无法读取运行时哈希清单 {}: {}", path.display(), error));
    let mut funcs = Vec::new();
    let mut in_list = false;
    let mut closed = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("#define VERTHYS_RUNTIME_HASH_FUNCS") {
            in_list = true;
            continue;
        }
        if !in_list {
            continue;
        }
        // 续行符与行尾注释不属于条目内容；剥离后再解析 X(symbol)
        let entry = trimmed
            .split("//")
            .next()
            .unwrap_or("")
            .trim_end_matches('\\')
            .trim();
        if let Some(rest) = entry.strip_prefix("X(") {
            let close = rest.find(')').unwrap_or_else(|| {
                panic!(
                    "运行时哈希清单条目缺少右括号: {}（{}）",
                    entry,
                    path.display()
                )
            });
            let symbol = rest[..close].trim();
            if symbol.is_empty()
                || !symbol
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                panic!(
                    "运行时哈希清单条目非法: {}（{}）",
                    entry,
                    path.display()
                );
            }
            funcs.push(symbol.to_string());
            continue;
        }
        // 清单结束后（出现非 X(...) 的预处理/注释行）停止解析
        if !entry.is_empty() && !entry.starts_with("/*") && !entry.starts_with('*') {
            closed = true;
            break;
        }
    }
    if in_list && !closed {
        panic!(
            "运行时哈希清单未正常终止: {}（缺少结束标记，拒绝猜测后续内容）",
            path.display()
        );
    }
    if funcs.is_empty() {
        panic!(
            "运行时哈希清单为空: {}（X-macro 解析失败或清单被清空）",
            path.display()
        );
    }
    funcs
}

/// 解析静态库目录。
///
/// 优先使用显式环境变量（生产脚本按契约路径下发）；否则按构建根探测
/// 多配置（core/Release）与单配置（Ninja，core）两种布局。要求的库文件
/// 缺失即失败，禁止回退到可能属于其他构建通道的目录。
fn resolve_lib_dir(
    explicit: Option<PathBuf>,
    candidates: Vec<PathBuf>,
    required: &[&str],
    label: &str,
) -> PathBuf {
    if let Some(dir) = explicit {
        assert_libs_present(&dir, required, label);
        return dir;
    }
    for dir in &candidates {
        if required.iter().all(|name| dir.join(name).is_file()) {
            return dir.clone();
        }
    }
    let searched = candidates
        .iter()
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>()
        .join("；");
    panic!(
        "未找到{}（需要 {}）；已查找目录: {}。请先构建核心静态库或设置显式目录环境变量",
        label,
        required.join(", "),
        searched
    );
}

fn assert_libs_present(dir: &Path, required: &[&str], label: &str) {
    for name in required {
        if !dir.join(name).is_file() {
            panic!(
                "{}目录缺少 {}: {}",
                label,
                name,
                dir.join(name).display()
            );
        }
    }
}

/// 显式目录与 VERTHYS_CORE_BUILD_DIR 采用同一基准：相对路径按仓库根解析。
fn resolve_explicit_dir(raw: String, repo_root: &Path) -> PathBuf {
    let path = PathBuf::from(raw);
    if path.is_absolute() {
        path
    } else {
        repo_root.join(path)
    }
}

fn main() {
    println!("cargo:rerun-if-env-changed=VERTHYS_CORE_BUILD_DIR");
    println!("cargo:rerun-if-env-changed=VERTHYS_CORE_LIB_DIR");
    println!("cargo:rerun-if-env-changed=VERTHYS_THIRD_PARTY_LIB_DIR");
    println!("cargo:rerun-if-env-changed=VERTHYS_WORKER_API_VERSION");
    println!("cargo:rerun-if-env-changed=VERTHYS_PUBLISHER_SHA256");
    println!("cargo:rerun-if-env-changed=VERTHYS_ALLOW_UNSIGNED_RELEASE");

    let manifest = PathBuf::from(
        std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR 缺失"),
    );
    let repo_root = manifest
        .join("../..")
        .canonicalize()
        .unwrap_or_else(|_| manifest.join("../.."));
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR 缺失"));
    let profile = std::env::var("PROFILE").unwrap_or_default();

    /* 默认从核心版本头文件派生；硬编码默认值会在 C ABI 升级后让 worker
     * 拒绝运行新核心。环境变量仅用于更高接口集的诊断构建。 */
    let version_header = repo_root.join("core/include/verthys_version.h");
    println!("cargo:rerun-if-changed={}", version_header.display());
    let default_api_version = read_core_api_version(&version_header);
    let api_version_text = std::env::var("VERTHYS_WORKER_API_VERSION")
        .unwrap_or(default_api_version);
    let api_version = api_version_text
        .trim()
        .strip_prefix("0x")
        .or_else(|| api_version_text.trim().strip_prefix("0X"))
        .map(|hex| u32::from_str_radix(hex, 16))
        .unwrap_or_else(|| api_version_text.trim().parse::<u32>())
        .unwrap_or_else(|_| panic!("VERTHYS_WORKER_API_VERSION 非法: {}", api_version_text));
    std::fs::write(
        out_dir.join("worker_api_version.rs"),
        format!(
            "pub(crate) const WORKER_KNOWN_API_VERSION: u32 = 0x{:04X};\n",
            api_version
        ),
    )
    .expect("写入 worker_api_version.rs 失败");

    write_publisher_pin(&out_dir, &profile);

    /* 静态核心与第三方库目录：Release 绑定生产构建根，Debug 绑定测试构建根。
     * 显式 VERTHYS_CORE_LIB_DIR 为单一暂存目录契约（三个 .lib 同目录），
     * 同时作为第三方库目录的默认值；VERTHYS_THIRD_PARTY_LIB_DIR 可单独覆盖。 */
    let build_root = match std::env::var("VERTHYS_CORE_BUILD_DIR") {
        Ok(path) => {
            let configured = PathBuf::from(path);
            if configured.is_absolute() {
                configured
            } else {
                repo_root.join(configured)
            }
        }
        Err(_) => {
            let default_name = if profile == "release" {
                "build"
            } else {
                "build_test"
            };
            repo_root.join(default_name)
        }
    };

    let staged_lib_dir = std::env::var("VERTHYS_CORE_LIB_DIR")
        .ok()
        .map(|raw| resolve_explicit_dir(raw, &repo_root));
    let core_lib_dir = resolve_lib_dir(
        staged_lib_dir.clone(),
        vec![build_root.join("core/Release"), build_root.join("core")],
        &["verthys_core_static.lib"],
        "静态核心库目录",
    );
    let third_party_dir = resolve_lib_dir(
        std::env::var("VERTHYS_THIRD_PARTY_LIB_DIR")
            .ok()
            .map(|raw| resolve_explicit_dir(raw, &repo_root))
            .or(staged_lib_dir),
        vec![build_root.join("Release"), build_root.clone()],
        &["flatccrt.lib", "libsodium.lib"],
        "第三方静态库目录",
    );

    for lib in ["verthys_core_static.lib", "flatccrt.lib", "libsodium.lib"] {
        let path = if lib == "verthys_core_static.lib" {
            core_lib_dir.join(lib)
        } else {
            third_party_dir.join(lib)
        };
        println!("cargo:rerun-if-changed={}", path.display());
    }

    println!("cargo:rustc-link-search=native={}", core_lib_dir.display());
    println!("cargo:rustc-link-search=native={}", third_party_dir.display());
    println!("cargo:rustc-link-lib=static=verthys_core_static");
    println!("cargo:rustc-link-lib=static=flatccrt");
    println!("cargo:rustc-link-lib=static=libsodium");
    for lib in SYSTEM_LIBS {
        println!("cargo:rustc-link-lib={}", lib);
    }

    /* 链接策略：静态库对象由 /GL 编译（IL），必须 /LTCG 链接；
     * 增量链接的 ILT thunk 会让符号 RVA 指向跳板，rhash_gen 的函数
     * 边界解析失效，故显式关闭增量链接。 */
    println!("cargo:rustc-link-arg=/INCREMENTAL:NO");
    println!("cargo:rustc-link-arg=/LTCG");

    /* X 清单强制保留：任一符号缺失都会让 /INCLUDE 链接失败，
     * 等价于 rhash_gen 的“清单全命中”红线前移到链接期。 */
    let runtime_hash_header = repo_root.join(RUNTIME_HASH_HEADER);
    println!("cargo:rerun-if-changed={}", runtime_hash_header.display());
    let hash_funcs = parse_runtime_hash_funcs(&runtime_hash_header);
    for symbol in &hash_funcs {
        println!("cargo:rustc-link-arg=/INCLUDE:{}", symbol);
    }

    /* /MAP 仅绑定 worker 主二进制：测试 harness 复用同一链接参数会覆盖
     * map 文件，导致 rhash_gen 解析到错误映像。构建流水线必须在本 bin
     * 链接完成后立即生成 .rhat，并在 rhash_gen 前校验 map 含全部 X 符号
     * 且不含测试 harness 符号；不得在 cargo test 之后复用旧 map。 */
    let profile_dir = out_dir
        .parent()
        .and_then(|path| path.parent())
        .and_then(|path| path.parent())
        .expect("OUT_DIR 层级异常");
    let map_path = profile_dir.join("verthys-worker.map");
    println!(
        "cargo:rustc-link-arg-bin=verthys-worker=/MAP:{}",
        map_path.display()
    );

    println!(
        "cargo:warning=worker 静态链接: core={}, third_party={}, map={}, rhash_funcs={}",
        core_lib_dir.display(),
        third_party_dir.display(),
        map_path.display(),
        hash_funcs.len()
    );
}
