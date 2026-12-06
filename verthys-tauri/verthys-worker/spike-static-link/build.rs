/*
 * build.rs — 静态链接 spike 的链接参数生成
 *
 * 目的：证明 Rust MSVC 链接器在链接 verthys_core_static.lib 后仍能：
 *   - 用 /MAP 产出 rhash_gen 可解析的 Publics by Value；
 *   - 用 /INCLUDE 保留 X 清单中的 C 函数（避免 /OPT:REF 剪除）；
 *   - 生成含 .pdata 与 .reloc 的 x64 映像。
 *
 * 输入（由 run_spike.ps1 注入）：
 *   VERTHYS_CORE_LIB_DIR        verthys_core_static.lib 所在目录
 *   VERTHYS_THIRD_PARTY_LIB_DIR flatccrt.lib / libsodium.lib 所在目录
 *   VERTHYS_SPIKE_MAP_PATH      链接 map 输出路径
 */

use std::env;
use std::path::PathBuf;

/// 与 core/src/security/integrity/runtime_hash.h 的 X 清单保持一致。
/// 任一符号缺失时 rhash_gen 会构建失败；/INCLUDE 保证这些非导出符号
/// 在 /OPT:REF 下仍进入映像与 map。
const XLIST: &[&str] = &[
    "verthys_random_bytes",
    "verthys_generichash",
    "verthys_hmac_sha256",
    "integrity_verify_startup",
    "emergency_report",
    "emergency_trigger",
    "runtime_hash_scan",
    "vty_vault_create_internal",
    "vty_vault_open_internal",
    "vty_vault_open_recovery",
    "vty_chunk_seal",
    "vty_chunk_open",
    "vty_repo_add",
    "vty_repo_read",
    "vty_module_unlock",
];

fn main() {
    println!("cargo:rerun-if-env-changed=VERTHYS_CORE_LIB_DIR");
    println!("cargo:rerun-if-env-changed=VERTHYS_THIRD_PARTY_LIB_DIR");
    println!("cargo:rerun-if-env-changed=VERTHYS_SPIKE_MAP_PATH");
    println!("cargo:rerun-if-changed=build.rs");

    let core_dir = env::var("VERTHYS_CORE_LIB_DIR")
        .expect("VERTHYS_CORE_LIB_DIR 未设置（指向 verthys_core_static.lib 所在目录）");
    let third_dir = env::var("VERTHYS_THIRD_PARTY_LIB_DIR")
        .expect("VERTHYS_THIRD_PARTY_LIB_DIR 未设置（指向 flatccrt.lib / libsodium.lib 所在目录）");
    let map_path = env::var("VERTHYS_SPIKE_MAP_PATH").unwrap_or_else(|_| {
        PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR 缺失"))
            .join("verthys-static-link-spike.map")
            .display()
            .to_string()
    });

    // 外部静态库变化必须触发 relink；Cargo 默认只跟踪 crate 源码与构建脚本。
    for directory in [&core_dir, &third_dir] {
        let path = PathBuf::from(directory);
        if let Ok(entries) = std::fs::read_dir(&path) {
            for entry in entries.flatten() {
                let candidate = entry.path();
                if candidate.extension() == Some(std::ffi::OsStr::new("lib")) {
                    println!("cargo:rerun-if-changed={}", candidate.display());
                }
            }
        }
    }

    assert!(
        PathBuf::from(&core_dir).join("verthys_core_static.lib").is_file(),
        "缺少 verthys_core_static.lib: {}",
        core_dir
    );
    assert!(
        PathBuf::from(&third_dir).join("flatccrt.lib").is_file(),
        "缺少 flatccrt.lib: {}",
        third_dir
    );
    assert!(
        PathBuf::from(&third_dir).join("libsodium.lib").is_file(),
        "缺少 libsodium.lib: {}",
        third_dir
    );

    println!("cargo:rustc-link-search=native={}", core_dir);
    println!("cargo:rustc-link-search=native={}", third_dir);
    println!("cargo:rustc-link-lib=static=verthys_core_static");
    println!("cargo:rustc-link-lib=static=flatccrt");
    println!("cargo:rustc-link-lib=static=libsodium");

    // 与 core/CMakeLists.txt 的 verthys_core 链接面保持一致；
    // advapi32 由 libsodium 的 RtlGenRandom 使用。
    for lib in [
        "user32", "wintrust", "crypt32", "shlwapi", "psapi", "bcrypt", "ncrypt", "tbs",
        "advapi32",
    ] {
        println!("cargo:rustc-link-lib={}", lib);
    }

    // C 核心对象以 /GL 编译；显式 /LTCG 与 DLL 构建口径一致并消除链接器重启告警。
    println!("cargo:rustc-link-arg=/LTCG");
    // 增量链接会生成 ILT thunk，使 map 符号 RVA 指向跳板而非函数体。
    println!("cargo:rustc-link-arg=/INCREMENTAL:NO");
    println!("cargo:rustc-link-arg=/MAP:{}", map_path);

    // 强制保留 X 清单函数：静态库按需抽取，/OPT:REF 会剪除未引用函数。
    for symbol in XLIST {
        println!("cargo:rustc-link-arg=/INCLUDE:{}", symbol);
    }
}
