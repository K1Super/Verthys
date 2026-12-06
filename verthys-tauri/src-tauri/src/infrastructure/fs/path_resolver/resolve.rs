/*
 * @file infrastructure/path_resolver/resolve.rs
 * @brief verthys-worker.exe 的运行时路径解析
 *
 * 静态链接后发布包不再交付 verthys.dll；本模块只解析 worker 路径。
 * 路径解析策略优先使用开发环境最新构建产物，生产环境回退至 Tauri 资源目录。
 * 所有命中路径经 sanitize_path 脱敏后记录日志。
 */

#[cfg(debug_assertions)]
use super::deps::debug_sibling_file;
use crate::util::path::sanitize_path;
use tauri::Manager;

/// 解析 verthys-worker.exe 的绝对路径
///
/// 路径搜索顺序：
/// 0. Debug 构建：宿主同级 `verthys-worker.exe` 优先（签名开发运行时）。
/// 1. 开发环境：当前 exe 位于 `target/{debug,release}` 下时，
///    优先查找 `../../../verthys-worker/target/{release,debug}/verthys-worker.exe`
///    保证使用最新构建产物。
/// 2. 生产环境：依次尝试 Tauri 资源目录（`binaries/`、根目录）、
///    可执行文件同级目录（包括 `binaries/`、`resources/binaries/` 等）。
/// 3. 兜底：当前工作目录下的相对路径。
///
/// 所有搜索到的路径均会经 `sanitize_path` 脱敏后记录日志。
/// 若所有策略均失败，返回包含已尝试范围的错误信息。
pub fn resolve_worker_path(app: &tauri::AppHandle) -> Result<String, String> {
    let exe_name = if cfg!(target_os = "windows") {
        "verthys-worker.exe"
    } else {
        "verthys-worker"
    };

    // 0. Debug 构建优先宿主同级：签名开发运行时的 worker 与宿主同目录，
    // 预 ARM 只在该布局下生效。
    #[cfg(debug_assertions)]
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(exe_dir) = exe_path.parent() {
            if let Some(sibling) = debug_sibling_file(exe_dir, exe_name) {
                let abs = sibling.canonicalize().map_err(|e| e.to_string())?;
                log::info!(
                    "[resolve_worker] 开发运行时同级命中: {}",
                    sanitize_path(&abs.display().to_string())
                );
                return Ok(abs.display().to_string());
            }
        }
    }

    // 1. 开发环境优先
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(exe_dir) = exe_path.parent() {
            let exe_dir_str = exe_dir.display().to_string().replace('/', "\\");
            let is_dev = exe_dir_str.ends_with("\\target\\debug")
                || exe_dir_str.ends_with("\\target\\release");

            if is_dev {
                // Debug 宿主优先 Debug worker；Release 宿主优先 Release worker。
                let profiles: &[&str] = if cfg!(debug_assertions) {
                    &["debug", "release"]
                } else {
                    &["release", "debug"]
                };
                for profile in profiles {
                    let p = exe_dir.join(format!(
                        "../../../verthys-worker/target/{}/{}",
                        profile, exe_name
                    ));
                    if p.exists() {
                        let abs = p.canonicalize().map_err(|e| e.to_string())?;
                        log::info!(
                            "[resolve_worker] 开发环境命中: {}",
                            sanitize_path(&abs.display().to_string())
                        );
                        return Ok(abs.display().to_string());
                    }
                }
            }
        }
    }

    // 2. Tauri 资源目录
    let resource_candidates = [
        "binaries/verthys-worker".to_string(),
        "verthys-worker".to_string(),
    ];
    for rel in &resource_candidates {
        if let Ok(path) = app
            .path()
            .resolve(rel, tauri::path::BaseDirectory::Resource)
        {
            let exe = if cfg!(target_os = "windows") {
                format!("{}.exe", path.display())
            } else {
                path.display().to_string()
            };
            if std::path::Path::new(&exe).exists() {
                log::info!("[resolve_worker] 资源路径命中: {}", sanitize_path(&exe));
                return Ok(exe);
            }
        }
    }

    // 3. 可执行文件同级目录
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(exe_dir) = exe_path.parent() {
            let exe_based = [
                exe_dir.join(format!("binaries/{}", exe_name)),
                exe_dir.join(exe_name),
                exe_dir.join(format!("resources/binaries/{}", exe_name)),
                exe_dir.join(format!("resources/{}", exe_name)),
            ];
            for p in &exe_based {
                if p.exists() {
                    let abs = p.canonicalize().map_err(|e| e.to_string())?;
                    log::info!(
                        "[resolve_worker] exe 同级命中: {}",
                        sanitize_path(&abs.display().to_string())
                    );
                    return Ok(abs.display().to_string());
                }
            }
        }
    }

    // 4. 当前工作目录相对路径（兜底）
    let dev_candidates = [
        "../verthys-worker/target/release/verthys-worker.exe",
        "../verthys-worker/target/debug/verthys-worker.exe",
        "../../verthys-worker/target/release/verthys-worker.exe",
        "../../verthys-worker/target/debug/verthys-worker.exe",
    ];
    for c in &dev_candidates {
        if std::path::Path::new(c).exists() {
            let abs = std::fs::canonicalize(c).map_err(|e| e.to_string())?;
            log::info!(
                "[resolve_worker] CWD 相对命中: {}",
                sanitize_path(&abs.display().to_string())
            );
            return Ok(abs.display().to_string());
        }
    }

    Err(format!(
        "verthys-worker ({}) 未找到。已尝试：开发目录、资源目录(binaries/|根)、exe同级、CWD相对",
        exe_name
    ))
}
