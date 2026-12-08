/*
 * e2e_photo.rs — E2E-14 照片批量导入/浏览/导出/分类（测试专用）
 *
 * 仅在启用 `e2e_photo` 特性且设置 VERTHYS_E2E_PHOTO=1 时由入口派发。
 * 目的：用真实 AppHandle / AppState / worker 子进程 / v2 服务验证：
 *   worker_init → 创建容器 → 锁定 → 重新解锁 → 启用照片模块 →
 *   生成 N 张唯一 JPEG → photo_import_start → photo_preview_get 抽样 →
 *   photo_export_start（venc-multiple + 分类清单）→ 校验导出文件 →
 *   再次锁定（销毁 worker）。
 *
 * 安全边界：
 *   - 容器口令由本机保管模块生成，不经过本模块；
 *   - 模块口令只在本进程内存中存在，不写日志；
 *   - 结果文件只含步骤名、计数与错误信息，不含密钥或明文。
 */

use std::path::{Path, PathBuf};

use tauri::Manager;

use crate::controller::media::photo_media_controller::{
    photo_export_start, photo_import_start, photo_preview_get, CatalogCategory, CatalogInput,
    PhotoExportProgress, PhotoImportProgress,
};
use crate::controller::types::VerthysResponse;
use crate::controller::vault::module_controller::verthys_module_enable;
use crate::controller::vault::verthys_controller::{
    verthys_create, verthys_lock, verthys_lock_persist, verthys_unlock,
};
use crate::controller::vault::worker_controller::{worker_destroy, worker_init};
use crate::state::AppState;

const PHOTO_COUNT_DEFAULT: usize = 10_000;
const EXPORT_COUNT_DEFAULT: usize = 100;
const SAMPLE_COUNT: usize = 100;
const MODULE_PASSWORD: &str = "photo-e2e-module-pw";
const EXPORT_TOKEN: &str = "photo-e2e-token";

/// 1x1 JPEG；生成文件时去掉结尾 EOI，再插入唯一 COM 段并补回 EOI，
/// 保证每张文件内容哈希不同，不被导入去重。
const JPEG_1X1_B64: &str = "/9j/4AAQSkZJRgABAQEAYABgAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/wAALCAABAAEBAREA/8QAFAABAAAAAAAAAAAAAAAAAAAACf/EABQQAQAAAAAAAAAAAAAAAAAAAAD/2gAIAQEAAD8AKp//2Q==";

fn expect_ok(
    label: &str,
    result: Result<VerthysResponse, String>,
) -> Result<VerthysResponse, String> {
    match result {
        Ok(resp) if resp.ok => Ok(resp),
        Ok(resp) => Err(format!(
            "{}: {}",
            label,
            resp.error.unwrap_or_else(|| "unknown".into())
        )),
        Err(e) => Err(format!("{}: {}", label, e)),
    }
}

fn state(app: &tauri::AppHandle) -> tauri::State<'_, AppState> {
    app.state::<AppState>()
}

fn sandbox_dir() -> Result<PathBuf, String> {
    let raw = std::env::var("VERTHYS_E2E_PHOTO_DIR")
        .map_err(|_| "缺少 VERTHYS_E2E_PHOTO_DIR".to_string())?;
    let dir = PathBuf::from(&raw);
    if !dir.is_absolute() {
        return Err("VERTHYS_E2E_PHOTO_DIR 必须是绝对路径".into());
    }
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建沙箱目录失败: {}", e))?;
    Ok(dir)
}

fn env_usize(name: &str, default: usize) -> Result<usize, String> {
    match std::env::var(name) {
        Ok(value) if !value.trim().is_empty() => value
            .trim()
            .parse::<usize>()
            .map_err(|e| format!("{} 非法: {}", name, e)),
        _ => Ok(default),
    }
}

fn create_grant(
    app: &tauri::AppHandle,
    path: &str,
    operation: crate::security::gateway::DialogOperation,
) -> Result<u64, String> {
    crate::security::gateway::issue_dialog_grant(app, path, operation)
        .map_err(|error| format!("签发 dialog grant 失败: {error}"))
}

/// 生成 count 张唯一 JPEG。1x1 图像足够走完整导入/预览链路，
/// 唯一 COM 段避免按内容哈希去重。
fn generate_photos(dir: &Path, count: usize) -> Result<Vec<String>, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("创建照片目录失败: {}", e))?;
    let full = crate::util::base64::base64_decode(JPEG_1X1_B64)
        .map_err(|e| format!("JPEG 夹具解码失败: {}", e))?;
    if full.len() < 2 || full[full.len() - 2] != 0xFF || full[full.len() - 1] != 0xD9 {
        return Err("JPEG 夹具缺少 EOI".into());
    }
    let body = &full[..full.len() - 2];
    let mut paths = Vec::with_capacity(count);
    for i in 0..count {
        let mut bytes = Vec::with_capacity(body.len() + 32);
        bytes.extend_from_slice(body);
        let comment = format!("e2e-{:08}", i);
        let len = (comment.len() + 2) as u16;
        bytes.extend_from_slice(&[0xFF, 0xFE, (len >> 8) as u8, len as u8]);
        bytes.extend_from_slice(comment.as_bytes());
        bytes.extend_from_slice(&[0xFF, 0xD9]);
        let path = dir.join(format!("photo-{:05}.jpg", i));
        std::fs::write(&path, &bytes).map_err(|e| format!("写照片失败 {}: {}", path.display(), e))?;
        paths.push(path.to_string_lossy().to_string());
    }
    Ok(paths)
}

fn count_files(dir: &Path) -> Result<usize, String> {
    let mut total = 0usize;
    let entries = std::fs::read_dir(dir).map_err(|e| format!("读取导出目录失败: {}", e))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("读取导出目录项失败: {}", e))?;
        let path = entry.path();
        if path.is_dir() {
            total += count_files(&path)?;
        } else if path.is_file() {
            total += 1;
        }
    }
    Ok(total)
}

async fn run_e2e(app: &tauri::AppHandle) -> Result<Vec<String>, String> {
    let dir = sandbox_dir()?;
    let vault = dir.join("host-photo.vty");
    let photo_dir = dir.join("photos");
    let export_dir = dir.join("export");
    if vault.exists() {
        std::fs::remove_file(&vault).map_err(|e| format!("清理容器失败: {}", e))?;
    }
    if photo_dir.exists() {
        std::fs::remove_dir_all(&photo_dir).map_err(|e| format!("清理照片目录失败: {}", e))?;
    }
    if export_dir.exists() {
        std::fs::remove_dir_all(&export_dir).map_err(|e| format!("清理导出目录失败: {}", e))?;
    }
    let count = env_usize("VERTHYS_E2E_PHOTO_COUNT", PHOTO_COUNT_DEFAULT)?;
    if count == 0 {
        return Err("照片数量必须大于 0".into());
    }
    let export_count =
        env_usize("VERTHYS_E2E_PHOTO_EXPORT", EXPORT_COUNT_DEFAULT)?.min(count);
    let vault_str = vault.to_string_lossy().to_string();
    let mut passed = Vec::new();

    expect_ok("worker_init", worker_init(app.clone(), state(app)).await)?;
    passed.push("worker_init".to_string());

    let create_grant_id = create_grant(
        app,
        &vault_str,
        crate::security::gateway::DialogOperation::Create,
    )?;
    expect_ok(
        "create",
        verthys_create(
            app.clone(),
            state(app),
            vault_str.clone(),
            None,
            None,
            Some(create_grant_id),
        )
        .await,
    )?;
    passed.push("create".to_string());

    expect_ok(
        "lock_persist",
        verthys_lock_persist(app.clone(), state(app)).await,
    )?;
    expect_ok("lock", verthys_lock(app.clone(), state(app)).await)?;
    expect_ok("worker_destroy", worker_destroy(state(app)).await)?;
    expect_ok("worker_init(2)", worker_init(app.clone(), state(app)).await)?;
    let unlock_grant_id = create_grant(
        app,
        &vault_str,
        crate::security::gateway::DialogOperation::Unlock,
    )?;
    expect_ok(
        "unlock",
        verthys_unlock(
            app.clone(),
            state(app),
            vault_str.clone(),
            None,
            None,
            None,
            Some(unlock_grant_id),
        )
        .await,
    )?;
    passed.push("unlock".to_string());

    expect_ok(
        "module_enable(photo)",
        verthys_module_enable(
            app.clone(),
            state(app),
            0,
            MODULE_PASSWORD.to_string(),
            None,
        )
        .await,
    )?;
    passed.push("module_enable".to_string());

    let paths = generate_photos(&photo_dir, count)?;
    passed.push(format!("generate_photos({})", paths.len()));
    log::info!("[e2e_photo] 已生成 {} 张图片", paths.len());

    let import_channel = tauri::ipc::Channel::<PhotoImportProgress>::new(|_body| Ok(()));
    let imported =
        photo_import_start(app.clone(), state(app), paths, import_channel).await?;
    if !imported.ok {
        return Err(format!(
            "photo_import_start: {}",
            imported.error.unwrap_or_else(|| "unknown".into())
        ));
    }
    if imported.imported.len() != count {
        return Err(format!(
            "导入数量不符: {} != {}",
            imported.imported.len(),
            count
        ));
    }
    if !imported.failed_records.is_empty() {
        return Err(format!("导入失败 {} 张", imported.failed_records.len()));
    }
    if imported.skipped != 0 {
        return Err(format!("导入跳过 {} 张", imported.skipped));
    }
    passed.push("import_all".to_string());

    let ids: Vec<u64> = imported.imported.iter().map(|p| p.meta_id).collect();
    let sample = ids.len().min(SAMPLE_COUNT);
    for id in ids.iter().take(sample) {
        let preview = photo_preview_get(app.clone(), state(app), *id).await?;
        if preview.data_b64.is_empty() {
            return Err(format!("预览为空: meta_id={}", id));
        }
    }
    passed.push(format!("browse_sample({})", sample));

    let export_ids: Vec<u64> = ids.iter().take(export_count).copied().collect();
    let assignments = export_ids
        .iter()
        .enumerate()
        .map(|(i, id)| (*id, (i % 2) as u32))
        .collect::<Vec<_>>();
    let catalog = CatalogInput {
        v: 1,
        categories: vec![
            CatalogCategory {
                name: "e2e-a".into(),
                created_at: 0,
            },
            CatalogCategory {
                name: "e2e-b".into(),
                created_at: 0,
            },
        ],
        assignments,
    };
    std::fs::create_dir_all(&export_dir).map_err(|e| format!("创建导出目录失败: {}", e))?;
    let export_channel = tauri::ipc::Channel::<PhotoExportProgress>::new(|_body| Ok(()));
    let exported = photo_export_start(
        app.clone(),
        state(app),
        export_ids,
        "venc-multiple".to_string(),
        export_dir.to_string_lossy().to_string(),
        Some(EXPORT_TOKEN.to_string()),
        Some(catalog),
        export_channel,
    )
    .await?;
    if !exported.ok {
        return Err(format!(
            "photo_export_start: {}",
            exported.error.unwrap_or_else(|| "unknown".into())
        ));
    }
    if exported.exported != export_count as u64 {
        return Err(format!(
            "导出数量不符: {} != {}",
            exported.exported, export_count
        ));
    }
    let files = count_files(&export_dir)?;
    if files < export_count {
        return Err(format!(
            "导出目录文件数不足: {} < {}",
            files, export_count
        ));
    }
    passed.push(format!("export_with_catalog({})", export_count));

    expect_ok(
        "lock(final)",
        verthys_lock(app.clone(), state(app)).await,
    )?;
    let _ = worker_destroy(state(app)).await;
    passed.push("lock_final".to_string());

    Ok(passed)
}

/// 入口：执行用例、写结果文件并退出应用。
/// 结果文件仅含 PASS/FAIL 与步骤/计数/错误；退出码 0=通过 1=失败。
pub(crate) async fn run_and_report(app: tauri::AppHandle) {
    let result_path = std::env::var("VERTHYS_E2E_PHOTO_RESULT").unwrap_or_default();
    let outcome = run_e2e(&app).await;
    let text = match outcome {
        Ok(steps) => format!("PASS\n{}", steps.join("\n")),
        Err(error) => format!("FAIL\n{}", error),
    };
    if !result_path.is_empty() {
        if let Err(e) = std::fs::write(&result_path, &text) {
            log::error!("[e2e_photo] 写结果文件失败: {}", e);
        }
    }
    log::info!("[e2e_photo] {}", text.replace('\n', " | "));
    app.exit(if text.starts_with("PASS") { 0 } else { 1 });
}
