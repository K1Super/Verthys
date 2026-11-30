/*
 * photo_media_controller/export_target.rs — 照片导出临时目标
 *
 * 职责：创建与目标同目录的随机暂存、保留 deny-delete 句柄、记录文件身份、
 * 校验总长并在成功后原子 rename；失败/取消/崩溃路径只清理暂存。
 *
 * 不写照片字节、不做加解密；最终目标路径的 rename 由本模块在写入完成后执行。
 */
use std::collections::HashSet;
use std::fs::File;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::Manager;

use crate::controller::files::file_controller::{
    create_export_temp_for, rename_export_temp, resolve_export_final_target,
};
use crate::state::AppState;

use super::worker::{parse_reply, send_worker};

/// Windows 文件身份：卷序列 + 文件索引高低位。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportFileId {
    pub volume_serial: u32,
    pub file_index_high: u32,
    pub file_index_low: u32,
}

fn active_targets() -> &'static Mutex<HashSet<PathBuf>> {
    static ACTIVE: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    ACTIVE.get_or_init(|| Mutex::new(HashSet::new()))
}

#[cfg(windows)]
pub fn file_id_from_file(file: &File) -> Result<ExportFileId, String> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };

    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle() as _), &mut info) }
        .map_err(|e| format!("读取临时文件身份失败: {}", e))?;
    Ok(ExportFileId {
        volume_serial: info.dwVolumeSerialNumber,
        file_index_high: info.nFileIndexHigh,
        file_index_low: info.nFileIndexLow,
    })
}

#[cfg(not(windows))]
pub fn file_id_from_file(_file: &File) -> Result<ExportFileId, String> {
    Ok(ExportFileId {
        volume_serial: 0,
        file_index_high: 0,
        file_index_low: 0,
    })
}

/// 一个导出文件的宿主侧临时目标。
pub struct ExportTemp {
    file: Option<File>,
    temp_path: PathBuf,
    final_path: PathBuf,
    file_id: ExportFileId,
    finished: bool,
}

impl ExportTemp {
    pub fn create(
        final_path: &str,
        job_id: &str,
        file_index: u32,
    ) -> Result<Self, String> {
        let canonical_final = resolve_export_final_target(final_path)?;
        {
            let mut active = active_targets()
                .lock()
                .map_err(|_| "导出目标表不可用".to_string())?;
            if !active.insert(canonical_final.clone()) {
                return Err("目标文件正在导出".to_string());
            }
        }

        let tag = format!("{}-{}", job_id, file_index);
        let created = match create_export_temp_for(&canonical_final, &tag) {
            Ok(created) => created,
            Err(e) => {
                if let Ok(mut active) = active_targets().lock() {
                    active.remove(&canonical_final);
                }
                return Err(e);
            }
        };
        let (temp_path, file) = created;
        let file_id = match file_id_from_file(&file) {
            Ok(file_id) => file_id,
            Err(e) => {
                /* 身份读取失败时暂存句柄仍在本函数内：先关闭再删除，
                 * 否则会留下空暂存。 */
                drop(file);
                let _ = std::fs::remove_file(&temp_path);
                if let Ok(mut active) = active_targets().lock() {
                    active.remove(&canonical_final);
                }
                return Err(e);
            }
        };
        Ok(Self {
            file: Some(file),
            temp_path,
            final_path: canonical_final,
            file_id,
            finished: false,
        })
    }

    pub fn temp_path(&self) -> &std::path::Path {
        &self.temp_path
    }

    pub fn file_id(&self) -> ExportFileId {
        self.file_id
    }

    /// 校验文件身份与总长后关闭句柄，并在全局写互斥内原子替换目标。
    pub fn finish(mut self, expected_total: u64) -> Result<u64, String> {
        let file = self
            .file
            .as_ref()
            .ok_or_else(|| "导出暂存句柄已关闭".to_string())?;
        let actual_id = file_id_from_file(file)?;
        if actual_id != self.file_id {
            return Err("导出暂存文件身份发生变化".to_string());
        }
        let size = file
            .metadata()
            .map_err(|e| format!("读取导出暂存大小失败: {}", e))?
            .len();
        if size != expected_total {
            return Err(format!(
                "导出文件总长不符：声明 {}，实际 {}",
                expected_total, size
            ));
        }
        self.file = None;
        match rename_export_temp(&self.temp_path, &self.final_path) {
            Ok(()) => {
                self.finished = true;
                Ok(size)
            }
            Err(e) => {
                /* rename 失败时目标保持旧版本；暂存必须清理。worker 正常已
                 * 关闭句柄，若仍被占用则转入后台有限重试。 */
                self.finished = true;
                match std::fs::remove_file(&self.temp_path) {
                    Ok(()) => {}
                    Err(remove_err) if remove_err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => schedule_temp_cleanup(self.temp_path.clone()),
                }
                Err(e)
            }
        }
    }

    pub fn abort(mut self) {
        self.file = None;
        if let Err(e) = std::fs::remove_file(&self.temp_path) {
            if e.kind() != std::io::ErrorKind::NotFound {
                log::warn!("[photo_export] 清理导出暂存失败: {}", e);
            }
        }
        if let Ok(mut active) = active_targets().lock() {
            active.remove(&self.final_path);
        }
        self.finished = true;
    }
}

impl Drop for ExportTemp {
    fn drop(&mut self) {
        self.file = None;
        if !self.finished {
            let _ = std::fs::remove_file(&self.temp_path);
        }
        if let Ok(mut active) = active_targets().lock() {
            active.remove(&self.final_path);
        }
    }
}

pub fn cleanup_stale_export_temps(dir: &std::path::Path) {
    crate::controller::files::file_controller::cleanup_stale_export_temps(dir);
}

/* ------------------------------------------------------------------ *
 * 目标创建 / 授权 / 回传                                               *
 * ------------------------------------------------------------------ */

const EXPORT_CREATE_TIMEOUT: Duration = Duration::from_secs(120);
const EXPORT_AUTHORIZE_TIMEOUT: Duration = Duration::from_secs(30);
const EXPORT_TARGET_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) struct ActiveExportFile {
    pub(super) temp: ExportTemp,
    pub(super) file_index: u32,
    pub(super) target: String,
    pub(super) name: String,
}

pub(super) async fn create_export_temp_async(
    final_target: String,
    job_id: String,
    file_index: u32,
) -> Result<ExportTemp, String> {
    match tokio::time::timeout(
        EXPORT_CREATE_TIMEOUT,
        tauri::async_runtime::spawn_blocking(move || {
            ExportTemp::create(&final_target, &job_id, file_index)
        }),
    )
    .await
    {
        Ok(Ok(result)) => result,
        Ok(Err(e)) => Err(format!("创建导出暂存任务异常: {}", e)),
        Err(_) => Err("创建导出暂存超时".to_string()),
    }
}

pub(super) async fn authorize_export_target_async(
    app: &tauri::AppHandle,
    path: &str,
) -> Result<(), String> {
    let app = app.clone();
    let path = path.to_string();
    match tokio::time::timeout(
        EXPORT_AUTHORIZE_TIMEOUT,
        tauri::async_runtime::spawn_blocking(move || {
            app.state::<AppState>()
                .authorize_worker_path("photo_export", "write", &path)
        }),
    )
    .await
    {
        Ok(Ok(result)) => result,
        Ok(Err(e)) => Err(format!("路径授权任务异常: {}", e)),
        Err(_) => Err("路径授权超时".to_string()),
    }
}

pub(super) async fn submit_export_target(
    app: &tauri::AppHandle,
    job_id: &str,
    file_index: u32,
    target: Option<(&str, ExportFileId)>,
) -> Result<(), String> {
    let mut payload = serde_json::json!({
        "op": "photo_export_job_target",
        "job_id": job_id,
        "target_file_index": file_index,
    });
    match target {
        Some((path, file_id)) => {
            payload["target_path"] = serde_json::Value::String(path.to_string());
            payload["target_file_id"] = serde_json::to_value(file_id)
                .map_err(|e| format!("导出目标身份序列化失败: {}", e))?;
        }
        None => {
            payload["skip_target"] = serde_json::Value::Bool(true);
        }
    }
    let raw = send_worker(app, payload, EXPORT_TARGET_TIMEOUT).await?;
    let reply = parse_reply("photo_export_job_target", &raw)?;
    if reply.ok {
        Ok(())
    } else {
        Err(reply
            .error
            .unwrap_or_else(|| "导出目标提交失败".to_string()))
    }
}

/// 中止导出暂存；worker 仍持有句柄时删除会失败，转入后台有限重试。
pub(super) fn abort_export_temp(temp: ExportTemp) {
    let path = temp.temp_path().to_path_buf();
    temp.abort();
    if path.exists() {
        schedule_temp_cleanup(path);
    }
}

fn schedule_temp_cleanup(path: PathBuf) {
    tauri::async_runtime::spawn(async move {
        /* 取消可能发生在 worker 仍在写大文件时：end 超时后句柄尚未释放，
         * 这里按 10 分钟窗口持续重试，直到 worker 关闭句柄或应用退出。 */
        for _ in 0..1200 {
            match tokio::fs::remove_file(&path).await {
                Ok(()) => return,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
                Err(_) => {}
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        log::warn!("[photo_export] 暂存清理未完成，等待下次导出按龄清理");
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp_case(name: &str) -> (PathBuf, String) {
        let dir = std::env::temp_dir().join(format!(
            "verthys_export_temp_host_{}_{}",
            std::process::id(),
            name
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("out.bin");
        let text = target.to_string_lossy().to_string();
        (dir, text)
    }

    fn has_residue(dir: &std::path::Path) -> bool {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .any(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".verthys-export-")
            })
    }

    #[test]
    fn finish_replaces_target_and_removes_temp() {
        let (dir, path) = temp_case("finish");
        let temp = ExportTemp::create(&path, "photo-job", 0).unwrap();
        temp.file
            .as_ref()
            .unwrap()
            .write_all(b"payload")
            .unwrap();

        let size = temp.finish(7).unwrap();
        assert_eq!(size, 7);
        assert_eq!(std::fs::read(&path).unwrap(), b"payload");
        assert!(!has_residue(&dir), "成功后不得残留暂存");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn finish_rejects_size_mismatch_and_cleans_temp() {
        let (dir, path) = temp_case("mismatch");
        let temp = ExportTemp::create(&path, "photo-job", 0).unwrap();
        temp.file.as_ref().unwrap().write_all(b"abc").unwrap();

        assert!(temp.finish(4).is_err());
        assert!(!std::path::Path::new(&path).exists(), "校验失败不得替换目标");
        assert!(!has_residue(&dir), "校验失败必须清理暂存");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn duplicate_active_target_is_rejected_until_released() {
        let (dir, path) = temp_case("active");
        let first = ExportTemp::create(&path, "photo-job", 0).unwrap();
        assert!(
            ExportTemp::create(&path, "photo-job", 1).is_err(),
            "同一目标不得并发导出"
        );
        first.abort();
        let third = ExportTemp::create(&path, "photo-job", 2).unwrap();
        third.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn abort_removes_temp_and_keeps_old_target() {
        let (dir, path) = temp_case("abort");
        std::fs::write(&path, b"old-version").unwrap();
        let temp = ExportTemp::create(&path, "photo-job", 0).unwrap();
        temp.file.as_ref().unwrap().write_all(b"new").unwrap();
        temp.abort();

        assert_eq!(std::fs::read(&path).unwrap(), b"old-version");
        assert!(!has_residue(&dir), "中止后不得残留暂存");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn file_id_is_nonzero_for_real_file() {
        let (dir, path) = temp_case("file_id");
        std::fs::write(&path, b"x").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let id = file_id_from_file(&file).unwrap();
        assert_ne!(id.volume_serial, 0, "卷序列不得为 0");
        assert!(
            id.file_index_high != 0 || id.file_index_low != 0,
            "文件索引不得为 0"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cleanup_removes_only_aged_export_temps() {
        use std::time::{Duration, SystemTime};

        let (dir, _) = temp_case("cleanup");
        let old = dir.join(".verthys-export-old.tmp");
        let fresh = dir.join(".verthys-export-fresh.tmp");
        let foreign = dir.join("foreign.tmp");
        std::fs::write(&old, b"old").unwrap();
        std::fs::write(&fresh, b"fresh").unwrap();
        std::fs::write(&foreign, b"foreign").unwrap();

        let aged_at = SystemTime::now()
            - (crate::constants::export_stream::STALE_TEMP_MAX_AGE + Duration::from_secs(60));
        std::fs::OpenOptions::new()
            .write(true)
            .open(&old)
            .unwrap()
            .set_modified(aged_at)
            .unwrap();

        cleanup_stale_export_temps(&dir);
        assert!(!old.exists(), "过期导出暂存必须清理");
        assert!(fresh.exists(), "新鲜暂存可能属于活跃会话，不得清理");
        assert!(foreign.exists(), "非本应用前缀文件不得清理");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

