/*
 * media/export_target.rs — 导出目标文件写入
 *
 * 职责：消费宿主签发的单次写授权，打开宿主创建的暂存文件，校验文件身份，
 * 顺序写入并 fsync。worker 不创建最终目标、不决定文件名。
 *
 * 未提交的暂存由 Drop 在关闭句柄后删除：写入失败、取消或 job 结束时，
 * 宿主侧即使因句柄共享冲突未能删除，也不会留下明文暂存。
 */
use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};

use serde::Deserialize;

use crate::runtime::path_grants;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TargetFileId {
    pub(crate) volume_serial: u32,
    pub(crate) file_index_high: u32,
    pub(crate) file_index_low: u32,
}

#[cfg(windows)]
fn file_id(file: &File) -> Result<TargetFileId, String> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };

    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &mut info) };
    if ok == 0 {
        return Err(format!(
            "读取导出暂存身份失败: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(TargetFileId {
        volume_serial: info.dwVolumeSerialNumber,
        file_index_high: info.nFileIndexHigh,
        file_index_low: info.nFileIndexLow,
    })
}

#[cfg(not(windows))]
fn file_id(_file: &File) -> Result<TargetFileId, String> {
    Ok(TargetFileId {
        volume_serial: 0,
        file_index_high: 0,
        file_index_low: 0,
    })
}

pub(crate) struct ExportTarget {
    file: Option<File>,
    path: String,
    bytes_written: u64,
    committed: bool,
}

impl ExportTarget {
    pub(crate) fn open(path: &str, expected: TargetFileId) -> Result<Self, String> {
        if !path_grants::consume("photo_export", "write", path) {
            return Err("导出暂存未授权或授权已过期".to_string());
        }
        let mut options = OpenOptions::new();
        options.write(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.share_mode(0x0000_0001 | 0x0000_0002);
        }
        let file = options
            .open(path)
            .map_err(|e| format!("打开导出暂存失败: {}", e))?;
        if file_id(&file)? != expected {
            return Err("导出暂存文件身份不一致".to_string());
        }
        Ok(Self {
            file: Some(file),
            path: path.to_string(),
            bytes_written: 0,
            committed: false,
        })
    }

    pub(crate) fn write_all(&mut self, data: &[u8]) -> Result<(), String> {
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| "导出暂存已关闭".to_string())?;
        file.write_all(data)
            .map_err(|e| format!("写入导出暂存失败: {}", e))?;
        self.bytes_written = self.bytes_written.saturating_add(data.len() as u64);
        Ok(())
    }

    /// 当前写入位置（字节）：单容器检查点据此记录回滚边界。
    pub(crate) fn position(&self) -> u64 {
        self.bytes_written
    }

    /// 截断到指定长度并把写指针移到新末尾。
    ///
    /// `set_len` 不移动文件指针：若不显式 seek，后续写入会落在旧偏移，
    /// 在截断位置与旧偏移之间留下空洞并破坏容器。
    pub(crate) fn truncate(&mut self, len: u64) -> Result<(), String> {
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| "导出暂存已关闭".to_string())?;
        file.set_len(len)
            .map_err(|e| format!("截断导出暂存失败: {}", e))?;
        file.seek(SeekFrom::Start(len))
            .map_err(|e| format!("定位导出暂存失败: {}", e))?;
        self.bytes_written = len;
        Ok(())
    }

    /// 同步落盘并关闭句柄；返回实际写入字节数。
    ///
    /// 消费 self：成功后标记已提交，宿主可按总长校验并 rename；
    /// 失败时 Drop 关闭句柄并删除暂存。
    pub(crate) fn sync_and_close(mut self) -> Result<u64, String> {
        let file = self
            .file
            .as_ref()
            .ok_or_else(|| "导出暂存已关闭".to_string())?;
        file.sync_all()
            .map_err(|e| format!("同步导出暂存失败: {}", e))?;
        self.file = None;
        self.committed = true;
        Ok(self.bytes_written)
    }
}

impl Drop for ExportTarget {
    fn drop(&mut self) {
        // 先关闭句柄：暂存以 deny-delete 共享打开，句柄未关时无法删除。
        self.file = None;
        if !self.committed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn temp_case(name: &str) -> (std::path::PathBuf, String) {
        let dir = std::env::temp_dir().join(format!(
            "verthys_export_target_{}_{}",
            std::process::id(),
            name
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("target.tmp");
        let text = path.to_string_lossy().to_string();
        std::fs::write(&path, b"").unwrap();
        (dir, text)
    }

    fn current_id(path: &str) -> TargetFileId {
        let file = std::fs::File::open(path).unwrap();
        file_id(&file).unwrap()
    }

    #[test]
    fn opens_granted_temp_and_commits_after_sync() {
        let (dir, path) = temp_case("commit");
        let expected = current_id(&path);
        path_grants::authorize("photo_export", "write", &path).unwrap();

        let mut target = ExportTarget::open(&path, expected).unwrap();
        target.write_all(b"payload").unwrap();
        assert_eq!(target.sync_and_close().unwrap(), 7);

        let mut content = Vec::new();
        std::fs::File::open(&path)
            .unwrap()
            .read_to_end(&mut content)
            .unwrap();
        assert_eq!(content, b"payload");
        assert!(
            std::path::Path::new(&path).exists(),
            "已提交暂存不得被 Drop 删除"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 宿主保留 deny-delete 句柄时，worker 仍必须能打开同一暂存写入。
    #[cfg(windows)]
    #[test]
    fn opens_while_host_deny_delete_handle_is_held() {
        use std::os::windows::fs::OpenOptionsExt;

        let (dir, path) = temp_case("host_hold");
        let host = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0x0000_0001 | 0x0000_0002)
            .open(&path)
            .unwrap();
        let expected = file_id(&host).unwrap();
        path_grants::authorize("photo_export", "write", &path).unwrap();

        let mut target = ExportTarget::open(&path, expected).unwrap();
        target.write_all(b"concurrent").unwrap();
        assert_eq!(target.sync_and_close().unwrap(), 10);
        assert_eq!(host.metadata().unwrap().len(), 10);
        drop(host);

        assert_eq!(std::fs::read(&path).unwrap(), b"concurrent");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn truncate_rewinds_and_rewrites_from_new_end() {
        let (dir, path) = temp_case("truncate");
        let expected = current_id(&path);
        path_grants::authorize("photo_export", "write", &path).unwrap();

        let mut target = ExportTarget::open(&path, expected).unwrap();
        target.write_all(b"abcdef").unwrap();
        assert_eq!(target.position(), 6);
        target.truncate(2).unwrap();
        assert_eq!(target.position(), 2);
        target.write_all(b"XY").unwrap();
        assert_eq!(target.sync_and_close().unwrap(), 4);
        assert_eq!(std::fs::read(&path).unwrap(), b"abXY");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uncommitted_temp_is_removed_on_drop() {
        let (dir, path) = temp_case("drop");
        let expected = current_id(&path);
        path_grants::authorize("photo_export", "write", &path).unwrap();

        {
            let mut target = ExportTarget::open(&path, expected).unwrap();
            target.write_all(b"partial").unwrap();
        }
        assert!(
            !std::path::Path::new(&path).exists(),
            "未提交暂存必须在关闭句柄后删除"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_requires_grant_and_matching_file_id() {
        let (dir, path) = temp_case("grant");
        let expected = current_id(&path);
        assert!(
            ExportTarget::open(&path, expected).is_err(),
            "未授权路径必须拒绝"
        );

        path_grants::authorize("photo_export", "write", &path).unwrap();
        let wrong = TargetFileId {
            volume_serial: expected.volume_serial ^ 1,
            ..expected
        };
        assert!(
            ExportTarget::open(&path, wrong).is_err(),
            "文件身份不一致必须拒绝"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
