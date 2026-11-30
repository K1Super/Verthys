/*
 * util/fs/file_identity.rs — Windows 文件身份（导出暂存校验共用）
 *
 * 单一职责：由已打开的文件句柄读取卷序列与文件索引，供导出原子替换前
 * 核对暂存身份；不做路径解析、不访问上层模块。
 */

use std::fs::File;

use serde::{Deserialize, Serialize};

/// Windows 文件身份：卷序列 + 文件索引高低位。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportFileId {
    pub volume_serial: u32,
    pub file_index_high: u32,
    pub file_index_low: u32,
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
