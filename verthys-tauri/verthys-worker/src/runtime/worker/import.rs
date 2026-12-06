use std::os::raw::c_char;

use crate::log::diag;
use crate::runtime::ffi_types::*;

use super::{ffi_call, Worker};

impl Worker {
    /// 批量导入锚点推迟入口：静态链接下符号恒存在，失败码只来自核心调用。
    pub(crate) fn call_bulk_import_begin(&self) -> Result<(), u32> {
        self.call_bulk_import_symbol(self.api.Verthys_BulkImportBegin)
    }

    pub(crate) fn call_bulk_import_commit(&self) -> Result<(), u32> {
        self.call_bulk_import_symbol(self.api.Verthys_BulkImportCommit)
    }

    fn call_bulk_import_symbol(&self, func: VerthysBulkImportFn) -> Result<(), u32> {
        let r = unsafe { ffi_call(|| func(self.handle)).unwrap_or(0xFFFFFFFF) };
        if r == VERTHYS_OK { Ok(()) } else { Err(r) }
    }


    pub(crate) fn call_export(&self, path: &str, password: &str) -> u32 {
        unsafe {
            let func: VerthysExportFn = self.api.Verthys_Export;
            let path_c = match std::ffi::CString::new(path) {
                Ok(c) => c,
                Err(_) => {
                    // 嵌入 NUL 的路径：日志只记字节长度，不回显原始内容（防日志注入）
                    diag!("[worker] export: 路径含内嵌 NUL，length={}", path.len());
                    return 0xFFFFFFFF;
                }
            };
            let pw_bytes = password.as_bytes();
            ffi_call(|| {
                func(
                    self.handle,
                    path_c.as_ptr(),
                    pw_bytes.as_ptr() as *const c_char,
                    pw_bytes.len(),
                )
            })
            .unwrap_or(0xFFFFFFFF)
        }
    }

    pub(crate) fn call_import(&self, path: &str, password: &str) -> u32 {
        unsafe {
            let func: VerthysImportFn = self.api.Verthys_Import;
            let path_c = match std::ffi::CString::new(path) {
                Ok(c) => c,
                Err(_) => {
                    // 嵌入 NUL 的路径：日志只记字节长度，不回显原始内容（防日志注入）
                    diag!("[worker] import: 路径含内嵌 NUL，length={}", path.len());
                    return 0xFFFFFFFF;
                }
            };
            let pw_bytes = password.as_bytes();
            ffi_call(|| {
                func(
                    self.handle,
                    path_c.as_ptr(),
                    pw_bytes.as_ptr() as *const c_char,
                    pw_bytes.len(),
                )
            })
            .unwrap_or(0xFFFFFFFF)
        }
    }
}
