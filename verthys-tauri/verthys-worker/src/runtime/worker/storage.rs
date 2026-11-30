use libloading::Symbol;

use crate::runtime::ffi_types::*;

use super::{ffi_call, VerifyPersistOutcome, Worker};

impl Worker {
    pub(crate) fn call_get_storage_stats(&self) -> Result<VerthysStorageStatsC, u32> {
        unsafe {
            let lib = &self._lib;
            let func: Symbol<VerthysGetStorageStatsFn> =
                match lib.get(b"Verthys_GetStorageStats") {
                    Ok(f) => f,
                    Err(_) => return Err(0xFFFFFFFFu32),
                };
            let mut out = VerthysStorageStatsC::default();
            let rc = ffi_call(|| func(self.handle, &mut out)).unwrap_or(0xFFFFFFFF);
            if rc == VERTHYS_OK {
                Ok(out)
            } else {
                Err(rc)
            }
        }
    }

    /// 存储压实：同密钥重建容器并原子替换。耗时随活数据量增长。
    ///
    /// 优先使用带进度的可选符号：进度行会让宿主重置空闲超时，超大容器
    /// 不会在复制中途被固定超时强杀；旧核心缺少符号时退回无进度入口。
    pub(crate) fn call_compact(&self) -> Result<(), u32> {
        unsafe {
            let lib = &self._lib;
            if let Ok(func) = lib.get::<VerthysCompactExFn>(b"Verthys_CompactEx") {
                let rc = ffi_call(|| {
                    func(
                        self.handle,
                        Some(crate::runtime::progress_cb::vty_rotate_progress_cb),
                        std::ptr::null_mut(),
                    )
                })
                .unwrap_or(0xFFFFFFFF);
                return if rc == VERTHYS_OK { Ok(()) } else { Err(rc) };
            }
            let func: Symbol<VerthysCompactFn> =
                match lib.get(b"Verthys_Compact") {
                    Ok(f) => f,
                    Err(_) => return Err(0xFFFFFFFFu32),
                };
            let rc = ffi_call(|| func(self.handle)).unwrap_or(0xFFFFFFFF);
            if rc == VERTHYS_OK {
                Ok(())
            } else {
                Err(rc)
            }
        }
    }

    /* ----------------------------------------------------------------
     * 落盘自查（Verthys_VerifyPersist）
     *
     * 由 worker 进程内用 C 层持锁句柄自查盘面结构：容器会话以独占方式
     * 持有超级块区 [0,64KB) 字节范围锁，主进程外部读必失败（os error
     * 33），只有持锁进程持锁句柄能读。Err(0xFFFFFFFF) 仅表示符号缺失或
     * FFI panic；C 层返回的非 OK 状态经 Ok(outcome.status_code) 原样透传。
     * ---------------------------------------------------------------- */
    pub(crate) fn call_verify_persist(&self) -> Result<VerifyPersistOutcome, u32> {
        unsafe {
            let lib = &self._lib;
            let func: Symbol<VerthysVerifyPersistFn> =
                match lib.get(b"Verthys_VerifyPersist") {
                    Ok(f) => f,
                    Err(_) => return Err(0xFFFFFFFFu32),
                };
            let mut out: VerPersistVerifyResultC = std::mem::zeroed();
            let status = ffi_call(|| { func(self.handle, &mut out as *mut VerPersistVerifyResultC) })
                .map_err(|_| 0xFFFFFFFFu32)?;

            // last_error 为 C 端 NULL 终结的 UTF-8 缓冲：按首个 NUL 截断
            let mut len = 0usize;
            while len < out.last_error.len() && out.last_error[len] != 0 {
                len += 1;
            }
            let bytes: Vec<u8> = out.last_error[..len].iter().map(|c| *c as u8).collect();

            Ok(VerifyPersistOutcome {
                status_code: status,
                file_size: out.file_size,
                mtime_ms: out.mtime_ms,
                header_magic: out.header_magic,
                header_version: out.header_version,
                wal_offset: out.wal_offset,
                last_error: String::from_utf8_lossy(&bytes).into_owned(),
            })
        }
    }
}
