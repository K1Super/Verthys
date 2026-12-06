/*
 * runtime/worker/init.rs — 静态链接核心的初始化
 *
 * P1-5 起 worker 不再加载 verthys.dll：核心符号由链接期解析（core_api.rs），
 * 本文件只负责初始化顺序：
 *   1. 通知核心进程级沙盒属性（Verthys_Init 的 BOOT 闭包自检依赖该状态）；
 *   2. Verthys_Init（anti_debug + 六层动态防护初始化）；
 *   3. GetContainerInfo 版本预检（布局敏感调用前的接口集校准）。
 *
 * 完整性基线：动态加载期的 DLL 路径归属与全文件摘要校验已随动态加载移除；
 * 可执行文件自身的 .vsec/.rhat 运行期校验由后续门禁承担（不在本模块）。
 */

use std::sync::atomic::AtomicU32;

use crate::log::init_diag;
use crate::runtime::ffi_types::*;

use super::core_api::CoreApi;
use super::{ffi_call, Worker};

// 构建期生成的核心接口集版本（build.rs 从 verthys_version.h 派生）
include!(concat!(env!("OUT_DIR"), "/worker_api_version.rs"));

impl Worker {
    /// 进程级清理：静态 EXE 不经过 DllMain(DETACH)，由宿主在 Deinit 后显式调用。
    pub(crate) fn call_process_shutdown(&self) {
        let func: VerthysProcessShutdownFn = self.api.verthys_process_shutdown;
        let _ = unsafe { ffi_call(|| func()) };
    }

    pub(crate) fn new(sandbox_attrs: u32) -> Result<Self, String> {        init_diag!("[worker] 核心为静态链接，无运行时模块加载");
        /* 进程级沙盒已由入口层在调用本构造函数之前应用并失败关闭；此处只
         * 接收属性掩码并通知核心，避免在初始化路径上重复应用策略。 */
        init_diag!("[worker] 进程级沙盒 mitigation 已应用: attrs=0x{:02X}", sandbox_attrs);

        let api = CoreApi::new();
        unsafe {
            /*
             * 在调用 Verthys_Init 之前，先通知核心当前 Worker 进程已应用的
             * 沙盒属性位掩码。Verthys_Init 内部的 defense_closure_check(BOOT)
             * 会通过 process_sandbox_get_active_attrs() 查询此状态，
             * 据此判断 DLL_HIJACK 攻击路径是否已阻断。
             */
            let notify_r = ffi_call(|| { (api.Verthys_NotifySandboxAttrs)(sandbox_attrs) })
                .unwrap_or(0xFFFFFFFF);
            if notify_r != VERTHYS_OK {
                init_diag!("[worker] Verthys_NotifySandboxAttrs 失败: code={:08X}", notify_r);
                return Err(format!("Verthys_NotifySandboxAttrs failed: {:08X}", notify_r));
            }
            init_diag!("[worker] 已通知核心沙盒属性: 0x{:02X}", sandbox_attrs);

            let mut handle: VerthysHandle = std::ptr::null_mut();
            init_diag!("[worker] 调用 Verthys_Init（含 anti_debug_check + 六层动态防护初始化）");
            let r = ffi_call(|| { (api.Verthys_Init)(&mut handle) }).unwrap_or(0xFFFFFFFF);
            if r != VERTHYS_OK || handle.is_null() {
                init_diag!("[worker] Verthys_Init 失败: code={:08X}, handle_null={}", r, handle.is_null());
                return Err(format!("Verthys_Init failed: {:08X}", r));
            }
            init_diag!("[worker] Verthys_Init 成功（六层动态防护已就绪），进入主循环");

            /* 核心版本预检：布局敏感调用（Unlock/Scan 系列携带跨边界结构体）
             * 之前校准核心接口版本。预检读取 VerthysContainerInfo 前 8 字节——
             * 该头部在任何容器状态均可读，stateless 且无副作用。预检失败时
             * 进程随即退出，已初始化句柄由进程回收，无驻留窗口。
             * 版本常量由 build.rs 生成：默认取自 verthys_version.h，可用
             * VERTHYS_WORKER_API_VERSION 显式抬高。 */
            let mut probe: VerthysContainerInfoC = std::mem::zeroed();
            let probe_r = ffi_call(|| { (api.Verthys_GetContainerInfo)(handle, &mut probe) })
                .unwrap_or(0xFFFFFFFF);
            if probe_r != VERTHYS_OK {
                init_diag!("[worker] 核心版本预检调用失败: code={:08X}", probe_r);
                return Err(format!("Verthys_GetContainerInfo failed: {:08X}", probe_r));
            }
            if probe.api_version > WORKER_KNOWN_API_VERSION {
                init_diag!(
                    "[worker] 核心接口版本超前于 worker: core_api={:04X}, worker={:04X}，拒绝运行",
                    probe.api_version,
                    WORKER_KNOWN_API_VERSION
                );
                return Err(format!(
                    "core API version {:04X} is newer than worker-known {:04X}",
                    probe.api_version, WORKER_KNOWN_API_VERSION
                ));
            }
            /* 容器格式版本由 C 层编译期能力上报（当前 4）；worker 不在加载期
             * 与固定字面量比较——避免把“单一格式”版本演进绑死在 worker 侧。 */
            init_diag!(
                "[worker] 核心版本预检通过: api={:04X}, fmt={}",
                probe.api_version,
                probe.fmt_version
            );

            Ok(Worker {
                api,
                handle,
                scan_cursor: None,
                #[cfg(windows)]
                scan_shm: None,
                runtime_guards: AtomicU32::new(0),
                heartbeat_stop: None,
                heartbeat_thread: None,
            })
        }
    }
}

/* ------------------------------------------------------------------ *
 * 静态链接生命周期门禁                                                *
 *                                                                    *
 * 静态核心不再经过 DLL_PROCESS_ATTACH；TLS 加载标记必须由宿主 CRT    *
 * 的回调数组在进程启动时置位。该标记未置位时 Verthys_Init 会按       *
 * 完整性信号拒绝初始化，因此本测试是静态链接可用性的前置条件。       *
 * ------------------------------------------------------------------ */
#[cfg(test)]
mod tests {
    extern "C" {
        /// 定义于核心 tls_loader.c（静态库内部符号，非 DLL 导出）
        fn tls_loader_init() -> i32;
    }

    #[test]
    fn core_tls_marker_initialized() {
        let rc = unsafe { tls_loader_init() };
        assert_eq!(rc, 0, "静态核心的 TLS 加载标记未置位");
    }
}
