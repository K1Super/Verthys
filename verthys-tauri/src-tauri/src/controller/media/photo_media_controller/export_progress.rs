/*
 * 导出进度事件
 *
 * 职责边界：只定义进度载荷与节流前的发射规则；不决定任务状态。
 */

use serde::Serialize;
use std::time::Instant;
use tauri::ipc::Channel;

pub(super) const EXPORT_PHASE_SCANNING: &str = "scanning";
pub(super) const EXPORT_PHASE_EXPORTING: &str = "exporting";
pub(super) const EXPORT_PHASE_FINISHING: &str = "finishing";
pub(super) const EXPORT_PHASE_DONE: &str = "done";
pub(super) const EXPORT_PHASE_CANCELLED: &str = "cancelled";

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PhotoExportProgress {
    pub total_files: u64,
    pub done_files: u64,
    pub failed: u64,
    pub exported: u64,
    pub current_name: String,
    pub percent: u8,
    pub elapsed_ms: u64,
    pub phase: String,
    /// 当前进度对应的已处理字节（文件级；单文件模式为累计）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_done: Option<u64>,
    /// 当前进度对应的总字节（总长未知时缺省）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_total: Option<u64>,
}

#[derive(Clone, Copy)]
pub(super) struct ExportCounts {
    pub(super) total: u64,
    pub(super) done: u64,
    pub(super) failed: u64,
    pub(super) exported: u64,
}

/// 字节进度：`total` 未知时缺省，不伪造总长。
#[derive(Clone, Copy)]
pub(super) struct ExportBytes {
    pub(super) done: u64,
    pub(super) total: Option<u64>,
}

pub(super) fn emit_export_progress(
    channel: &Channel<PhotoExportProgress>,
    counts: ExportCounts,
    current_name: &str,
    phase: &str,
    started: Instant,
    bytes: Option<ExportBytes>,
) {
    let ExportCounts {
        total,
        done,
        failed,
        exported,
    } = counts;
    let percent = if matches!(phase, EXPORT_PHASE_FINISHING | EXPORT_PHASE_DONE) {
        100
    } else {
        done
            .saturating_mul(100)
            .checked_div(total)
            .map_or(0, |value| value.min(99) as u8)
    };
    let _ = channel.send(PhotoExportProgress {
        total_files: total,
        done_files: done,
        failed,
        exported,
        current_name: current_name.to_string(),
        percent,
        elapsed_ms: started.elapsed().as_millis() as u64,
        phase: phase.to_string(),
        bytes_done: bytes.map(|value| value.done),
        bytes_total: bytes.and_then(|value| value.total),
    });
}
