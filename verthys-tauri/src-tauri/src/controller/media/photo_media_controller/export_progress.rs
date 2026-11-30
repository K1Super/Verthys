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
}

#[derive(Clone, Copy)]
pub(super) struct ExportCounts {
    pub(super) total: u64,
    pub(super) done: u64,
    pub(super) failed: u64,
    pub(super) exported: u64,
}

pub(super) fn emit_export_progress(
    channel: &Channel<PhotoExportProgress>,
    counts: ExportCounts,
    current_name: &str,
    phase: &str,
    started: Instant,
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
    });
}
