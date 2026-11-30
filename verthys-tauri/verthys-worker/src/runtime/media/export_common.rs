/*
 * media/export_common.rs — 照片导出共享格式、事件与错误装配
 *
 * 职责边界：只定义导出格式枚举、单张结果与协议响应构造，不持有 job 状态、
 * 不做文件或密码学 I/O。job 生命周期与各格式策略分别位于 export_job /
 * export_single / export_file。
 */

use crate::runtime::protocol::{MediaExportPayload, Response};

use super::source::PhotoMetaIn;
use super::venc::VencError;

pub(super) const OP_BEGIN: &str = "photo_export_job_begin";
pub(super) const OP_NEXT: &str = "photo_export_job_next";
pub(super) const OP_TARGET: &str = "photo_export_job_target";

/* ------------------------------------------------------------------ *
 * 格式                                                                *
 * ------------------------------------------------------------------ */

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Format {
    Original,
    VencSingle,
    VencMultiple,
}

impl Format {
    pub(super) fn parse(text: &str) -> Option<Self> {
        match text {
            "original" => Some(Self::Original),
            "venc-single" => Some(Self::VencSingle),
            "venc-multiple" => Some(Self::VencMultiple),
            _ => None,
        }
    }

    pub(super) fn needs_token(self) -> bool {
        matches!(self, Self::VencSingle | Self::VencMultiple)
    }
}

/* ------------------------------------------------------------------ *
 * 单张结果                                                            *
 * ------------------------------------------------------------------ */

pub(super) struct PhotoOutcome {
    pub(super) index: u32,
    pub(super) name: String,
    pub(super) status: &'static str,
    pub(super) reason: Option<&'static str>,
}

/// 单文件写入失败分类；`TooLarge` 表示容器超过单文件上限。
pub(super) enum FileFailure {
    Photo(&'static str),
    TooLarge,
    Fatal(String),
}

pub(super) fn failure(index: usize, name: String, reason: &'static str) -> PhotoOutcome {
    PhotoOutcome {
        index: index as u32,
        name,
        status: "failed",
        reason: Some(reason),
    }
}

pub(super) fn display_name(meta: &PhotoMetaIn) -> String {
    if meta.name.is_empty() {
        "照片".to_string()
    } else {
        meta.name.clone()
    }
}

pub(super) fn map_chunk_reason(error: &str) -> &'static str {
    if error.contains("读取照片块失败") || error.contains("块引用缺失") {
        "data-missing"
    } else {
        "decrypt-failed"
    }
}

/* ------------------------------------------------------------------ *
 * 响应装配                                                            *
 * ------------------------------------------------------------------ */

pub(super) fn simple(status: &str) -> MediaExportPayload {
    MediaExportPayload {
        status: status.to_string(),
        file_index: None,
        file_name: None,
        mime: None,
        size: None,
        total_bytes: None,
        processed_bytes: None,
        file_ok: None,
        name: None,
        reason: None,
        photo_status: None,
        error: None,
        error_code: None,
    }
}

pub(super) fn photo_event(outcome: &PhotoOutcome) -> MediaExportPayload {
    let mut payload = simple("photo");
    payload.file_index = Some(outcome.index);
    payload.name = Some(outcome.name.clone());
    payload.photo_status = Some(outcome.status.to_string());
    payload.reason = outcome.reason.map(|r| r.to_string());
    payload
}

/// file_progress：当前文件已处理字节与总字节；不重建目标、不结束文件。
pub(super) fn progress_event(
    index: u32,
    name: &str,
    processed: u64,
    total: u64,
) -> MediaExportPayload {
    let mut payload = simple("file_progress");
    payload.file_index = Some(index);
    payload.file_name = Some(name.to_string());
    payload.processed_bytes = Some(processed);
    payload.total_bytes = Some(total);
    payload
}

pub(super) fn event(op: &str, payload: MediaExportPayload) -> Response {
    let mut resp = Response::ok(op);
    resp.photo_export = Some(payload);
    resp
}

pub(super) fn error(op: &str, message: &str) -> Response {
    let mut resp = Response::ok(op);
    resp.ok = false;
    resp.error = Some(message.to_string());
    resp
}

pub(super) fn error_code(op: &str, code: &str, message: &str) -> Response {
    let mut resp = error(op, message);
    resp.error_code = Some(code.to_string());
    resp
}

pub(super) fn venc_error(op: &str, err: VencError) -> Response {
    match err {
        VencError::TooLarge => error_code(op, "E_EXPORT_TOO_LARGE", "容器体积超过单文件上限"),
        other => error(op, &format!("容器打包失败: {:?}", other)),
    }
}
