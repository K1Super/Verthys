/*
 * media/mod.rs — 原生媒体数据面
 *
 * 导入：文件读取、格式判定、缩略图/预览、动图探测、分块封装。
 * 读取：预览命中/懒生成、原图分块解密。
 * 导出：original/venc 策略（export_single/export_file）直写宿主授权暂存。
 * 还原：VENC 流式解析、重封装、meta 收尾。
 * 各 job 独立状态，不共享明文缓冲。
 */

pub(crate) mod animated;
pub(crate) mod catalog;
pub(crate) mod decoder;
pub(crate) mod export_common;
pub(crate) mod export_file;
pub(crate) mod export_single;
pub(crate) mod export_state;
pub(crate) mod export_stream;
pub(crate) mod export_target;
pub(crate) mod export_job;
pub(crate) mod import;
pub(crate) mod meta_job;
pub(crate) mod mime;
pub(crate) mod preview;
pub(crate) mod read_job;
pub(crate) mod restore;
pub(crate) mod source;
pub(crate) mod staged;
pub(crate) mod venc;
pub(crate) mod video;

pub(crate) use export_job::{
    handle_begin as handle_export_begin,
    handle_cancel as handle_export_cancel,
    handle_end as handle_export_end,
    handle_next as handle_export_next,
    handle_target as handle_export_target,
};
pub(crate) use import::{
    handle_begin, handle_cancel, handle_end, handle_finish, handle_index, handle_next,
};
pub(crate) use staged::handle_add_staged;
pub(crate) use video::stream_job::{
    handle_begin as handle_video_begin, handle_cancel as handle_video_cancel,
    handle_end as handle_video_end, handle_read as handle_video_read,
};
pub(crate) use meta_job::{
    handle_meta_get, handle_meta_probe,
};
pub(crate) use read_job::{
    handle_begin as handle_read_begin,
    handle_cancel as handle_read_cancel,
    handle_end as handle_read_end,
    handle_meta_children,
    handle_next as handle_read_next,
    handle_preview_ids,
};
pub(crate) use restore::{
    handle_begin as handle_restore_begin,
    handle_cancel as handle_restore_cancel,
    handle_end as handle_restore_end,
    handle_finish as handle_restore_finish,
    handle_index as handle_restore_index,
    handle_inspect_cancel, handle_inspect_end, handle_inspect_next, handle_inspect_start,
    handle_next as handle_restore_next,
};
