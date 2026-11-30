/*
 * video_media_controller/types — 播放会话 DTO 与 worker 回包投影
 *
 * 单一职责：播放命令与自定义协议消费的数据形状；不含业务判断。
 */

use serde::{Deserialize, Serialize};

/// 播放会话打开结果：前端只使用 url，不感知传输实现。
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VideoStreamOpen {
    pub token: String,
    pub url: String,
    /// 传输类型：range=自定义协议（Windows 映射为 http://verthys-media.localhost）
    pub transport: String,
    pub size: u64,
    pub mime: String,
    pub duration_ms: u64,
    pub width: u32,
    pub height: u32,
}

/// worker 视频流响应投影（字段与 worker 序列化同名）。
#[derive(Deserialize)]
pub(crate) struct VideoWorkerReply {
    #[serde(default)]
    pub(crate) ok: bool,
    #[serde(default)]
    pub(crate) error: Option<String>,
    #[serde(default)]
    pub(crate) video_stream: Option<VideoStreamPayload>,
}

#[derive(Deserialize, Clone, Default)]
pub(crate) struct VideoStreamPayload {
    #[serde(default)]
    pub(crate) status: String,
    #[serde(default)]
    pub(crate) offset: u64,
    #[serde(default)]
    pub(crate) len: u32,
    #[serde(default)]
    pub(crate) shm_name: Option<String>,
    #[serde(default)]
    pub(crate) shm_len: Option<u64>,
    #[serde(default)]
    pub(crate) eof: bool,
    #[serde(default)]
    pub(crate) size: Option<u64>,
    #[serde(default)]
    pub(crate) mime: Option<String>,
    #[serde(default)]
    pub(crate) duration_ms: Option<u64>,
    #[serde(default)]
    pub(crate) width: Option<u32>,
    #[serde(default)]
    pub(crate) height: Option<u32>,
}
