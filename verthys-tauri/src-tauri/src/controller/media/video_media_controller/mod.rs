/*
 * controller/media/video_media_controller — 视频播放数据面
 *
 * 子模块边界：
 *   session   播放令牌、并发上限、空闲回收与吊销
 *   range     HTTP Range 解析（纯函数）
 *   stream    播放命令、worker 范围读取、SHM 读取
 *   protocol  自定义协议 HTTP 适配（206/416/405/404）
 *   types     前端 DTO 与 worker 回包投影
 *
 * 安全约束：令牌只存在于宿主内存与前端 URL；worker 不感知令牌；
 * 明文只在 worker/宿主内存与 SHM，响应 no-store，不落盘。
 */
mod protocol;
mod range;
mod session;
mod stream;
mod types;

pub use protocol::handle_protocol;
pub use stream::{video_stream_close, video_stream_open};
pub(crate) use stream::revoke_all;
