/*
 * video_media_controller/stream — 播放会话命令与范围读取
 *
 * 单一职责：打开/关闭播放会话、调用 worker 范围解密、读取共享内存。
 * 不解析 Range（range.rs）、不组装 HTTP 响应（protocol.rs）。
 */

use std::sync::Arc;
use std::time::Duration;

use tauri::{Manager, State};
use zeroize::Zeroizing;

use crate::controller::vault::verthys_controller::require_unlocked;
use crate::infrastructure::shared_memory::read_shm_blob;
use crate::infrastructure::shm_schema::VIDEO_READ_SHM_SIZE;
use crate::state::AppState;
use crate::util::base64::base64_encode;
use crate::util::random::fill_random_bytes;

use super::session::{self, VideoSessionInfo};
use super::types::{VideoStreamOpen, VideoWorkerReply};

const BEGIN_TIMEOUT: Duration = Duration::from_secs(30);
const READ_TIMEOUT: Duration = Duration::from_secs(60);
const END_TIMEOUT: Duration = Duration::from_secs(10);

fn hex_token(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{:02x}", byte));
    }
    out
}

fn send_worker_blocking(
    app: &tauri::AppHandle,
    payload: serde_json::Value,
    timeout: Duration,
) -> Result<String, String> {
    app.state::<AppState>()
        .send_with_timeout(&payload.to_string(), timeout)
}

async fn send_worker(
    app: &tauri::AppHandle,
    payload: serde_json::Value,
    timeout: Duration,
) -> Result<String, String> {
    let app = app.clone();
    tauri::async_runtime::spawn_blocking(move || send_worker_blocking(&app, payload, timeout))
        .await
        .map_err(|e| format!("worker 通信任务异常: {}", e))?
}

fn parse_reply(what: &str, raw: &str) -> Result<VideoWorkerReply, String> {
    serde_json::from_str(raw).map_err(|e| format!("{} 响应解析失败: {}", what, e))
}

pub(crate) fn end_job_blocking(app: &tauri::AppHandle, job_id: &str) {
    let _ = send_worker_blocking(
        app,
        serde_json::json!({"op": "video_stream_job_end", "job_id": job_id}),
        END_TIMEOUT,
    );
}

async fn end_job(app: &tauri::AppHandle, job_id: &str) {
    let _ = send_worker(
        app,
        serde_json::json!({"op": "video_stream_job_end", "job_id": job_id}),
        END_TIMEOUT,
    )
    .await;
}

/// 打开播放会话：生成令牌与 SHM 认证密钥，worker 建立视频流 job。
#[tauri::command]
pub async fn video_stream_open(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    meta_id: u64,
) -> Result<VideoStreamOpen, String> {
    crate::security::gateway::guard(&app, "video_stream_open").await?;
    require_unlocked(&app, &state, "video_stream_open")?;
    if meta_id == 0 {
        return Err("视频 ID 非法".to_string());
    }

    let mut token_bytes = [0u8; 32];
    fill_random_bytes(&mut token_bytes);
    let token = hex_token(&token_bytes);
    let mut shm_key = Zeroizing::new(vec![0u8; 32]);
    fill_random_bytes(&mut shm_key[..]);
    let shm_key_b64 = base64_encode(&shm_key);
    let job_id = format!("video-{}-{}", meta_id, hex_token(&token_bytes[..4]));

    let raw = send_worker(
        &app,
        serde_json::json!({
            "op": "video_stream_job_begin",
            "job_id": job_id,
            "meta_id": meta_id,
            "shm_key": shm_key_b64,
        }),
        BEGIN_TIMEOUT,
    )
    .await?;
    let reply = parse_reply("video_stream_job_begin", &raw)?;
    if !reply.ok {
        return Err(reply
            .error
            .unwrap_or_else(|| "视频播放会话创建失败".to_string()));
    }
    let payload = reply
        .video_stream
        .ok_or_else(|| "视频播放会话缺少结果".to_string())?;
    if payload.status != "ready" {
        end_job(&app, &job_id).await;
        return Err(format!("视频播放状态异常: {}", payload.status));
    }
    let size = payload.size.unwrap_or(0);
    if size == 0 {
        end_job(&app, &job_id).await;
        return Err("视频大小非法".to_string());
    }
    let mime = payload.mime.unwrap_or_else(|| "video/mp4".to_string());
    let duration_ms = payload.duration_ms.unwrap_or(0);
    let width = payload.width.unwrap_or(0);
    let height = payload.height.unwrap_or(0);

    let info = Arc::new(VideoSessionInfo {
        job_id: job_id.clone(),
        shm_key,
        size,
        mime: mime.clone(),
        read_lock: std::sync::Mutex::new(()),
    });
    if let Err(e) = session::insert(token.clone(), info) {
        end_job(&app, &job_id).await;
        return Err(e);
    }
    if let Err(error) = crate::security::gateway::issue_stream_grant(
        &app,
        &token,
        crate::security::gateway::StreamDirection::Read,
        None,
    ) {
        session::remove(&token);
        end_job(&app, &job_id).await;
        return Err(String::from(error));
    }

    Ok(VideoStreamOpen {
        token: token.clone(),
        url: format!("http://verthys-media.localhost/{}", token),
        transport: "range".to_string(),
        size,
        mime,
        duration_ms,
        width,
        height,
    })
}

/// 关闭播放会话：吊销令牌并结束 worker job。
#[tauri::command]
pub async fn video_stream_close(
    app: tauri::AppHandle,
    token: String,
) -> Result<(), String> {
    /* 先清理再返回 grant 错误：凭证过期或已吊销时如果提前返回，
     * 会话表与 worker job 会失去唯一的清理入口，只能等锁定兜底。 */
    let granted = crate::security::gateway::guard_stream(
        &app,
        "video_stream_close",
        &token,
        crate::security::gateway::StreamDirection::Read,
    )
    .await;
    if let Some(info) = session::remove(&token) {
        crate::security::gateway::revoke_stream_grant(&app, &token);
        end_job(&app, &info.job_id).await;
    }
    granted?;
    Ok(())
}

/// 吊销全部播放会话（模块锁定/窗口销毁）：不等待逐条结果。
pub(crate) async fn revoke_all(app: &tauri::AppHandle) {
    for (_token, info) in session::drain() {
        end_job(app, &info.job_id).await;
    }
}

/// 自定义协议线程使用的阻塞范围读取：返回 (明文, eof)。
pub(crate) fn read_range_blocking(
    app: &tauri::AppHandle,
    info: &VideoSessionInfo,
    offset: u64,
    len: u32,
) -> Result<(Vec<u8>, bool), String> {
    let _guard = info
        .read_lock
        .lock()
        .map_err(|_| "播放会话读取锁不可用".to_string())?;
    let raw = send_worker_blocking(
        app,
        serde_json::json!({
            "op": "video_stream_job_read",
            "job_id": info.job_id,
            "offset": offset,
            "len": len,
        }),
        READ_TIMEOUT,
    )?;
    let reply = parse_reply("video_stream_job_read", &raw)?;
    if !reply.ok {
        return Err(reply
            .error
            .unwrap_or_else(|| "视频范围读取失败".to_string()));
    }
    let payload = reply
        .video_stream
        .ok_or_else(|| "视频范围响应缺少结果".to_string())?;
    if payload.status != "chunk" {
        return Err(format!("视频范围状态异常: {}", payload.status));
    }
    if payload.offset != offset {
        return Err("视频范围偏移不一致".to_string());
    }
    let shm_name = payload
        .shm_name
        .ok_or_else(|| "视频范围响应缺少共享内存".to_string())?;
    let shm_len = payload.shm_len.unwrap_or(0);
    if shm_len == 0 || shm_len != payload.len as u64 || payload.len != len {
        return Err("视频范围长度不一致".to_string());
    }
    let (bytes, _shm_done) = read_shm_blob(
        &shm_name,
        shm_len as usize,
        Some(&info.shm_key[..]),
        VIDEO_READ_SHM_SIZE,
    )?;
    if bytes.len() as u64 != shm_len {
        return Err("视频范围明文长度不一致".to_string());
    }
    Ok((bytes, payload.eof))
}

#[cfg(test)]
mod tests {
    use super::hex_token;

    #[test]
    fn token_hex_is_lowercase_and_deterministic() {
        assert_eq!(hex_token(&[0x00, 0xab, 0xff]), "00abff");
        assert_eq!(hex_token(&[]), "");
    }
}
