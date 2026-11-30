/*
 * video_media_controller/session — 播放令牌与并发会话表
 *
 * 单一职责：token → 播放会话信息的登记、活跃刷新、上限与空闲回收。
 * 不解析 Range、不访问 worker、不组装 HTTP 响应。
 */

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

/// 并发播放会话上限（与 worker job 上限一致）。
const MAX_SESSIONS: usize = 2;
/// 后台空闲兜底回收：查看器关闭/锁定会主动吊销，这里是防线。
const IDLE_TTL: Duration = Duration::from_secs(30 * 60);

pub(crate) struct VideoSessionInfo {
    pub(crate) job_id: String,
    /// 与 worker 共享的 SHM 载荷认证密钥（32 字节随机值）
    pub(crate) shm_key: Zeroizing<Vec<u8>>,
    pub(crate) size: u64,
    pub(crate) mime: String,
    /// 单会话内 Range 请求串行化：同一时刻只允许一个在途 SHM 读取。
    pub(crate) read_lock: Mutex<()>,
}

struct SessionEntry {
    info: Arc<VideoSessionInfo>,
    last_active: Instant,
}

static SESSIONS: LazyLock<Mutex<HashMap<String, SessionEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn lock_sessions() -> std::sync::MutexGuard<'static, HashMap<String, SessionEntry>> {
    SESSIONS.lock().unwrap_or_else(|poison| poison.into_inner())
}

fn prune(map: &mut HashMap<String, SessionEntry>) {
    let now = Instant::now();
    map.retain(|_, entry| now.saturating_duration_since(entry.last_active) < IDLE_TTL);
}

pub(crate) fn insert(token: String, info: Arc<VideoSessionInfo>) -> Result<(), String> {
    let mut map = lock_sessions();
    prune(&mut map);
    if map.len() >= MAX_SESSIONS {
        return Err("并发播放会话已达上限".to_string());
    }
    map.insert(
        token,
        SessionEntry {
            info,
            last_active: Instant::now(),
        },
    );
    Ok(())
}

/// 查询并刷新活跃时间；过期/不存在返回 None。
pub(crate) fn get(token: &str) -> Option<Arc<VideoSessionInfo>> {
    let mut map = lock_sessions();
    prune(&mut map);
    let entry = map.get_mut(token)?;
    entry.last_active = Instant::now();
    Some(entry.info.clone())
}

pub(crate) fn remove(token: &str) -> Option<Arc<VideoSessionInfo>> {
    let mut map = lock_sessions();
    map.remove(token).map(|entry| entry.info)
}

/// 吊销全部会话（模块锁定/窗口销毁）：返回需要结束的 worker job。
pub(crate) fn drain() -> Vec<(String, Arc<VideoSessionInfo>)> {
    let mut map = lock_sessions();
    map.drain().map(|(token, entry)| (token, entry.info)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(job: &str) -> Arc<VideoSessionInfo> {
        Arc::new(VideoSessionInfo {
            job_id: job.to_string(),
            shm_key: Zeroizing::new(vec![0u8; 32]),
            size: 1,
            mime: "video/mp4".to_string(),
            read_lock: Mutex::new(()),
        })
    }

    #[test]
    fn capacity_limits_concurrent_sessions() {
        drain();
        assert!(insert("a".into(), info("j1")).is_ok());
        assert!(insert("b".into(), info("j2")).is_ok());
        assert!(insert("c".into(), info("j3")).is_err());
        assert!(get("a").is_some());
        assert!(remove("a").is_some());
        assert!(get("a").is_none());
        drain();
    }
}
