/*
 * gateway/grant.rs — 网关授权凭证模型
 *
 * 职责边界：
 *   - 只持有 host 内存中的短时授权凭证，不写盘、不进日志
 *   - dialog/path/stream 三类凭证的签发、消费、过期与撤销
 *   - 不依赖 Tauri、不依赖业务 handler；命令网关接入前保持独立
 *
 * 关键约束：
 *   - 凭证绑定规范化路径哈希，不保存路径明文
 *   - dialog 凭证一次性、30 秒；path 凭证可一次性或会话级；
 *     stream 凭证绑定 session + stream + direction + path
 *   - 过期或撤销后不可恢复；容量满时淘汰同类最旧凭证
 */
use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GrantId(u64);

impl GrantId {
    pub fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for GrantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PathHash([u8; 32]);

impl PathHash {
    pub fn of(path: &Path) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(path.as_os_str().to_string_lossy().as_bytes());
        let digest = hasher.finalize();
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&digest);
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for PathHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PathHash({:02x}{:02x}{:02x}{:02x}…)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialogOperation {
    Unlock,
    Create,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathOperation {
    Read,
    Write,
    Append,
    Delete,
    Overwrite,
}

impl PathOperation {
    const fn bit(self) -> u8 {
        match self {
            Self::Read => 1 << 0,
            Self::Write => 1 << 1,
            Self::Append => 1 << 2,
            Self::Delete => 1 << 3,
            Self::Overwrite => 1 << 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathOps(u8);

impl PathOps {
    pub const READ: Self = Self(PathOperation::Read.bit());
    pub const WRITE: Self = Self(PathOperation::Write.bit());
    pub const APPEND: Self = Self(PathOperation::Append.bit());
    pub const DELETE: Self = Self(PathOperation::Delete.bit());
    pub const OVERWRITE: Self = Self(PathOperation::Overwrite.bit());

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn contains(self, operation: PathOperation) -> bool {
        self.0 & operation.bit() != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamDirection {
    Read,
    Write,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantError {
    NotFound,
    Expired,
    PathMismatch,
    OperationMismatch,
    SessionMismatch,
    StreamMismatch,
    DirectionMismatch,
    CapacityExceeded,
}

#[derive(Debug, Clone, Copy)]
enum GrantKind {
    Dialog {
        operation: DialogOperation,
    },
    Path {
        operations: PathOps,
        session_id: u64,
        single_use: bool,
    },
    Stream {
        session_id: u64,
        stream_id: u64,
        direction: StreamDirection,
    },
}

impl GrantKind {
    fn class(self) -> GrantClass {
        match self {
            Self::Dialog { .. } => GrantClass::Dialog,
            Self::Path { .. } => GrantClass::Path,
            Self::Stream { .. } => GrantClass::Stream,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GrantClass {
    Dialog,
    Path,
    Stream,
}

#[derive(Debug, Clone)]
struct Grant {
    path_hash: PathHash,
    kind: GrantKind,
    expires_at: Instant,
}

pub trait Clock: Send + Sync {
    fn now(&self) -> Instant;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

impl<T: Clock + ?Sized> Clock for Arc<T> {
    fn now(&self) -> Instant {
        (**self).now()
    }
}

pub struct GrantStore<C: Clock = SystemClock> {
    inner: Mutex<HashMap<GrantId, Grant>>,
    clock: C,
    next_id: AtomicU64,
    max_dialog: usize,
    max_path: usize,
    max_stream: usize,
}

impl GrantStore<SystemClock> {
    pub fn new(clock: SystemClock) -> Self {
        Self::with_limits(clock, 8, 64, 64)
    }
}

impl<C: Clock> GrantStore<C> {
    pub fn with_limits(clock: C, max_dialog: usize, max_path: usize, max_stream: usize) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            clock,
            next_id: AtomicU64::new(1),
            max_dialog: max_dialog.max(1),
            max_path: max_path.max(1),
            max_stream: max_stream.max(1),
        }
    }

    pub fn issue_dialog(
        &self,
        path: &Path,
        operation: DialogOperation,
        ttl: Duration,
    ) -> Result<GrantId, GrantError> {
        self.issue(GrantKind::Dialog { operation }, path, ttl)
    }

    pub fn issue_path(
        &self,
        path: &Path,
        operations: PathOps,
        session_id: u64,
        ttl: Duration,
        single_use: bool,
    ) -> Result<GrantId, GrantError> {
        self.issue(
            GrantKind::Path {
                operations,
                session_id,
                single_use,
            },
            path,
            ttl,
        )
    }

    pub fn issue_stream(
        &self,
        path: &Path,
        session_id: u64,
        stream_id: u64,
        direction: StreamDirection,
        ttl: Duration,
    ) -> Result<GrantId, GrantError> {
        self.issue(
            GrantKind::Stream {
                session_id,
                stream_id,
                direction,
            },
            path,
            ttl,
        )
    }

    pub fn consume_dialog(
        &self,
        id: GrantId,
        path: &Path,
        operation: DialogOperation,
    ) -> Result<(), GrantError> {
        let now = self.clock.now();
        let mut grants = self.lock();
        let grant = grants.remove(&id).ok_or(GrantError::NotFound)?;
        if now >= grant.expires_at {
            return Err(GrantError::Expired);
        }
        let expected = match grant.kind {
            GrantKind::Dialog { operation } => operation,
            _ => return Err(GrantError::OperationMismatch),
        };
        if grant.path_hash != PathHash::of(path) {
            return Err(GrantError::PathMismatch);
        }
        if expected != operation {
            return Err(GrantError::OperationMismatch);
        }
        Ok(())
    }

    pub fn authorize_path(
        &self,
        id: GrantId,
        path: &Path,
        operation: PathOperation,
        session_id: u64,
    ) -> Result<(), GrantError> {
        let now = self.clock.now();
        let mut grants = self.lock();
        let single_use = match grants.get(&id) {
            Some(grant) => match grant.kind {
                GrantKind::Path { single_use, .. } => single_use,
                _ => return Err(GrantError::OperationMismatch),
            },
            None => return Err(GrantError::NotFound),
        };
        let grant = if single_use {
            grants.remove(&id).ok_or(GrantError::NotFound)?
        } else {
            grants.get(&id).cloned().ok_or(GrantError::NotFound)?
        };
        if now >= grant.expires_at {
            grants.remove(&id);
            return Err(GrantError::Expired);
        }
        match grant.kind {
            GrantKind::Path {
                operations,
                session_id: expected_session,
                ..
            } => {
                if expected_session != session_id {
                    return Err(GrantError::SessionMismatch);
                }
                if !operations.contains(operation) {
                    return Err(GrantError::OperationMismatch);
                }
            }
            _ => return Err(GrantError::OperationMismatch),
        }
        if grant.path_hash != PathHash::of(path) {
            return Err(GrantError::PathMismatch);
        }
        Ok(())
    }

    pub fn authorize_stream(
        &self,
        id: GrantId,
        path: &Path,
        session_id: u64,
        stream_id: u64,
        direction: StreamDirection,
    ) -> Result<(), GrantError> {
        let now = self.clock.now();
        let mut grants = self.lock();
        let grant = grants.get(&id).cloned().ok_or(GrantError::NotFound)?;
        if now >= grant.expires_at {
            grants.remove(&id);
            return Err(GrantError::Expired);
        }
        match grant.kind {
            GrantKind::Stream {
                session_id: expected_session,
                stream_id: expected_stream,
                direction: expected_direction,
            } => {
                if expected_session != session_id {
                    return Err(GrantError::SessionMismatch);
                }
                if expected_stream != stream_id {
                    return Err(GrantError::StreamMismatch);
                }
                if expected_direction != direction {
                    return Err(GrantError::DirectionMismatch);
                }
            }
            _ => return Err(GrantError::OperationMismatch),
        }
        if grant.path_hash != PathHash::of(path) {
            return Err(GrantError::PathMismatch);
        }
        Ok(())
    }

    pub fn revoke(&self, id: GrantId) -> bool {
        self.lock().remove(&id).is_some()
    }

    pub fn revoke_stream(&self, session_id: u64, stream_id: u64) -> usize {
        let mut grants = self.lock();
        let before = grants.len();
        grants.retain(|_, grant| match grant.kind {
            GrantKind::Stream {
                session_id: expected_session,
                stream_id: expected_stream,
                ..
            } => expected_session != session_id || expected_stream != stream_id,
            _ => true,
        });
        before - grants.len()
    }

    pub fn prune_expired(&self) -> usize {
        let now = self.clock.now();
        let mut grants = self.lock();
        let before = grants.len();
        grants.retain(|_, grant| now < grant.expires_at);
        before - grants.len()
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn issue(&self, kind: GrantKind, path: &Path, ttl: Duration) -> Result<GrantId, GrantError> {
        let now = self.clock.now();
        let expires_at = now.checked_add(ttl).unwrap_or(now);
        let mut grants = self.lock();
        grants.retain(|_, grant| now < grant.expires_at);
        self.ensure_capacity(&mut grants, kind.class())?;
        let id = GrantId(self.next_id.fetch_add(1, Ordering::Relaxed));
        grants.insert(
            id,
            Grant {
                path_hash: PathHash::of(path),
                kind,
                expires_at,
            },
        );
        Ok(id)
    }

    fn ensure_capacity(
        &self,
        grants: &mut HashMap<GrantId, Grant>,
        class: GrantClass,
    ) -> Result<(), GrantError> {
        let limit = match class {
            GrantClass::Dialog => self.max_dialog,
            GrantClass::Path => self.max_path,
            GrantClass::Stream => self.max_stream,
        };
        let mut candidates: Vec<GrantId> = grants
            .iter()
            .filter(|(_, grant)| grant.kind.class() == class)
            .map(|(id, _)| *id)
            .collect();
        if candidates.len() < limit {
            return Ok(());
        }
        candidates.sort();
        if let Some(oldest) = candidates.first() {
            grants.remove(oldest);
            Ok(())
        } else {
            Err(GrantError::CapacityExceeded)
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<GrantId, Grant>> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::gateway::path::normalize_for_grant;
    use std::path::PathBuf;
    use std::sync::Mutex;

    #[derive(Debug)]
    struct TestClock {
        now: Mutex<Instant>,
    }

    impl TestClock {
        fn new() -> Self {
            Self {
                now: Mutex::new(Instant::now()),
            }
        }

        fn advance(&self, duration: Duration) {
            let mut now = self.now.lock().unwrap();
            *now += duration;
        }
    }

    impl Clock for TestClock {
        fn now(&self) -> Instant {
            *self.now.lock().unwrap()
        }
    }

    fn path(raw: &str) -> PathBuf {
        normalize_for_grant(raw).unwrap()
    }

    fn store() -> (Arc<TestClock>, GrantStore<Arc<TestClock>>) {
        let clock = Arc::new(TestClock::new());
        let store = GrantStore::with_limits(clock.clone(), 2, 2, 2);
        (clock, store)
    }

    #[test]
    fn dialog_grant_is_one_time_and_path_bound() {
        let (_, store) = store();
        let grant = store
            .issue_dialog(
                &path("C:\\vault\\a.verthys"),
                DialogOperation::Unlock,
                Duration::from_secs(30),
            )
            .unwrap();
        store
            .consume_dialog(
                grant,
                &path("C:\\vault\\a.verthys"),
                DialogOperation::Unlock,
            )
            .unwrap();
        assert_eq!(
            store.consume_dialog(
                grant,
                &path("C:\\vault\\a.verthys"),
                DialogOperation::Unlock
            ),
            Err(GrantError::NotFound)
        );

        let grant = store
            .issue_dialog(
                &path("C:\\vault\\a.verthys"),
                DialogOperation::Unlock,
                Duration::from_secs(30),
            )
            .unwrap();
        assert_eq!(
            store.consume_dialog(
                grant,
                &path("C:\\vault\\b.verthys"),
                DialogOperation::Unlock
            ),
            Err(GrantError::PathMismatch)
        );
    }

    #[test]
    fn dialog_grant_rejects_operation_mismatch() {
        let (_, store) = store();
        let grant = store
            .issue_dialog(
                &path("C:\\vault\\a.verthys"),
                DialogOperation::Unlock,
                Duration::from_secs(30),
            )
            .unwrap();
        assert_eq!(
            store.consume_dialog(
                grant,
                &path("C:\\vault\\a.verthys"),
                DialogOperation::Create
            ),
            Err(GrantError::OperationMismatch)
        );
    }

    #[test]
    fn dialog_grant_expires() {
        let (clock, store) = store();
        let grant = store
            .issue_dialog(
                &path("C:\\vault\\a.verthys"),
                DialogOperation::Unlock,
                Duration::from_secs(30),
            )
            .unwrap();
        clock.advance(Duration::from_secs(31));
        assert_eq!(
            store.consume_dialog(
                grant,
                &path("C:\\vault\\a.verthys"),
                DialogOperation::Unlock
            ),
            Err(GrantError::Expired)
        );
    }

    #[test]
    fn path_grant_enforces_operations_session_and_single_use() {
        let (_, store) = store();
        let ops = PathOps::READ.union(PathOps::WRITE);
        let grant = store
            .issue_path(
                &path("C:\\Users\\a\\file.txt"),
                ops,
                7,
                Duration::from_secs(60),
                true,
            )
            .unwrap();
        store
            .authorize_path(
                grant,
                &path("C:\\Users\\a\\file.txt"),
                PathOperation::Read,
                7,
            )
            .unwrap();
        assert_eq!(
            store.authorize_path(
                grant,
                &path("C:\\Users\\a\\file.txt"),
                PathOperation::Read,
                7
            ),
            Err(GrantError::NotFound)
        );

        let grant = store
            .issue_path(
                &path("C:\\Users\\a\\file.txt"),
                ops,
                7,
                Duration::from_secs(60),
                false,
            )
            .unwrap();
        assert_eq!(
            store.authorize_path(
                grant,
                &path("C:\\Users\\a\\file.txt"),
                PathOperation::Delete,
                7
            ),
            Err(GrantError::OperationMismatch)
        );
        assert_eq!(
            store.authorize_path(
                grant,
                &path("C:\\Users\\a\\file.txt"),
                PathOperation::Read,
                8
            ),
            Err(GrantError::SessionMismatch)
        );
        store
            .authorize_path(
                grant,
                &path("C:\\Users\\a\\file.txt"),
                PathOperation::Write,
                7,
            )
            .unwrap();
    }

    #[test]
    fn stream_grant_binds_session_stream_direction_and_path() {
        let (_, store) = store();
        let grant = store
            .issue_stream(
                &path("C:\\Users\\a\\photo.jpg"),
                7,
                42,
                StreamDirection::Read,
                Duration::from_secs(60),
            )
            .unwrap();
        store
            .authorize_stream(
                grant,
                &path("C:\\Users\\a\\photo.jpg"),
                7,
                42,
                StreamDirection::Read,
            )
            .unwrap();
        assert_eq!(
            store.authorize_stream(
                grant,
                &path("C:\\Users\\a\\photo.jpg"),
                7,
                43,
                StreamDirection::Read
            ),
            Err(GrantError::StreamMismatch)
        );
        assert_eq!(
            store.authorize_stream(
                grant,
                &path("C:\\Users\\a\\photo.jpg"),
                7,
                42,
                StreamDirection::Write
            ),
            Err(GrantError::DirectionMismatch)
        );
        assert_eq!(
            store.authorize_stream(
                grant,
                &path("C:\\Users\\a\\other.jpg"),
                7,
                42,
                StreamDirection::Read
            ),
            Err(GrantError::PathMismatch)
        );
        assert_eq!(store.revoke_stream(7, 42), 1);
        assert_eq!(
            store.authorize_stream(
                grant,
                &path("C:\\Users\\a\\photo.jpg"),
                7,
                42,
                StreamDirection::Read
            ),
            Err(GrantError::NotFound)
        );
    }

    #[test]
    fn capacity_evicts_oldest_grant_of_same_class() {
        let (_, store) = store();
        let first = store
            .issue_dialog(
                &path("C:\\vault\\1.verthys"),
                DialogOperation::Unlock,
                Duration::from_secs(30),
            )
            .unwrap();
        let second = store
            .issue_dialog(
                &path("C:\\vault\\2.verthys"),
                DialogOperation::Unlock,
                Duration::from_secs(30),
            )
            .unwrap();
        let third = store
            .issue_dialog(
                &path("C:\\vault\\3.verthys"),
                DialogOperation::Unlock,
                Duration::from_secs(30),
            )
            .unwrap();
        assert_eq!(
            store.consume_dialog(
                first,
                &path("C:\\vault\\1.verthys"),
                DialogOperation::Unlock
            ),
            Err(GrantError::NotFound)
        );
        store
            .consume_dialog(
                second,
                &path("C:\\vault\\2.verthys"),
                DialogOperation::Unlock,
            )
            .unwrap();
        store
            .consume_dialog(
                third,
                &path("C:\\vault\\3.verthys"),
                DialogOperation::Unlock,
            )
            .unwrap();
    }

    #[test]
    fn prune_expired_removes_only_expired_grants() {
        let (clock, store) = store();
        let short = store
            .issue_dialog(
                &path("C:\\vault\\a.verthys"),
                DialogOperation::Unlock,
                Duration::from_secs(1),
            )
            .unwrap();
        let long = store
            .issue_dialog(
                &path("C:\\vault\\b.verthys"),
                DialogOperation::Unlock,
                Duration::from_secs(60),
            )
            .unwrap();
        clock.advance(Duration::from_secs(2));
        assert_eq!(store.prune_expired(), 1);
        assert_eq!(
            store.consume_dialog(
                short,
                &path("C:\\vault\\a.verthys"),
                DialogOperation::Unlock
            ),
            Err(GrantError::NotFound)
        );
        store
            .consume_dialog(long, &path("C:\\vault\\b.verthys"), DialogOperation::Unlock)
            .unwrap();
    }
}
