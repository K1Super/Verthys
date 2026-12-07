/*
 * gateway/quota.rs — 配额计数
 *
 * 按策略声明的 kind/amount/scope 做内存计数；Batch 1 不持久化。
 * 计数点由调用方决定：会话读取由 charge_records 按实际返回条数扣减，
 * 导出/导入/写入由网关在放行阶段扣减，解锁失败只在失败时扣减。
 */
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use super::grant::{Clock, SystemClock};
use super::policy::{QuotaKind, QuotaScope, QuotaSpec};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaError {
    Exceeded,
}

struct Window {
    start: Instant,
    used: u64,
}

#[derive(Default)]
struct State {
    session: HashMap<(QuotaKind, u64), u64>,
    windows: HashMap<QuotaKind, Window>,
}

pub struct QuotaTracker<C: Clock = SystemClock> {
    inner: Mutex<State>,
    clock: C,
}

impl QuotaTracker<SystemClock> {
    pub fn new() -> Self {
        Self::with_clock(SystemClock)
    }
}

impl<C: Clock> QuotaTracker<C> {
    pub fn with_clock(clock: C) -> Self {
        Self {
            inner: Mutex::new(State::default()),
            clock,
        }
    }

    pub fn charge(
        &self,
        spec: &QuotaSpec,
        session_id: u64,
        amount: u64,
    ) -> Result<(), QuotaError> {
        if amount == 0 {
            return Ok(());
        }
        let now = self.clock.now();
        let mut state = self.lock();
        match spec.scope {
            QuotaScope::Session => {
                let used = state.session.entry((spec.kind, session_id)).or_insert(0);
                let next = used.checked_add(amount).ok_or(QuotaError::Exceeded)?;
                if next > spec.amount {
                    return Err(QuotaError::Exceeded);
                }
                *used = next;
            }
            QuotaScope::UserHour | QuotaScope::UserMinute => {
                let span = if spec.scope == QuotaScope::UserHour {
                    Duration::from_secs(3600)
                } else {
                    Duration::from_secs(60)
                };
                let entry = state.windows.entry(spec.kind).or_insert(Window {
                    start: now,
                    used: 0,
                });
                if now.duration_since(entry.start) >= span {
                    entry.start = now;
                    entry.used = 0;
                }
                let next = entry.used.checked_add(amount).ok_or(QuotaError::Exceeded)?;
                if next > spec.amount {
                    return Err(QuotaError::Exceeded);
                }
                entry.used = next;
            }
        }
        Ok(())
    }

    pub fn used_in_session(&self, kind: QuotaKind, session_id: u64) -> u64 {
        *self.lock().session.get(&(kind, session_id)).unwrap_or(&0)
    }

    /// 预检：在不改变计数的前提下判断本次扣减是否会超限。
    ///
    /// 用于原生确认之前先拒绝必然失败的敏感操作，避免用户确认后
    /// 才收到配额错误。
    pub fn would_exceed(&self, spec: &QuotaSpec, session_id: u64, amount: u64) -> bool {
        if amount == 0 {
            return false;
        }
        let now = self.clock.now();
        let state = self.lock();
        match spec.scope {
            QuotaScope::Session => state
                .session
                .get(&(spec.kind, session_id))
                .copied()
                .unwrap_or(0)
                .saturating_add(amount)
                > spec.amount,
            QuotaScope::UserHour | QuotaScope::UserMinute => {
                let span = if spec.scope == QuotaScope::UserHour {
                    Duration::from_secs(3600)
                } else {
                    Duration::from_secs(60)
                };
                match state.windows.get(&spec.kind) {
                    Some(window) if now.duration_since(window.start) < span => {
                        window.used.saturating_add(amount) > spec.amount
                    }
                    _ => amount > spec.amount,
                }
            }
        }
    }

    pub fn reset_session(&self, session_id: u64) {
        self.lock().session.retain(|(_, id), _| *id != session_id);
    }

    /// 只清空指定会话的单一配额类型。
    ///
    /// 读取配额经用户确认后重置时使用：不能连带清空同会话的写入计数，
    /// 否则确认一次读取超限即可获得新的写入额度。
    pub fn reset_session_kind(&self, session_id: u64, kind: QuotaKind) {
        self.lock().session.remove(&(kind, session_id));
    }

    /// 会话切换时清空全部会话级计数，避免旧会话条目长期驻留。
    pub fn reset_all_sessions(&self) {
        self.lock().session.clear();
    }

    pub fn reset_window(&self, kind: QuotaKind) {
        self.lock().windows.remove(&kind);
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Default for QuotaTracker<SystemClock> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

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

    fn tracker() -> (Arc<TestClock>, QuotaTracker<Arc<TestClock>>) {
        let clock = Arc::new(TestClock::new());
        let tracker = QuotaTracker::with_clock(clock.clone());
        (clock, tracker)
    }

    fn spec(kind: QuotaKind, amount: u64, scope: QuotaScope) -> QuotaSpec {
        QuotaSpec {
            kind,
            amount,
            scope,
        }
    }

    #[test]
    fn session_quota_is_per_session_and_resettable() {
        let (_, tracker) = tracker();
        let quota = spec(QuotaKind::SessionReadRecords, 3, QuotaScope::Session);
        tracker.charge(&quota, 7, 2).unwrap();
        tracker.charge(&quota, 7, 1).unwrap();
        assert_eq!(tracker.charge(&quota, 7, 1), Err(QuotaError::Exceeded));
        tracker.charge(&quota, 8, 3).unwrap();
        assert_eq!(tracker.used_in_session(QuotaKind::SessionReadRecords, 7), 3);
        tracker.reset_session(7);
        assert_eq!(tracker.used_in_session(QuotaKind::SessionReadRecords, 7), 0);
        tracker.charge(&quota, 7, 3).unwrap();
    }

    #[test]
    fn reset_session_kind_keeps_other_kinds() {
        let (_, tracker) = tracker();
        let read = spec(QuotaKind::SessionReadRecords, 10, QuotaScope::Session);
        let write = spec(QuotaKind::FileWriteOps, 2, QuotaScope::Session);
        tracker.charge(&read, 7, 10).unwrap();
        tracker.charge(&write, 7, 2).unwrap();
        tracker.reset_session_kind(7, QuotaKind::SessionReadRecords);
        assert_eq!(tracker.used_in_session(QuotaKind::SessionReadRecords, 7), 0);
        assert_eq!(tracker.used_in_session(QuotaKind::FileWriteOps, 7), 2);
        assert_eq!(tracker.charge(&write, 7, 1), Err(QuotaError::Exceeded));
    }

    #[test]
    fn hourly_window_resets_after_one_hour() {
        let (clock, tracker) = tracker();
        let quota = spec(QuotaKind::ExportStarts, 2, QuotaScope::UserHour);
        tracker.charge(&quota, 1, 2).unwrap();
        assert_eq!(tracker.charge(&quota, 1, 1), Err(QuotaError::Exceeded));
        clock.advance(Duration::from_secs(3601));
        tracker.charge(&quota, 1, 2).unwrap();
    }

    #[test]
    fn minute_window_resets_after_one_minute() {
        let (clock, tracker) = tracker();
        let quota = spec(QuotaKind::UnlockFailures, 1, QuotaScope::UserMinute);
        tracker.charge(&quota, 1, 1).unwrap();
        assert_eq!(tracker.charge(&quota, 1, 1), Err(QuotaError::Exceeded));
        clock.advance(Duration::from_secs(61));
        tracker.charge(&quota, 1, 1).unwrap();
    }

    #[test]
    fn kinds_are_isolated() {
        let (_, tracker) = tracker();
        let export = spec(QuotaKind::ExportStarts, 1, QuotaScope::UserHour);
        let import = spec(QuotaKind::ImportStarts, 1, QuotaScope::UserHour);
        tracker.charge(&export, 1, 1).unwrap();
        tracker.charge(&import, 1, 1).unwrap();
        assert_eq!(tracker.charge(&export, 1, 1), Err(QuotaError::Exceeded));
    }

    #[test]
    fn zero_amount_never_charges() {
        let (_, tracker) = tracker();
        let quota = spec(QuotaKind::FileWriteOps, 0, QuotaScope::Session);
        tracker.charge(&quota, 1, 0).unwrap();
        assert_eq!(tracker.used_in_session(QuotaKind::FileWriteOps, 1), 0);
        assert_eq!(tracker.charge(&quota, 1, 1), Err(QuotaError::Exceeded));
    }

    #[test]
    fn would_exceed_is_non_mutating_and_matches_charge() {
        let (_, tracker) = tracker();
        let quota = spec(QuotaKind::ExportStarts, 2, QuotaScope::UserHour);
        assert!(!tracker.would_exceed(&quota, 1, 2));
        assert_eq!(tracker.used_in_session(QuotaKind::ExportStarts, 1), 0);
        tracker.charge(&quota, 1, 2).unwrap();
        assert!(tracker.would_exceed(&quota, 1, 1));
        assert_eq!(tracker.charge(&quota, 1, 1), Err(QuotaError::Exceeded));
    }
}
