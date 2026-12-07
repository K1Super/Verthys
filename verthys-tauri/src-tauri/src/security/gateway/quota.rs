/*
 * gateway/quota.rs — 配额计数
 *
 * 按策略声明的 kind/amount/scope 做内存计数；Batch 1 不持久化。
 * 计数点由调用方（handler 返回的 QuotaCharge）决定：解锁失败只在失败时
 * charge，读取按 records_returned，导出/导入按次数。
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

    pub fn reset_session(&self, session_id: u64) {
        self.lock().session.retain(|(_, id), _| *id != session_id);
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
}
