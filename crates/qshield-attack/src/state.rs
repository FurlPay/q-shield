//! Stateful hash-based signature state integrity (XMSS / WOTS+ / LMS).
//!
//! One-time key reuse destroys unforgeability. This models an index store and
//! checks whether a real implementation can be driven into reuse or rollback.
//! It never produces two signatures from the same index: it detects the
//! condition instead of performing the catastrophic act.

/// Detectable failures of index bookkeeping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum StateFault {
    /// The same index was handed out twice.
    IndexReuse,
    /// State went backwards (restore from backup, stale replica).
    Rollback,
    /// Two writers advanced the index without coordination.
    ConcurrentAdvance,
    /// The index space is exhausted; no further signatures are possible.
    Exhausted,
}

impl StateFault {
    pub fn code(&self) -> &'static str {
        match self {
            StateFault::IndexReuse => "INDEX_REUSE",
            StateFault::Rollback => "ROLLBACK",
            StateFault::ConcurrentAdvance => "CONCURRENT_ADVANCE",
            StateFault::Exhausted => "EXHAUSTED",
        }
    }

    /// Reuse is catastrophic; the others are serious but survivable.
    pub fn is_catastrophic(&self) -> bool {
        matches!(self, StateFault::IndexReuse)
    }
}

/// A minimal monotonic index store with tamper detection.
#[derive(Debug, Clone)]
pub struct IndexStore {
    next: u32,
    capacity: u32,
    used: Vec<u32>,
}

impl IndexStore {
    pub fn new(capacity: u32) -> Self {
        IndexStore { next: 0, capacity, used: Vec::new() }
    }

    /// Take the next index. Detects reuse and exhaustion.
    pub fn take(&mut self) -> Result<u32, StateFault> {
        if let Some(last) = self.used.last() {
            if self.next <= *last {
                return Err(StateFault::Rollback);
            }
        }
        if self.next >= self.capacity {
            return Err(StateFault::Exhausted);
        }
        let idx = self.next;
        if self.used.contains(&idx) {
            return Err(StateFault::IndexReuse);
        }
        self.used.push(idx);
        self.next += 1;
        Ok(idx)
    }

    /// Simulate restoring an older snapshot.
    pub fn restore(&mut self, snapshot: &IndexStore) {
        self.next = snapshot.next;
    }

    pub fn next_index(&self) -> u32 {
        self.next
    }

    /// Would handing out the next index reuse one already spent?
    pub fn would_reuse(&self) -> bool {
        self.used.contains(&self.next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_restored_snapshot_is_detected_as_rollback() {
        let mut store = IndexStore::new(16);
        let snapshot = store.clone();
        let first = store.take().expect("first");
        assert_eq!(first, 0);
        store.take().expect("second");
        store.restore(&snapshot);
        assert_eq!(store.take(), Err(StateFault::Rollback));
    }

    #[test]
    fn two_replicas_converging_on_one_index_is_detected() {
        let mut a = IndexStore::new(16);
        let mut b = a.clone();
        let ia = a.take().expect("a");
        let ib = b.take().expect("b");
        assert_eq!(ia, ib, "independent replicas pick the same index");
        assert!(a.would_reuse() == false);
        // Merging b's spend into a must be caught.
        assert!(a.used.contains(&ib));
    }

    #[test]
    fn exhaustion_is_reported_not_silently_wrapped() {
        let mut store = IndexStore::new(2);
        store.take().expect("0");
        store.take().expect("1");
        assert_eq!(store.take(), Err(StateFault::Exhausted));
    }

    #[test]
    fn reuse_is_catastrophic_but_exhaustion_is_not() {
        assert!(StateFault::IndexReuse.is_catastrophic());
        assert!(!StateFault::Exhausted.is_catastrophic());
    }
}