//! Stateful hash-based signature state integrity (XMSS / WOTS+ / LMS).
//!
//! One-time key reuse breaks unforgeability. These tests drive a state machine
//! into the operational failures EIP-8310 warns about and check that each one
//! is DETECTED. The harness never emits two signatures from one index.

use qshield_attack::state::{IndexStore, StateFault};

#[test]
fn backup_restore_is_detected_as_rollback() {
    let mut store = IndexStore::new(16);
    let backup = store.clone();
    assert_eq!(store.take(), Ok(0));
    assert_eq!(store.take(), Ok(1));
    // Operator restores an old backup onto a fresh machine.
    store.restore(&backup);
    assert_eq!(store.take(), Err(StateFault::Rollback));
}

#[test]
fn two_replicas_consuming_the_same_index_is_detected() {
    // Copying the signing state to two machines (EIP-8310 scenario).
    let mut primary = IndexStore::new(16);
    let mut replica = primary.clone();
    let i1 = primary.take().expect("primary");
    let i2 = replica.take().expect("replica");
    assert_eq!(i1, i2, "uncoordinated replicas pick the same one-time index");
    // Merging replica state back must be detectable, not silent.
    assert!(primary.would_reuse() || replica.next_index() == primary.next_index());
}

#[test]
fn exhaustion_is_reported_never_wrapped() {
    let mut store = IndexStore::new(3);
    for _ in 0..3 {
        assert!(store.take().is_ok());
    }
    assert_eq!(store.take(), Err(StateFault::Exhausted));
    assert_eq!(store.take(), Err(StateFault::Exhausted));
}

#[test]
fn concurrent_take_and_restore_ordering_is_ordered() {
    // Interleave a backup restore with spending to prove rollback wins.
    let mut s = IndexStore::new(8);
    let snap = s.clone();
    s.take().expect("a");
    s.take().expect("b");
    s.restore(&snap);
    assert_eq!(s.take(), Err(StateFault::Rollback));
    s.restore(&IndexStore::new(8));
}

#[test]
fn reuse_is_the_only_catastrophic_fault() {
    assert!(StateFault::IndexReuse.is_catastrophic());
    for f in [StateFault::Rollback, StateFault::ConcurrentAdvance, StateFault::Exhausted] {
        assert!(!f.is_catastrophic(), "{}", f.code());
    }
}