#![forbid(unsafe_code)]

use qshield_auth::{AuthError, MerkleOtsSigner, PersistentHybridVault, WithdrawalIntent};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use std::thread;

fn unique_temp_wal(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir()
        .join("qshield_phase2_tests")
        .join(format!("{name}_{}_{nanos}.wal.jsonl", std::process::id()))
}

#[test]
fn ots_single_use_enforced_at_signer_boundary() {
    let mut signer = MerkleOtsSigner::new([0x42; 32], 2); // 4 leaves: 0..4
    let d1 = [0x11; 32];
    let d2 = [0x22; 32];

    assert!(!signer.is_consumed(0));
    signer.sign_leaf(0, &d1).expect("first use of leaf 0");
    assert!(signer.is_consumed(0));
    assert_eq!(signer.consumed_count(), 1);

    let err = signer
        .sign_leaf(0, &d2)
        .expect_err("second use of same leaf 0 must fail atomically");
    assert_eq!(err, AuthError::OtsLeafReused { index: 0 });

    let oor = signer
        .sign_leaf(4, &d1)
        .expect_err("out-of-range leaf must fail");
    assert_eq!(
        oor,
        AuthError::OtsLeafOutOfRange {
            index: 4,
            capacity: 4
        }
    );
}

#[test]
fn concurrent_multithread_vault_never_reuses_ots_leaf() {
    let wal_path = unique_temp_wal("concurrent_wal");
    let _ = std::fs::remove_file(&wal_path);

    // Height 4 -> exactly 16 OTS leaves available
    let vault = PersistentHybridVault::open_or_create(
        &wal_path,
        "FURLPAY-QSHIELD-AUTH-V1",
        0,
        "vault-concurrency-01",
        [0x33; 32],
        [0x44; 32],
        4,
    )
    .expect("create concurrent vault");

    let mut policy = vault.verifying_key_material().expect("vk material");
    let threads = 8;
    let attempts_per_thread = 3; // 24 attempts against 16 leaves -> 16 ok, 8 out-of-range
    let barrier = Arc::new(Barrier::new(threads));

    let mut handles = Vec::with_capacity(threads);
    for tid in 0..threads {
        let v = vault.clone();
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            let mut pkts = Vec::new();
            let mut errs = Vec::new();
            for j in 0..attempts_per_thread {
                match v.authorize_withdrawal_durable(
                    "btc-p2wsh",
                    &format!("bc1qthread{tid}tx{j}"),
                    10_000 + (tid as u64) * 100 + j as u64,
                ) {
                    Ok(pkt) => pkts.push(pkt),
                    Err(e) => errs.push(e),
                }
            }
            (pkts, errs)
        }));
    }

    let mut all_pkts = Vec::new();
    let mut all_errs = Vec::new();
    for h in handles {
        let (p, e) = h.join().expect("worker thread panicked");
        all_pkts.extend(p);
        all_errs.extend(e);
    }

    assert_eq!(all_pkts.len(), 16, "must issue all 16 leaves cleanly");
    assert_eq!(
        all_errs.len(),
        8,
        "excess 8 attempts must hit OtsLeafOutOfRange"
    );
    for e in all_errs {
        assert_eq!(
            e,
            AuthError::OtsLeafOutOfRange {
                index: 16,
                capacity: 16
            }
        );
    }

    let mut seen_leaves = BTreeSet::new();
    let mut seen_seqs = BTreeSet::new();
    for p in &all_pkts {
        assert!(
            seen_leaves.insert(p.intent.ots_index),
            "duplicate OTS leaf issued under concurrency"
        );
        assert!(
            seen_seqs.insert(p.intent.seq_nonce),
            "duplicate seq_nonce issued under concurrency"
        );
    }

    all_pkts.sort_by_key(|p| p.intent.seq_nonce);
    for p in &all_pkts {
        policy
            .verify_and_apply(p)
            .expect("policy accepts valid monotonic sequence");
    }
    assert_eq!(policy.last_seq, 16);
    assert_eq!(policy.used_ots_leaves.len(), 16);

    let _ = std::fs::remove_file(&wal_path);
}

#[test]
fn crash_recovery_quarantines_uncommitted_ots_leaf_permanently() {
    let wal_path = unique_temp_wal("crash_recovery_wal");
    let _ = std::fs::remove_file(&wal_path);

    let mldsa_seed = [0x55; 32];
    let ots_seed = [0x66; 32];

    let (pkt1, crashed_seq, crashed_ots) = {
        let vault = PersistentHybridVault::open_or_create(
            &wal_path,
            "FURLPAY-QSHIELD-AUTH-V1",
            0,
            "vault-crash-01",
            mldsa_seed,
            ots_seed,
            3,
        )
        .unwrap();

        let pkt1 = vault
            .authorize_withdrawal_durable("btc-p2mr", "bc1zclean01", 50_000)
            .unwrap();
        assert_eq!(pkt1.intent.seq_nonce, 1);
        assert_eq!(pkt1.intent.ots_index, 0);

        // Simulate abrupt termination AFTER durable WAL reservation (`sync_all`) and BEFORE commit
        let (c_seq, c_ots) = vault.reserve_without_commit_for_crash_sim().unwrap();
        assert_eq!(c_seq, 2);
        assert_eq!(c_ots, 1);
        (pkt1, c_seq, c_ots)
    }; // Vault dropped without Committed record!

    // Reopen fresh vault from persisted WAL
    let recovered_vault = PersistentHybridVault::open_or_create(
        &wal_path,
        "FURLPAY-QSHIELD-AUTH-V1",
        0,
        "vault-crash-01",
        mldsa_seed,
        ots_seed,
        3,
    )
    .unwrap();

    let wal_state = recovered_vault.wal_state().unwrap();
    assert!(wal_state.committed_leaves.contains(&0));
    assert!(wal_state.quarantined_leaves.contains(&crashed_ots));
    assert_eq!(wal_state.next_seq, crashed_seq + 1);
    assert_eq!(wal_state.next_ots, crashed_ots + 1);

    // Direct raw attempt against committed leaf 0 or crashed/quarantined leaf 1 MUST fail
    assert_eq!(
        recovered_vault
            .attempt_raw_ots_sign(0, &[0xaa; 32])
            .unwrap_err(),
        AuthError::OtsLeafReused { index: 0 }
    );
    assert_eq!(
        recovered_vault
            .attempt_raw_ots_sign(1, &[0xbb; 32])
            .unwrap_err(),
        AuthError::OtsLeafReused { index: 1 }
    );

    // Next transaction after recovery skips crashed slot and commits cleanly
    let pkt3 = recovered_vault
        .authorize_withdrawal_durable("btc-p2mr", "bc1zpostcrash03", 75_000)
        .unwrap();
    assert_eq!(pkt3.intent.seq_nonce, 3);
    assert_eq!(pkt3.intent.ots_index, 2);

    let mut policy = recovered_vault.verifying_key_material().unwrap();
    policy.verify_and_apply(&pkt1).unwrap();
    policy.verify_and_apply(&pkt3).unwrap();
    assert_eq!(policy.last_seq, 3);
    assert!(policy.used_ots_leaves.contains(&0));
    assert!(policy.used_ots_leaves.contains(&2));
    assert!(!policy.used_ots_leaves.contains(&1));

    let _ = std::fs::remove_file(&wal_path);
}

#[test]
fn replay_domain_cross_chain_and_ots_index_forgery_rejected() {
    let wal_path = unique_temp_wal("replay_checks_wal");
    let _ = std::fs::remove_file(&wal_path);

    let vault = PersistentHybridVault::open_or_create(
        &wal_path,
        "FURLPAY-QSHIELD-AUTH-V1",
        0,
        "vault-replay-01",
        [0x77; 32],
        [0x88; 32],
        3,
    )
    .unwrap();
    let mut policy = vault.verifying_key_material().unwrap();

    let pkt1 = vault
        .authorize_withdrawal_durable("eth-erc4337", "0x1111", 1000)
        .unwrap();
    let pkt2 = vault
        .authorize_withdrawal_durable("eth-erc4337", "0x2222", 2000)
        .unwrap();

    policy.verify_and_apply(&pkt1).unwrap();

    // 1. Exact duplicate replay
    assert!(matches!(
        policy.verify_and_apply(&pkt1).unwrap_err(),
        AuthError::ReplayNonceNotMonotonic {
            expected_gt: 1,
            got: 1
        }
    ));

    // 2. Domain separation tamper
    let mut wrong_domain = pkt2.clone();
    wrong_domain.intent.domain_tag = "FURLPAY-WRONG-DOMAIN".to_string();
    assert_eq!(
        policy.verify_and_apply(&wrong_domain).unwrap_err(),
        AuthError::DomainMismatch
    );

    // 3. Cross-vault replay
    let mut wrong_vault = pkt2.clone();
    wrong_vault.intent.vault_id = "vault-victim-99".to_string();
    assert_eq!(
        policy.verify_and_apply(&wrong_vault).unwrap_err(),
        AuthError::ChainOrVaultMismatch
    );

    // 4. Attempting forged packet with mismatched wots_sig.leaf_index fails
    let mut mismatch_leaf_pkt = pkt2.clone();
    mismatch_leaf_pkt.intent.ots_index = 0; // pkt2.wots_sig.leaf_index is still 1
    assert!(mismatch_leaf_pkt.intent.ots_index != mismatch_leaf_pkt.wots_sig.leaf_index);
    assert_eq!(
        policy.verify_and_apply(&mismatch_leaf_pkt).unwrap_err(),
        AuthError::OtsLeafOutOfRange {
            index: 0,
            capacity: policy.ots_capacity,
        }
    );

    // 5. Attempting actual OTS leaf reuse (matching leaf_index = 0 with leaf 0's WOTS+) fails
    let mut reused_leaf_pkt = pkt2.clone();
    reused_leaf_pkt.intent.ots_index = 0;
    reused_leaf_pkt.wots_sig = pkt1.wots_sig.clone();
    assert_eq!(
        policy.verify_and_apply(&reused_leaf_pkt).unwrap_err(),
        AuthError::OtsLeafReused { index: 0 }
    );

    // Clean pkt2 still succeeds
    policy.verify_and_apply(&pkt2).unwrap();

    // Verify canonical intent digest invariance reference
    let sample = WithdrawalIntent {
        domain_tag: "FURLPAY-QSHIELD-AUTH-V1".to_string(),
        chain_id: 0,
        vault_id: "vault-replay-01".to_string(),
        seq_nonce: 1,
        ots_index: 0,
        rail_id: "eth-erc4337".to_string(),
        recipient: "0x1111".to_string(),
        amount_sat: 1000,
    };
    assert_eq!(sample.digest(), pkt1.intent.digest());

    let _ = std::fs::remove_file(&wal_path);
}
