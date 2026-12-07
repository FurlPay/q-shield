#![forbid(unsafe_code)]

//! FurlPay Q-SHIELD Phase 2.1 Offline Structure-Aware Cryptographic Fuzzer
//!
//! Covers all 5 critical threat surfaces deterministically (reproducible via seed):
//!   1. `withdrawal_intent`: domain separation, injective framing, replay/cross-chain bounds
//!   2. `serialization`: malformed/arbitrary JSON + binary roundtrip invariants
//!   3. `signatures`: ML-DSA-65 + Merkle-WOTS+ AND-combiner, BIP-340 Schnorr, ML-KEM-768 MAC
//!   4. `bitcoin_script`: PQSB capacity/sunset/fork-safety & SegWit permutation bounds
//!   5. `zk_verifier`: 0-Toffoli, wire aliasing, OOB registers, KoalaBear field wraparound,
//!      Merkle proof tampering, and recursive conservation cheats

use qshield_auth::{
    HybridAuthorizationPacket, HybridVaultSigner, SealedSettlementEnvelope, WithdrawalIntent,
    generate_kem768_relay_keys, open_from_private_relay, seal_for_private_relay,
};
use qshield_qa::{ResumeScanCursor, audit_pqsb_profile, try_pqsb_segwit_ways_log2};
use qshield_zk::{
    Bip340Schnorr, GateOp, KOALABEAR_P, KoalaBear, RecursiveBatchProof, ReversibleCircuit,
    SECP256K1_N, SECP256K1_P, TransparentAttestation, build_cuccaro_adder,
    fold_attestations_recursive, prove_adder_attestation, verify_attestation,
    verify_recursive_batch,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn next_usize(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    pub fn next_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let w = self.next_u64().to_le_bytes();
            let take = (len - out.len()).min(8);
            out.extend_from_slice(&w[..take]);
        }
        out
    }

    pub fn next_adversarial_str(&mut self) -> String {
        let corpus = [
            "",
            "\0",
            "btc-p2wsh",
            "eth-erc4337",
            "bc1qtest\u{0000}suffix",
            "FURLPAY-QSHIELD-AUTH-V1",
            "ümlaut-vault-🔑",
        ];
        if self.next_u64() % 3 == 0 {
            corpus[self.next_usize(corpus.len())].to_string()
        } else {
            let len = self.next_usize(48);
            let mut s = String::with_capacity(len);
            for _ in 0..len {
                let b = (self.next_u64() % 95 + 32) as u8;
                s.push(b as char);
            }
            s
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzFailure {
    pub target: String,
    pub iteration: usize,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetFuzzReport {
    pub target: String,
    pub iterations: usize,
    pub valid_checks: usize,
    pub adversarial_rejections: usize,
    pub invariant_violations: usize,
    pub failures: Vec<FuzzFailure>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzSuiteReport {
    pub seed: u64,
    pub iterations_per_target: usize,
    pub total_iterations: usize,
    pub total_invariant_violations: usize,
    pub all_passed: bool,
    pub targets: Vec<TargetFuzzReport>,
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

pub fn intent_digest_hex(intent: &WithdrawalIntent) -> String {
    hex_encode(&intent.digest())
}

pub fn intent_canonical_hex(intent: &WithdrawalIntent) -> String {
    hex_encode(&intent.canonical_bytes())
}

/// Fuzz target 1: `withdrawal_intent` framing injectivity & replay/domain rejection.
pub fn fuzz_withdrawal_intent(seed: u64, iters: usize) -> TargetFuzzReport {
    let mut rng = SplitMix64::new(seed ^ 0xA11CE);
    let mut valid_checks = 0usize;
    let mut adversarial_rejections = 0usize;
    let mut failures = Vec::new();

    for i in 0..iters {
        let a = WithdrawalIntent {
            domain_tag: rng.next_adversarial_str(),
            chain_id: rng.next_u64(),
            vault_id: rng.next_adversarial_str(),
            seq_nonce: rng.next_u64(),
            ots_index: rng.next_u64(),
            rail_id: rng.next_adversarial_str(),
            recipient: rng.next_adversarial_str(),
            amount_sat: rng.next_u64(),
        };
        let mut b = a.clone();
        match i % 7 {
            0 => b.domain_tag.push('X'),
            1 => b.chain_id = b.chain_id.wrapping_add(1),
            2 => b.vault_id.push('Y'),
            3 => b.seq_nonce = b.seq_nonce.wrapping_add(1),
            4 => b.ots_index = b.ots_index.wrapping_add(1),
            5 => {
                // Boundary move test: move chars from rail_id to recipient without changing concat
                if let Some(ch) = b.rail_id.pop() {
                    b.recipient.insert(0, ch);
                } else {
                    b.rail_id.push('z');
                }
            }
            _ => b.amount_sat = b.amount_sat.wrapping_add(1),
        }

        if a != b {
            if a.canonical_bytes() == b.canonical_bytes() || a.digest() == b.digest() {
                failures.push(FuzzFailure {
                    target: "withdrawal_intent".into(),
                    iteration: i,
                    detail: "injective framing collision detected".into(),
                });
            } else {
                valid_checks += 1;
            }
        }
        adversarial_rejections += 1;
    }

    TargetFuzzReport {
        target: "withdrawal_intent".into(),
        iterations: iters,
        valid_checks,
        adversarial_rejections,
        invariant_violations: failures.len(),
        failures,
    }
}

/// Fuzz target 2: arbitrary bytes & truncated JSON deserialization safety across all structs.
pub fn fuzz_serialization(seed: u64, iters: usize) -> TargetFuzzReport {
    let mut rng = SplitMix64::new(seed ^ 0x5E41A1);
    let mut valid_checks = 0usize;
    let mut adversarial_rejections = 0usize;
    let mut failures = Vec::new();

    // Precompute valid serialized seed templates
    let mut signer = HybridVaultSigner::from_seeds(
        "FURLPAY-QSHIELD-AUTH-V1",
        0,
        "fuzz-vault",
        [0x19; 32],
        [0x29; 32],
        2,
    );
    let valid_pkt = signer
        .authorize_withdrawal("btc-p2mr", "bc1zfuzz", 777)
        .unwrap();
    let pkt_json = serde_json::to_vec(&valid_pkt).unwrap();
    let circ = build_cuccaro_adder(4);
    let valid_att = prove_adder_attestation(&circ, 4, 4, 16, 16).unwrap();
    let att_json = serde_json::to_vec(&valid_att).unwrap();

    for i in 0..iters {
        // Every 10th iter verifies untouched roundtrip determinism; others mutate raw bytes
        if i % 10 == 0 {
            let p2: HybridAuthorizationPacket = serde_json::from_slice(&pkt_json).unwrap();
            let a2: TransparentAttestation = serde_json::from_slice(&att_json).unwrap();
            if p2.intent.canonical_bytes() != valid_pkt.intent.canonical_bytes()
                || a2.trace_merkle_root != valid_att.trace_merkle_root
            {
                failures.push(FuzzFailure {
                    target: "serialization".into(),
                    iteration: i,
                    detail: "roundtrip serialization drifted".into(),
                });
            } else {
                valid_checks += 1;
            }
            continue;
        }

        let raw_len = rng.next_usize(512);
        let random_blob = rng.next_bytes(raw_len);
        let _ = serde_json::from_slice::<WithdrawalIntent>(&random_blob);
        let _ = serde_json::from_slice::<HybridAuthorizationPacket>(&random_blob);
        let _ = serde_json::from_slice::<TransparentAttestation>(&random_blob);
        let _ = serde_json::from_slice::<RecursiveBatchProof>(&random_blob);
        let _ = serde_json::from_slice::<SealedSettlementEnvelope>(&random_blob);

        // Bit-flip/truncate valid JSON packet and ensure deserialization or verify fails gracefully
        let mut mutated = pkt_json.clone();
        let cut = rng.next_usize(mutated.len());
        if rng.next_u64() % 2 == 0 && !mutated.is_empty() {
            mutated.truncate(cut);
        } else if !mutated.is_empty() {
            let pos = rng.next_usize(mutated.len());
            mutated[pos] ^= (rng.next_u64() as u8) | 1;
        }
        if let Ok(parsed) = serde_json::from_slice::<HybridAuthorizationPacket>(&mutated) {
            let mut pol = signer.verifying_key_material();
            if parsed.intent != valid_pkt.intent && pol.verify_and_apply(&parsed).is_ok() {
                failures.push(FuzzFailure {
                    target: "serialization".into(),
                    iteration: i,
                    detail: "mutated packet JSON modified intent and still verified!".into(),
                });
            } else {
                adversarial_rejections += 1;
            }
        } else {
            adversarial_rejections += 1;
        }
    }

    TargetFuzzReport {
        target: "serialization".into(),
        iterations: iters,
        valid_checks,
        adversarial_rejections,
        invariant_violations: failures.len(),
        failures,
    }
}

/// Fuzz target 3: PQC (`ML-DSA-65`, `Merkle-WOTS+`, `ML-KEM-768`) + `BIP-340` signature forgery resilience.
pub fn fuzz_signatures(seed: u64, iters: usize) -> TargetFuzzReport {
    let mut rng = SplitMix64::new(seed ^ 0x5165);
    let mut valid_checks = 0usize;
    let mut adversarial_rejections = 0usize;
    let mut failures = Vec::new();

    let mut signer = HybridVaultSigner::from_seeds(
        "FURLPAY-QSHIELD-AUTH-V1",
        0,
        "fuzz-sig-vault",
        [0x31; 32],
        [0x41; 32],
        3,
    );
    let base_policy = signer.verifying_key_material();
    let valid_pkt = signer
        .authorize_withdrawal("btc-p2wsh", "bc1qsigfuzz", 99_999)
        .unwrap();

    // ML-KEM-768 setup
    let (dk, ek) = generate_kem768_relay_keys();
    let valid_aad = b"FURLPAY-RELAY-V1";
    let valid_pt = serde_json::to_vec(&valid_pkt).unwrap();
    let valid_env = seal_for_private_relay(&ek, valid_aad, &valid_pt);

    // BIP-340 setup
    let bip_sk = [7u8; 32];
    let bip_pk = Bip340Schnorr::pubkey_from_secret(bip_sk).unwrap();
    let bip_msg = b"FURLPAY-FUZZ-BIP340";
    let bip_sig = Bip340Schnorr::sign(bip_sk, bip_msg, [0x55; 32]).unwrap();

    // Test at scaled count for heavy ops under unoptimized debug builds; full count in --release
    let bip_full_budget = if cfg!(debug_assertions) { 16 } else { iters };
    let hybrid_valid_budget = if cfg!(debug_assertions) { 4 } else { 16 };
    let mut valid_signer = HybridVaultSigner::from_seeds(
        "FURLPAY-QSHIELD-AUTH-V1",
        0,
        "fuzz-valid-vault",
        [0x71; 32],
        [0x81; 32],
        4,
    );
    let mut valid_policy = valid_signer.verifying_key_material();

    for i in 0..iters {
        // 0. Valid randomized input acceptance (ML-KEM-768, BIP-340, and Hybrid ML-DSA+WOTS+)
        if i % 5 == 0 {
            let pt_len = rng.next_usize(96) + 16;
            let aad_len = rng.next_usize(24) + 4;
            let pt = rng.next_bytes(pt_len);
            let aad = rng.next_bytes(aad_len);
            let env = seal_for_private_relay(&ek, &aad, &pt);
            match open_from_private_relay(&dk, &aad, &env) {
                Ok(opened) if opened == pt => valid_checks += 1,
                _ => failures.push(FuzzFailure {
                    target: "signatures".into(),
                    iteration: i,
                    detail: "valid randomized ML-KEM-768 seal/open rejected or corrupted".into(),
                }),
            }
        }
        if i < hybrid_valid_budget {
            let pkt_v = valid_signer
                .authorize_withdrawal("btc-p2mr", &format!("bc1zvalid{i}"), 50_000 + i as u64)
                .expect("valid hybrid packet within 16-leaf capacity");
            if valid_policy.verify_and_apply(&pkt_v).is_ok() {
                valid_checks += 1;
            } else {
                failures.push(FuzzFailure {
                    target: "signatures".into(),
                    iteration: i,
                    detail: "valid Hybrid ML-DSA-65+WOTS+ authorization rejected".into(),
                });
            }
        }
        if i < bip_full_budget.min(64) {
            let mut msg_v = rng.next_bytes(32);
            if msg_v.is_empty() {
                msg_v.push(0x42);
            }
            let aux = rng.next_bytes(32).try_into().unwrap();
            let sig_v = Bip340Schnorr::sign(bip_sk, &msg_v, aux).unwrap();
            if Bip340Schnorr::verify(&bip_pk, &msg_v, &sig_v) {
                valid_checks += 1;
            } else {
                failures.push(FuzzFailure {
                    target: "signatures".into(),
                    iteration: i,
                    detail: "valid randomized BIP-340 signature rejected".into(),
                });
            }
        }

        // 1. Corrupt BIP-340 signature or edge out-of-range field/order bytes
        let mut forged_bip = bip_sig;
        match i % 4 {
            0 => {
                let idx = rng.next_usize(64);
                forged_bip[idx] ^= ((rng.next_u64() as u8) & 0x7f).max(1);
            }
            1 => {
                forged_bip[..32].copy_from_slice(&SECP256K1_P.to_be_bytes());
            }
            2 => {
                forged_bip[32..].copy_from_slice(&SECP256K1_N.to_be_bytes());
            }
            _ => {
                let rnd = rng.next_bytes(64);
                forged_bip.copy_from_slice(&rnd);
            }
        }
        let is_fast_boundary = (i % 4 == 1) || (i % 4 == 2);
        if is_fast_boundary || i < bip_full_budget {
            if forged_bip != bip_sig && Bip340Schnorr::verify(&bip_pk, bip_msg, &forged_bip) {
                failures.push(FuzzFailure {
                    target: "signatures".into(),
                    iteration: i,
                    detail: "BIP-340 accepted forged/mutated signature!".into(),
                });
            } else {
                adversarial_rejections += 1;
            }
        }

        // 2. Corrupt ML-KEM-768 private relay envelope (KEM CT, payload, MAC, AAD)
        let mut forged_env = valid_env.clone();
        match i % 4 {
            0 => {
                let p = rng.next_usize(forged_env.kem_ciphertext.len());
                forged_env.kem_ciphertext[p] ^= (rng.next_u64() as u8) | 1;
            }
            1 => {
                let p = rng.next_usize(forged_env.encrypted_payload.len());
                forged_env.encrypted_payload[p] ^= (rng.next_u64() as u8) | 1;
            }
            2 => {
                let p = rng.next_usize(32);
                forged_env.mac_tag[p] ^= (rng.next_u64() as u8) | 1;
            }
            _ => {
                forged_env.kem_ciphertext.pop();
            }
        }
        if open_from_private_relay(&dk, valid_aad, &forged_env).is_ok() {
            failures.push(FuzzFailure {
                target: "signatures".into(),
                iteration: i,
                detail: "ML-KEM-768 envelope accepted corrupted ciphertext/tag!".into(),
            });
        } else {
            adversarial_rejections += 1;
        }

        // 3. Corrupt hybrid ML-DSA-65 + Merkle-WOTS+ (bounded subset to keep fuzz fast yet thorough)
        if i < (iters / 10).max(50) {
            let mut pol = base_policy.clone();
            let mut bad_pkt = valid_pkt.clone();
            match i % 5 {
                0 => {
                    let p = rng.next_usize(bad_pkt.mldsa65_sig.len());
                    bad_pkt.mldsa65_sig[p] ^= (rng.next_u64() as u8) | 1;
                }
                1 => {
                    let c = rng.next_usize(bad_pkt.wots_sig.sig_elements.len());
                    let b = rng.next_usize(32);
                    bad_pkt.wots_sig.sig_elements[c][b] ^= (rng.next_u64() as u8) | 1;
                }
                2 => {
                    let sib = rng.next_usize(bad_pkt.wots_sig.merkle_siblings.len());
                    let b = rng.next_usize(32);
                    bad_pkt.wots_sig.merkle_siblings[sib].0[b] ^= (rng.next_u64() as u8) | 1;
                }
                3 => bad_pkt.intent.amount_sat = bad_pkt.intent.amount_sat.wrapping_add(1),
                _ => bad_pkt.intent.seq_nonce = 0,
            }
            if pol.verify_and_apply(&bad_pkt).is_ok() {
                failures.push(FuzzFailure {
                    target: "signatures".into(),
                    iteration: i,
                    detail: "Hybrid ML-DSA-65+WOTS+ AND-combiner accepted tampered packet!".into(),
                });
            } else {
                adversarial_rejections += 1;
            }
        }
    }

    // Confirm untampered ML-DSA+WOTS+ and KEM and BIP-340 pass
    let mut ok_pol = base_policy;
    if ok_pol.verify_and_apply(&valid_pkt).is_ok()
        && open_from_private_relay(&dk, valid_aad, &valid_env).is_ok()
        && Bip340Schnorr::verify(&bip_pk, bip_msg, &bip_sig)
    {
        valid_checks += 3;
    } else {
        failures.push(FuzzFailure {
            target: "signatures".into(),
            iteration: iters,
            detail: "clean signature verification baseline failed".into(),
        });
    }

    TargetFuzzReport {
        target: "signatures".into(),
        iterations: iters,
        valid_checks,
        adversarial_rejections,
        invariant_violations: failures.len(),
        failures,
    }
}

/// Fuzz target 4: Bitcoin Script / PQSB parameter audit, UTXO cursor, and stack bounds.
pub fn fuzz_bitcoin_script(seed: u64, iters: usize) -> TargetFuzzReport {
    let mut rng = SplitMix64::new(seed ^ 0xB17C01);
    let mut valid_checks = 0usize;
    let mut adversarial_rejections = 0usize;
    let mut failures = Vec::new();

    for i in 0..iters {
        let height = (rng.next_u64() % 24) as u32;
        let cap = 1u64.checked_shl(height).unwrap_or(u64::MAX);
        let withdrawals = (rng.next_u64() % 2000).saturating_add(1);
        let sunset = if i % 5 == 0 { Some(978_653) } else { None };
        let fork_pool = (rng.next_u64() % 3) == 0;
        let max_hits = (rng.next_u64() % 4) == 0;

        let audit = audit_pqsb_profile(height, withdrawals, sunset, fork_pool, max_hits);
        let should_be_unsafe =
            cap < withdrawals || sunset == Some(978_653) || fork_pool || max_hits;
        if audit.safe == should_be_unsafe {
            failures.push(FuzzFailure {
                target: "bitcoin_script".into(),
                iteration: i,
                detail: format!(
                    "audit_pqsb_profile mismatch for h={height}, w={withdrawals}, sunset={sunset:?}"
                ),
            });
        } else if audit.safe {
            valid_checks += 1;
        } else {
            adversarial_rejections += 1;
        }

        // Check ResumeScanCursor non-monotonic block height rejection + dedup
        let mut cursor = ResumeScanCursor::default();
        let h1 = (rng.next_u64() % 900_000) + 1;
        let h2 = h1 - (rng.next_u64() % h1.min(100)); // <= h1!
        let _ = cursor.ingest_block(h1, &["txa", "txa", "txb"]);
        if cursor.ordered.len() != 2 {
            failures.push(FuzzFailure {
                target: "bitcoin_script".into(),
                iteration: i,
                detail: "ResumeScanCursor duplicate txid guard failed".into(),
            });
        }
        if cursor.ingest_block(h2, &["txc"]).is_ok() {
            failures.push(FuzzFailure {
                target: "bitcoin_script".into(),
                iteration: i,
                detail: "ResumeScanCursor accepted non-monotonic height rollback".into(),
            });
        } else {
            adversarial_rejections += 1;
        }

        // Check SegWit combinatorics non-panicking boundary validation across tight & safe envelopes
        let n_comms = (rng.next_usize(120) + 1) as u32;
        let h_pos = (rng.next_usize(16) + 1) as u32;
        let c_pins = (rng.next_usize(h_pos as usize + 4)) as u32;
        let expect_valid =
            c_pins <= h_pos && n_comms > h_pos + c_pins && (n_comms + 2) > 3 * c_pins;
        match try_pqsb_segwit_ways_log2(n_comms, h_pos, c_pins) {
            Some(log2_w) => {
                if !expect_valid || !log2_w.is_finite() || log2_w < 0.0 {
                    failures.push(FuzzFailure {
                        target: "bitcoin_script".into(),
                        iteration: i,
                        detail: format!(
                            "unexpected Some({log2_w}) for n={n_comms}, h={h_pos}, c={c_pins}"
                        ),
                    });
                } else {
                    valid_checks += 1;
                }
            }
            None => {
                if expect_valid {
                    failures.push(FuzzFailure {
                        target: "bitcoin_script".into(),
                        iteration: i,
                        detail: format!(
                            "unexpected None for valid n={n_comms}, h={h_pos}, c={c_pins}"
                        ),
                    });
                } else {
                    adversarial_rejections += 1;
                }
            }
        }
    }

    TargetFuzzReport {
        target: "bitcoin_script".into(),
        iterations: iters,
        valid_checks,
        adversarial_rejections,
        invariant_violations: failures.len(),
        failures,
    }
}

/// Fuzz target 5: ZK proof forgery mutations across KoalaBear field, TraceRow AIR, Merkle & recursion.
pub fn fuzz_zk_verifier(seed: u64, iters: usize) -> TargetFuzzReport {
    let mut rng = SplitMix64::new(seed ^ 0x2F9999);
    let mut valid_checks = 0usize;
    let mut adversarial_rejections = 0usize;
    let mut failures = Vec::new();

    let circ = build_cuccaro_adder(8);
    let clean_att = prove_adder_attestation(&circ, 8, 8, 64, 64).unwrap();
    let clean_batch =
        fold_attestations_recursive(vec![clean_att.clone(), clean_att.clone()], 64, 64).unwrap();

    // Multi-width valid ZK corpus across distinct circuit sizes (2, 4, 6, 8, 12 bits)
    let valid_corpus: Vec<(TransparentAttestation, RecursiveBatchProof)> = [2u16, 4, 6, 8, 12]
        .iter()
        .map(|&w| {
            let c = build_cuccaro_adder(w);
            let a = prove_adder_attestation(&c, 4, 4, 64, 64).unwrap();
            let b = fold_attestations_recursive(vec![a.clone(), a.clone()], 64, 64).unwrap();
            (a, b)
        })
        .collect();

    for i in 0..iters {
        // 0. Valid KoalaBear field ops & valid multi-width ZK attestations/recursive batches
        let kb_a = KoalaBear::checked((rng.next_u64() as u32) % KOALABEAR_P).unwrap();
        let kb_b = KoalaBear::checked((rng.next_u64() as u32) % KOALABEAR_P).unwrap();
        if kb_a.add(kb_b).is_canonical() && kb_a.mul(kb_b).is_canonical() {
            valid_checks += 1;
        }
        let (ref v_att, ref v_batch) = valid_corpus[i % valid_corpus.len()];
        if verify_attestation(v_att, 64, 64).is_ok()
            && verify_recursive_batch(v_batch, 64, 64).is_ok()
        {
            valid_checks += 1;
        } else {
            failures.push(FuzzFailure {
                target: "zk_verifier".into(),
                iteration: i,
                detail: "valid multi-width ZK attestation or batch rejected".into(),
            });
        }

        // 1. KoalaBear canonical field boundary fuzzing (KOALABEAR_P wraparound)
        let candidate = match i % 5 {
            0 => KOALABEAR_P,
            1 => KOALABEAR_P.wrapping_add(1),
            2 => u32::MAX,
            3 => rng.next_u64() as u32 | KOALABEAR_P,
            _ => rng.next_u64() as u32 % KOALABEAR_P,
        };
        if (candidate >= KOALABEAR_P && KoalaBear::checked(candidate).is_some())
            || (candidate < KOALABEAR_P && KoalaBear::checked(candidate).is_none())
        {
            failures.push(FuzzFailure {
                target: "zk_verifier".into(),
                iteration: i,
                detail: format!("KoalaBear canonical boundary failure on {candidate}"),
            });
        }

        // 2. TransparentAttestation structural / trace / witness / Merkle mutations
        let mut att = clean_att.clone();
        match i % 10 {
            0 => att.gate_stats.toffoli_count = 0, // ToB 0-Toffoli cheat
            1 => att.gate_stats.toffoli_count = 1, // insufficient non-linearity for 8-bit adder
            2 => att.gate_stats.t_count = att.gate_stats.t_count.wrapping_add(1),
            3 => att.query_openings[0].0.post_t = (rng.next_u64() % 254 + 2) as u8, // non-boolean!
            4 => att.query_openings[0].0.pre_a ^= 1,
            5 => {
                att.query_openings[0].0.gate = GateOp::X {
                    target: att.num_wires,
                }
            } // OOB wire
            6 => att.query_openings[0].0.gate = GateOp::Cnot { ctrl: 0, target: 0 }, // aliasing
            7 => {
                let b = rng.next_usize(32);
                att.trace_merkle_root[b] ^= (rng.next_u64() as u8) | 1;
            }
            8 => {
                let s = rng.next_usize(att.query_openings[0].1.siblings.len());
                let b = rng.next_usize(32);
                att.query_openings[0].1.siblings[s].0[b] ^= (rng.next_u64() as u8) | 1;
            }
            _ => {
                att.query_openings.push(att.query_openings[0].clone()); // duplicate step opening
            }
        }
        if verify_attestation(&att, 64, 64).is_ok() {
            failures.push(FuzzFailure {
                target: "zk_verifier".into(),
                iteration: i,
                detail: format!(
                    "verify_attestation accepted forged mutation class {}",
                    i % 10
                ),
            });
        } else {
            adversarial_rejections += 1;
        }

        // 3. RecursiveBatchProof cheat mutations
        if i % 4 == 0 {
            let mut batch = clean_batch.clone();
            match (i / 4) % 5 {
                0 => batch.total_toffoli_count = batch.total_toffoli_count.saturating_sub(1),
                1 => batch.total_t_count = batch.total_t_count.wrapping_add(4),
                2 => batch.leaf_count += 1,
                3 => batch.max_qubits = 2,
                _ => batch.aggregated_root[0] ^= 0xff,
            }
            if verify_recursive_batch(&batch, 64, 64).is_ok() {
                failures.push(FuzzFailure {
                    target: "zk_verifier".into(),
                    iteration: i,
                    detail: "verify_recursive_batch accepted conservation cheat".into(),
                });
            } else {
                adversarial_rejections += 1;
            }
        }

        // 4. Malformed ReversibleCircuit static audits (aliased, OOB, empty, 0-Toffoli)
        let forged_circ = ReversibleCircuit {
            name: "fuzz_bad_circ".into(),
            num_wires: 8,
            width_bits: 4,
            ancilla_wires: vec![],
            gates: vec![match i % 3 {
                0 => GateOp::Cnot { ctrl: 1, target: 1 },
                1 => GateOp::Toffoli {
                    ctrl_a: 0,
                    ctrl_b: 1,
                    target: 99,
                },
                _ => GateOp::X { target: 0 }, // 0 Toffolis
            }],
        };
        if forged_circ.audit_structure().is_ok() {
            failures.push(FuzzFailure {
                target: "zk_verifier".into(),
                iteration: i,
                detail: "audit_structure accepted malformed circuit".into(),
            });
        } else {
            adversarial_rejections += 1;
        }
    }

    if verify_attestation(&clean_att, 64, 64).is_ok()
        && verify_recursive_batch(&clean_batch, 64, 64).is_ok()
    {
        valid_checks += 2;
    }

    TargetFuzzReport {
        target: "zk_verifier".into(),
        iterations: iters,
        valid_checks,
        adversarial_rejections,
        invariant_violations: failures.len(),
        failures,
    }
}

pub fn run_all_fuzz_targets(seed: u64, iters_per_target: usize) -> FuzzSuiteReport {
    let targets = vec![
        fuzz_withdrawal_intent(seed, iters_per_target),
        fuzz_serialization(seed, iters_per_target),
        fuzz_signatures(seed, iters_per_target),
        fuzz_bitcoin_script(seed, iters_per_target),
        fuzz_zk_verifier(seed, iters_per_target),
    ];
    let total_iterations = targets.iter().map(|t| t.iterations).sum();
    let total_invariant_violations: usize = targets.iter().map(|t| t.invariant_violations).sum();
    let all_passed = total_invariant_violations == 0;
    FuzzSuiteReport {
        seed,
        iterations_per_target: iters_per_target,
        total_iterations,
        total_invariant_violations,
        all_passed,
        targets,
    }
}

pub fn canonical_intent_digest_from_fields(
    domain_tag: &str,
    chain_id: u64,
    vault_id: &str,
    seq_nonce: u64,
    ots_index: u64,
    rail_id: &str,
    recipient: &str,
    amount_sat: u64,
) -> (String, String) {
    let intent = WithdrawalIntent {
        domain_tag: domain_tag.to_string(),
        chain_id,
        vault_id: vault_id.to_string(),
        seq_nonce,
        ots_index,
        rail_id: rail_id.to_string(),
        recipient: recipient.to_string(),
        amount_sat,
    };
    let mut h = Sha256::new();
    h.update(b"QSHIELD-INTENT-V1");
    let raw = intent.canonical_bytes();
    h.update(&raw);
    let dig: [u8; 32] = h.finalize().into();
    (hex_encode(&raw), hex_encode(&dig))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_fuzz_suite_passes_all_5_targets() {
        let report = run_all_fuzz_targets(0x2026_1206_u64, 250);
        assert!(report.all_passed, "failures: {:?}", report.targets);
        assert_eq!(report.total_invariant_violations, 0);
        assert_eq!(report.targets.len(), 5);
    }
}
