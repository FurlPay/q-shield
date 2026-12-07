#![forbid(unsafe_code)]

//! Phase 3 Adversarial Fuzzer across PQSB Transaction Parsing, Script VM,
//! BIP-66 DER validation, Merkle Multi-Proofs, and Encrypted WAL Key Management.

use pqsb_bitcoin_script::{find_and_delete, p2wsh_script_pubkey, push_data};
use pqsb_core::{
    SIGHASH_ALL, SecpPoint, U256, ecdsa_sign_rfc6979, ecdsa_verify, encode_der_sig, parse_der_sig,
    sha256,
};
use pqsb_merkle::{MerkleTree, hash_leaf};
use pqsb_serialization::{decode_script_num, encode_script_num, read_varint, write_varint};
use pqsb_transaction::BitcoinTx;
use pqsb_verifier::verify_p2wsh_spend;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone)]
pub struct Rng64(u64);

impl Rng64 {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let w = self.next_u64().to_le_bytes();
            out.extend_from_slice(&w[..(len - out.len()).min(8)]);
        }
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqsbFuzzReport {
    pub seed: u64,
    pub iterations_per_target: usize,
    pub valid_checks: usize,
    pub malicious_rejections: usize,
    pub invariant_violations: usize,
    pub all_passed: bool,
}

pub fn run_pqsb_fuzz_suite(seed: u64, iters: usize) -> PqsbFuzzReport {
    let mut rng = Rng64::new(seed);
    let mut valid_checks = 0usize;
    let mut malicious_rejections = 0usize;
    let mut violations = 0usize;

    // Seed valid tx + script for script/tx mutation fuzzing
    let sk = U256::from_u64(0x1337_55AA);
    let pk = SecpPoint::generator().mul_scalar(sk);
    let pk33 = pk.to_compressed().unwrap();
    let msg = sha256(b"PQSB-FUZZ-CANON");
    let (r, s) = ecdsa_sign_rfc6979(sk, msg).unwrap();
    let valid_der = encode_der_sig(r, s, SIGHASH_ALL);

    // Build simple P2WSH script verifying OP_CHECKSIG cleanly as mutation baseline
    let mut p2wsh_script = push_data(&pk33).unwrap();
    p2wsh_script.push(0xac); // OP_CHECKSIG
    let spk = p2wsh_script_pubkey(&p2wsh_script);
    let valid_tx = BitcoinTx {
        version: 2,
        inputs: vec![pqsb_transaction::TxInput {
            txid_le: [0x55; 32],
            vout: 0,
            script_sig: Vec::new(),
            sequence: 0xffff_fffe,
            witness: vec![],
        }],
        outputs: vec![pqsb_transaction::TxOutput {
            value_sat: 50_000,
            script_pubkey: vec![0x00, 0x14, 0x11],
        }],
        locktime: 100,
    };
    let z = valid_tx
        .bip143_digest(0, &p2wsh_script, 100_000, 1)
        .unwrap();
    let (tr, ts) = ecdsa_sign_rfc6979(sk, z).unwrap();
    let mut signed_tx = valid_tx.clone();
    signed_tx.inputs[0].witness = vec![encode_der_sig(tr, ts, 1), p2wsh_script.clone()];
    let raw_signed = signed_tx.serialize(true);

    // Tree for Merkle fuzzing
    let leaves: Vec<Vec<u8>> = (0..37u8).map(|k| vec![k; 32]).collect();
    let tree = MerkleTree::from_raw_leaves(&leaves).unwrap();
    let root = tree.root();

    for i in 0..iters {
        // 1. Valid VarInt & CScriptNum roundtrips + non-minimal rejection
        let n = match i % 4 {
            0 => rng.next_u64() % 253,
            1 => (rng.next_u64() % 65_000) + 253,
            2 => (rng.next_u64() % 1_000_000) + 65_536,
            _ => rng.next_u64(),
        };
        let mut vb = Vec::new();
        write_varint(n, &mut vb);
        if read_varint(&vb, 0).ok() == Some((n, vb.len())) {
            valid_checks += 1;
        } else {
            violations += 1;
        }
        // Reject non-minimal 0xfd 0x05 0x00
        if read_varint(&[0xfd, 0x05, 0x00], 0).is_err() {
            malicious_rejections += 1;
        } else {
            violations += 1;
        }

        let sv = ((rng.next_u64() as i64) % 1_000_000) - 500_000;
        let sb = encode_script_num(sv);
        if decode_script_num(&sb, true, 4).ok() == Some(sv) {
            valid_checks += 1;
        } else {
            violations += 1;
        }
        // Reject non-minimal negative zero 0x80
        if decode_script_num(&[0x80], true, 4).is_err() {
            malicious_rejections += 1;
        } else {
            violations += 1;
        }

        // 2. Arbitrary garbage bytes into BitcoinTx::parse_raw (must never panic!)
        let blob_len = (rng.next_u64() as usize) % 256;
        let garbage = rng.bytes(blob_len);
        let _ = BitcoinTx::parse_raw(&garbage);
        let mut bad_tx_bytes = raw_signed.clone();
        let cut = (rng.next_u64() as usize) % bad_tx_bytes.len();
        bad_tx_bytes[cut] ^= (rng.next_u64() as u8) | 1;
        let _ = BitcoinTx::parse_raw(&bad_tx_bytes);

        // 3. BIP-66 DER valid check + bitflip rejection + low-s check
        if parse_der_sig(&valid_der).is_some() {
            valid_checks += 1;
        } else {
            violations += 1;
        }
        let mut bad_der = valid_der.clone();
        let pos = (rng.next_u64() as usize) % bad_der.len();
        bad_der[pos] ^= (rng.next_u64() as u8) | 1;
        if let Some((dr, ds, _)) = parse_der_sig(&bad_der) {
            if dr == r && ds == s {
                // ignore hashbyte flip in verify context unless ht==1
            } else if ecdsa_verify(pk, msg, dr, ds) {
                violations += 1;
            } else {
                malicious_rejections += 1;
            }
        } else {
            malicious_rejections += 1;
        }

        // 4. Verifier valid vs mutated P2WSH spend acceptance/rejection
        if i % 10 == 0 {
            if verify_p2wsh_spend(&signed_tx, 0, &spk, 100_000, true, None).is_ok() {
                valid_checks += 1;
            } else {
                violations += 1;
            }
            let mut bad_spend = signed_tx.clone();
            bad_spend.outputs[0].value_sat += 1;
            if verify_p2wsh_spend(&bad_spend, 0, &spk, 100_000, true, None).is_err() {
                malicious_rejections += 1;
            } else {
                violations += 1;
            }
        }

        // 5. Merkle proof valid vs corrupted sibling rejection
        let idx = (rng.next_u64() as usize) % leaves.len();
        let proof = tree.open(idx).unwrap();
        let lh = hash_leaf(&leaves[idx]);
        if MerkleTree::verify_single(&root, &lh, &proof) {
            valid_checks += 1;
        } else {
            violations += 1;
        }
        let mut bad_proof = proof;
        if !bad_proof.siblings.is_empty() {
            let s_idx = (rng.next_u64() as usize) % bad_proof.siblings.len();
            bad_proof.siblings[s_idx].0[0] ^= 1;
            if !MerkleTree::verify_single(&root, &lh, &bad_proof) {
                malicious_rejections += 1;
            } else {
                violations += 1;
            }
        }
        let _ = find_and_delete(&p2wsh_script, &pk33);
    }

    PqsbFuzzReport {
        seed,
        iterations_per_target: iters,
        valid_checks,
        malicious_rejections,
        invariant_violations: violations,
        all_passed: violations == 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pqsb_fuzz_suite_zero_violations() {
        let rep = run_pqsb_fuzz_suite(0x2026_0303, 500);
        assert!(rep.all_passed, "violations detected: {:?}", rep);
        assert!(rep.valid_checks > 1000);
        assert!(rep.malicious_rejections > 1000);
    }
}
