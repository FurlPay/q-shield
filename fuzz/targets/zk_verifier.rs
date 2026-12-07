// LibFuzzer target entrypoint: zk_verifier (cargo-fuzz compatible)
#![no_main]

use qshield_zk::{verify_attestation, verify_recursive_batch, RecursiveBatchProof, TransparentAttestation};

pub fn fuzz_zk_verifier_input(data: &[u8]) {
    if let Ok(att) = serde_json::from_slice::<TransparentAttestation>(data) {
        let _ = verify_attestation(&att, 64, 128);
    }
    if let Ok(batch) = serde_json::from_slice::<RecursiveBatchProof>(data) {
        let _ = verify_recursive_batch(&batch, 64, 128);
    }
}
