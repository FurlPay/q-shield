// LibFuzzer target entrypoint: withdrawal_intent (cargo-fuzz compatible)
// Executed offline by `qshield-fuzz::fuzz_withdrawal_intent` for reproducible PR gating.
#![no_main]

use qshield_auth::WithdrawalIntent;

pub fn fuzz_withdrawal_intent_input(data: &[u8]) {
    if let Ok(intent) = serde_json::from_slice::<WithdrawalIntent>(data) {
        let _ = intent.canonical_bytes();
        let _ = intent.digest();
    }
}
