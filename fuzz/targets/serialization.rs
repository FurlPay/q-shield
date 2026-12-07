// LibFuzzer target entrypoint: serialization (cargo-fuzz compatible)
#![no_main]

use qshield_auth::{HybridAuthorizationPacket, SealedSettlementEnvelope, WithdrawalIntent};
use qshield_zk::{RecursiveBatchProof, TransparentAttestation};

pub fn fuzz_serialization_input(data: &[u8]) {
    let _ = serde_json::from_slice::<WithdrawalIntent>(data);
    let _ = serde_json::from_slice::<HybridAuthorizationPacket>(data);
    let _ = serde_json::from_slice::<SealedSettlementEnvelope>(data);
    let _ = serde_json::from_slice::<TransparentAttestation>(data);
    let _ = serde_json::from_slice::<RecursiveBatchProof>(data);
}
