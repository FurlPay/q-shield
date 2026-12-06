// LibFuzzer target entrypoint: signatures (cargo-fuzz compatible)
#![no_main]

use qshield_zk::Bip340Schnorr;

pub fn fuzz_signatures_input(data: &[u8]) {
    if data.len() >= 96 {
        let mut pk = [0u8; 32];
        let mut sig = [0u8; 64];
        pk.copy_from_slice(&data[..32]);
        sig.copy_from_slice(&data[32..96]);
        let _ = Bip340Schnorr::verify(&pk, &data[96..], &sig);
    }
}
