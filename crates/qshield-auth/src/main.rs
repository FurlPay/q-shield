#![forbid(unsafe_code)]

//! Pure-Rust FurlPay Q-SHIELD benchmark runner (FIPS 204 ML-DSA, FIPS 203 ML-KEM,
//! Stateful SHA-256 Merkle-WOTS+, and pairing-free KoalaBear/SHA-256 Q-SHIELD-ZK).

use ml_dsa::{Keypair, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, SigningKey, VerifyingKey};
use ml_kem::{Decapsulate, Encapsulate, Kem, MlKem512, MlKem768, MlKem1024};
use qshield_auth::{
    HybridVaultSigner, generate_kem768_relay_keys, open_from_private_relay, seal_for_private_relay,
};
use qshield_zk::{build_cuccaro_adder, prove_adder_attestation, verify_attestation};
use std::time::Instant;

fn bench_mldsa<P: MlDsaParams>(name: &str, rounds: usize) {
    let seed = ml_dsa::Seed::from([0x42u8; 32]);
    let msg = b"FURLPAY-QSHIELD-AUTH-V1|btc|vault-01|seq=42|amount=125000000";

    let t0 = Instant::now();
    let mut sk = SigningKey::<P>::from_seed(&seed);
    for i in 0..rounds {
        let mut s = [0x42u8; 32];
        s[0] = (i & 0xff) as u8;
        sk = SigningKey::<P>::from_seed(&ml_dsa::Seed::from(s));
    }
    let keygen_us = t0.elapsed().as_secs_f64() * 1e6 / rounds as f64;

    let vk_bytes = sk.verifying_key().encode();
    let vk = VerifyingKey::<P>::decode(&vk_bytes);

    let t1 = Instant::now();
    let mut sig_opt = None;
    for _ in 0..rounds {
        let sig = sk
            .expanded_key()
            .sign_deterministic(msg, b"QSHIELD")
            .unwrap();
        sig_opt = Some(sig);
    }
    let sign_us = t1.elapsed().as_secs_f64() * 1e6 / rounds as f64;
    let sig = sig_opt.unwrap();
    let sig_len = sig.encode().len();

    let t2 = Instant::now();
    for _ in 0..rounds {
        assert!(vk.verify_with_context(msg, b"QSHIELD", &sig));
    }
    let verify_us = t2.elapsed().as_secs_f64() * 1e6 / rounds as f64;

    println!(
        "| {name:<24} | {:>7} B | {:>7} B | {:>9.1} us | {:>9.1} us | {:>9.1} us |",
        vk_bytes.len(),
        sig_len,
        keygen_us,
        sign_us,
        verify_us
    );
}

macro_rules! bench_mlkem_type {
    ($kem_ty:ty, $name:expr, $rounds:expr) => {{
        let t0 = Instant::now();
        let (mut dk, mut ek) = <$kem_ty as Kem>::generate_keypair();
        for _ in 1..$rounds {
            (dk, ek) = <$kem_ty as Kem>::generate_keypair();
        }
        let keygen_us = t0.elapsed().as_secs_f64() * 1e6 / $rounds as f64;

        let mut ct_opt = None;
        let mut ss_expected = None;
        let t1 = Instant::now();
        for _ in 0..$rounds {
            let (ct, ss) = ek.encapsulate();
            ct_opt = Some(ct);
            ss_expected = Some(ss);
        }
        let encap_us = t1.elapsed().as_secs_f64() * 1e6 / $rounds as f64;
        let ct = ct_opt.unwrap();
        let ss_exp = ss_expected.unwrap();

        let t2 = Instant::now();
        for _ in 0..$rounds {
            let ss = dk.decapsulate(&ct);
            assert_eq!(ss, ss_exp);
        }
        let decap_us = t2.elapsed().as_secs_f64() * 1e6 / $rounds as f64;

        println!(
            "| {:<24} | ct={:>5} B | {:>9.1} us | {:>9.1} us | {:>9.1} us |",
            $name,
            ct.len(),
            keygen_us,
            encap_us,
            decap_us
        );
    }};
}

fn main() {
    println!("FurlPay Q-SHIELD Pure-Rust Benchmark (#![forbid(unsafe_code)])\n");
    println!("### RustCrypto Signatures & Hybrid Engine");
    println!(
        "| Scheme                   |    PubKey |       Sig |       Keygen |         Sign |       Verify |"
    );
    println!("|---|---:|---:|---:|---:|---:|");
    bench_mldsa::<MlDsa44>("Rust ML-DSA-44", 100);
    bench_mldsa::<MlDsa65>("Rust ML-DSA-65", 100);
    bench_mldsa::<MlDsa87>("Rust ML-DSA-87", 100);

    // Hybrid ML-DSA-65 + Merkle-WOTS+ (H=4 / 16 OTS leaves)
    let t_h0 = Instant::now();
    let mut signer = HybridVaultSigner::from_seeds("QSHIELD", 0, "vault-01", [1; 32], [2; 32], 4);
    let mut policy = signer.verifying_key_material();
    let hybrid_kg_us = t_h0.elapsed().as_secs_f64() * 1e6;

    let t_h1 = Instant::now();
    let mut pkts = Vec::new();
    for i in 0..8 {
        pkts.push(
            signer
                .authorize_withdrawal("btc-p2wsh", "bc1qrecipient", 1_000_000 + i)
                .unwrap(),
        );
    }
    let hybrid_sign_us = t_h1.elapsed().as_secs_f64() * 1e6 / 8.0;

    let t_h2 = Instant::now();
    for p in &pkts {
        policy.verify_and_apply(p).unwrap();
    }
    let hybrid_ver_us = t_h2.elapsed().as_secs_f64() * 1e6 / 8.0;
    let wots_sig_bytes =
        pkts[0].wots_sig.sig_elements.len() * 32 + pkts[0].wots_sig.merkle_siblings.len() * 32;
    let total_sig_bytes = pkts[0].mldsa65_sig.len() + wots_sig_bytes;
    println!(
        "| {:<24} | {:>7} B | {:>7} B | {:>9.1} us | {:>9.1} us | {:>9.1} us |",
        "ML-DSA-65+Merkle-WOTS+",
        policy.mldsa65_vk.len() + 32,
        total_sig_bytes,
        hybrid_kg_us,
        hybrid_sign_us,
        hybrid_ver_us
    );

    println!("\n### RustCrypto ML-KEM (FIPS 203)");
    println!(
        "| KEM                      | Ciphertext |       Keygen |        Encap |        Decap |"
    );
    println!("|---|---:|---:|---:|---:|");
    bench_mlkem_type!(MlKem512, "Rust ML-KEM-512", 200);
    bench_mlkem_type!(MlKem768, "Rust ML-KEM-768", 200);
    bench_mlkem_type!(MlKem1024, "Rust ML-KEM-1024", 200);

    // Encrypted relay seal roundtrip
    let (dk, ek) = generate_kem768_relay_keys();
    let payload = serde_json::to_vec(&pkts[0]).unwrap();
    let t_r = Instant::now();
    for _ in 0..100 {
        let env = seal_for_private_relay(&ek, b"RELAY", &payload);
        let _ = open_from_private_relay(&dk, b"RELAY", &env).unwrap();
    }
    let relay_us = t_r.elapsed().as_secs_f64() * 1e6 / 100.0;
    println!(
        "\nML-KEM-768 Sealed Hybrid Auth Relay (encap+AES-SHA256-CTR+MAC+decap+open): {:.1} us",
        relay_us
    );

    // Q-SHIELD-ZK Reversible 64-bit Cuccaro Adder KoalaBear AIR + SHA-256 Merkle Proof
    let circ = build_cuccaro_adder(64);
    let tz0 = Instant::now();
    let att = prove_adder_attestation(&circ, 32, 32, 200, 200).unwrap();
    let prove_ms = tz0.elapsed().as_secs_f64() * 1e3;

    let tz1 = Instant::now();
    for _ in 0..100 {
        verify_attestation(&att, 200, 200).unwrap();
    }
    let ver_us = tz1.elapsed().as_secs_f64() * 1e6 / 100.0;
    let att_json_bytes = serde_json::to_vec(&att).unwrap().len();
    println!(
        "\n### Q-SHIELD-ZK KoalaBear/SHA-256 Attestation (64-bit Reversible Cuccaro, 129 wires, {} Toffolis, 32 trials, 32 Merkle openings)",
        att.gate_stats.toffoli_count
    );
    println!(
        "- Prove time: {:.2} ms | Verify time: {:.1} us | Proof size: {} B | Zero BN254 / Zero unsafe code",
        prove_ms, ver_us, att_json_bytes
    );
}
