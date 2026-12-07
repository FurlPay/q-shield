//! Security-relevant behaviour of the Falcon implementations QShield measures.
//!
//! These are tests, not claims. Anything not exercised here stays NOT_ASSESSED
//! in the scorecard.

use falcon_rust::{falcon512, falcon1024};

const MSG: &[u8] = b"qshield-selftest";

fn seed(i: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    s[0] = i;
    s[31] = i.wrapping_mul(7);
    s
}

#[test]
fn falcon512_roundtrip_and_negatives() {
    let (sk, pk) = falcon512::keygen(seed(1));
    let sig = falcon512::sign(MSG, &sk);
    assert!(falcon512::verify(MSG, &sig, &pk));
    // modified message
    assert!(!falcon512::verify(b"qshield-selftesT", &sig, &pk));
    // wrong public key
    let (_, other) = falcon512::keygen(seed(2));
    assert!(!falcon512::verify(MSG, &sig, &other));
    // truncated signature must not verify
    let raw = sig.to_bytes();
    if let Ok(trunc) = falcon512::Signature::from_bytes(&raw[..raw.len() - 1]) {
        assert!(
            !falcon512::verify(MSG, &trunc, &pk),
            "truncated sig verified"
        );
    }
}

#[test]
fn falcon1024_roundtrip_and_negatives() {
    let (sk, pk) = falcon1024::keygen(seed(3));
    let sig = falcon1024::sign(MSG, &sk);
    assert!(falcon1024::verify(MSG, &sig, &pk));
    assert!(!falcon1024::verify(b"qshield-selftest2", &sig, &pk));
    let (_, other) = falcon1024::keygen(seed(4));
    assert!(!falcon1024::verify(MSG, &sig, &other));
}

#[test]
fn key_serialization_roundtrips() {
    let (sk, pk) = falcon512::keygen(seed(5));
    let pk2 = falcon512::PublicKey::from_bytes(&pk.to_bytes()).expect("pk must reload");
    let sk2 = falcon512::SecretKey::from_bytes(&sk.to_bytes()).expect("sk must reload");
    let sig = falcon512::sign(MSG, &sk2);
    assert!(falcon512::verify(MSG, &sig, &pk2));
}

#[test]
fn documented_sig_bytelen_is_the_actual_maximum() {
    // falcon-rust declares sig_bytelen 666 (n=512) and 1280 (n=1024).
    // This measures whether real signatures respect that bound.
    for i in 0..12u8 {
        let (sk, _) = falcon512::keygen(seed(i));
        assert!(
            falcon512::sign(MSG, &sk).to_bytes().len() <= 666,
            "Falcon-512 signature exceeded documented 666 B"
        );
        let (sk, _) = falcon1024::keygen(seed(i));
        assert!(
            falcon1024::sign(MSG, &sk).to_bytes().len() <= 1280,
            "Falcon-1024 signature exceeded documented 1280 B"
        );
    }
}

#[test]
fn malleability_negative_pair_is_measured_not_assumed() {
    // Falcon permits non-minimal signatures: adding trailing zero bits keeps
    // verification valid. If that holds here, QShield must report it as a
    // documented property, not silently ignore it.
    let (sk, pk) = falcon512::keygen(seed(9));
    let sig = falcon512::sign(MSG, &sk);
    let raw = sig.to_bytes();
    let mut tampered = raw.clone();
    tampered[raw.len() - 1] ^= 0xFF;
    match falcon512::Signature::from_bytes(&tampered) {
        Ok(s2) => {
            let accepted = falcon512::verify(MSG, &s2, &pk);
            assert!(!accepted, "bit-flipped signature verified: forgery");
        }
        Err(_) => { /* rejected at parse time, also acceptable */ }
    }
}
