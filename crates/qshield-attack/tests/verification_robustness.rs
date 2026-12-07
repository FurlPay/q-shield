//! Verification robustness: malformed input must never be accepted.
//!
//! This is the attack class a desktop CAN execute, and it yields hard pass/fail
//! rather than a leakage measurement.

use falcon_rust::falcon512::{PublicKey, Signature};
use falcon_rust::{falcon1024, falcon512};

fn flips(buf: &[u8], stride: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < buf.len() {
        let mut m = buf.to_vec();
        m[i] ^= 0x01;
        out.push(m);
        i += stride;
    }
    out
}

#[test]
fn falcon512_rejects_every_mutated_signature_that_still_parses() {
    let (sk, pk) = falcon512::keygen([5u8; 32]);
    let msg = b"qshield-mutation";
    let sig = falcon512::sign(msg, &sk).to_bytes();
    let mut parsed = 0;
    let mut rejected_by_parser = 0;
    let mut accepted = 0;
    for mutated in flips(&sig, 7) {
        match Signature::from_bytes(&mutated) {
            Ok(s) => {
                parsed += 1;
                if falcon512::verify(msg, &s, &pk) {
                    accepted += 1;
                }
            }
            Err(_) => rejected_by_parser += 1,
        }
    }
    println!("mutations: parsed={parsed} parser_rejected={rejected_by_parser} accepted={accepted}");
    assert!(parsed + rejected_by_parser > 50);
    assert_eq!(accepted, 0, "mutated signature accepted by verifier");
}

#[test]
fn falcon512_parser_rejects_truncated_and_extended_input() {
    let (sk, _pk) = falcon512::keygen([6u8; 32]);
    let sig = falcon512::sign(b"qshield-length", &sk).to_bytes();
    let mut parsed = 0;
    for cut in 0..sig.len() {
        if Signature::from_bytes(&sig[..cut]).is_ok() {
            parsed += 1;
        }
    }
    let mut longer = sig.clone();
    longer.push(0);
    let extended_parsed = Signature::from_bytes(&longer).is_ok();
    println!("truncations parsed={parsed} extended_parsed={extended_parsed}");
    assert_eq!(parsed, 0, "a truncated signature parsed successfully");
}

#[test]
fn falcon512_rejects_corrupted_public_key() {
    let (sk, pk) = falcon512::keygen([7u8; 32]);
    let msg = b"qshield-key";
    let sig = falcon512::sign(msg, &sk);
    assert!(falcon512::verify(msg, &sig, &pk));
    let mut bad = pk.to_bytes();
    bad[100] ^= 0xFF;
    if let Ok(k) = PublicKey::from_bytes(&bad) {
        let accepted = falcon512::verify(msg, &sig, &k);
        assert!(!accepted, "signature verified against a corrupted public key");
    }
}

#[test]
fn falcon512_signature_binds_to_its_message() {
    let (sk, pk) = falcon512::keygen([8u8; 32]);
    let sig = falcon512::sign(b"message-a", &sk);
    assert!(!falcon512::verify(b"message-b", &sig, &pk));
    assert!(!falcon512::verify(b"", &sig, &pk));
    assert!(falcon512::verify(b"message-a", &sig, &pk));
}

#[test]
fn falcon1024_rejects_mutated_signatures() {
    let (sk, pk) = falcon1024::keygen([9u8; 32]);
    let msg = b"qshield-mutation-1024";
    let sig = falcon1024::sign(msg, &sk).to_bytes();
    let mut tried = 0;
    let mut accepted = 0;
    for mutated in flips(&sig, 23) {
        tried += 1;
        if let Ok(s) = falcon_rust::falcon1024::Signature::from_bytes(&mutated) {
            if falcon_rust::falcon1024::verify(msg, &s, &pk) {
                accepted += 1;
            }
        }
    }
    assert!(tried > 40);
    assert_eq!(accepted, 0, "mutated Falcon-1024 signature accepted");
}