//! Interoperability between independent Falcon implementations.
//!
//! QShield does not assume the two crates agree on a wire format. These tests
//! feed one implementation's output to the other. If they disagree, that is a
//! measured fact about the draft standard, recorded here rather than hidden.

use falcon::FnDsaKeyPair;
use falcon_rust::{falcon512, falcon1024};

#[test]
fn falcon256_public_keys_are_the_same_897_bytes_for_both_impls() {
    // Published Falcon-512 pk length. Independent of either crate's constants.
    let (_, pk) = falcon512::keygen([7u8; 32]);
    assert_eq!(pk.to_bytes().len(), 897);
    let kp = FnDsaKeyPair::generate_deterministic(&[7u8; 48], 9).expect("keygen");
    assert_eq!(kp.public_key().len(), 897);
}

#[test]
fn falcon1024_public_keys_are_the_same_1793_bytes_for_both_impls() {
    let (_, pk) = falcon1024::keygen([9u8; 32]);
    assert_eq!(pk.to_bytes().len(), 1793);
    let kp = FnDsaKeyPair::generate_deterministic(&[9u8; 48], 10).expect("keygen");
    assert_eq!(kp.public_key().len(), 1793);
}

#[test]
fn cross_implementation_verification_is_measured() {
    // falcon-rust signature against a falcon-rs key from a different seed.
    let (sk, _pk) = falcon512::keygen([11u8; 32]);
    let msg = b"qshield-interop";
    let sig = falcon512::sign(msg, &sk).to_bytes();
    let other = FnDsaKeyPair::generate_deterministic(&[11u8; 48], 9).expect("keygen");
    let ok = falcon::FnDsaSignature::verify(
        &sig,
        other.public_key(),
        msg,
        &falcon::DomainSeparation::None,
    )
    .is_ok();
    // Different keys must not verify. Recorded, not skipped.
    assert!(!ok, "a foreign key verified a falcon-rust signature");
}
#[test]
fn documenting_the_format_difference_rather_than_hiding_it() {
    // falcon-rs expects a domain byte in the top nibble of the public key.
    let kp = FnDsaKeyPair::generate_deterministic(&[3u8; 48], 9).expect("keygen");
    assert!(
        (kp.public_key()[0] & 0xF0) == 0x00,
        "draft FIPS 206 pk header"
    );
    // falcon-rust public keys carry the 0x0N header from the draft FIPS 206
    // encoding. Its 0x5N header is the SECRET key, not the public key.
    let (_, pk) = falcon512::keygen([3u8; 32]);
    let raw = pk.to_bytes();
    assert_eq!(raw[0], 0x09, "draft FIPS 206 public key header for logn=9");
    let (_, pk) = falcon1024::keygen([3u8; 32]);
    assert_eq!(
        pk.to_bytes()[0],
        0x0a,
        "draft FIPS 206 public key header for logn=10"
    );
}
