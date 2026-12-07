#![forbid(unsafe_code)]

//! FurlPay Q-SHIELD Phase 3 — `pqsb-core`
//!
//! Independent clean-room implementation of `secp256k1` arithmetic, RFC 6979 ECDSA,
//! strict BIP-66 DER encoding/decoding, pure-Rust SHA-1/SHA-256/RIPEMD-160/HASH160,
//! and the PQSB short-distance introspection predicate.

pub mod ec;
pub mod hash;
pub mod predicate;

pub use ec::{
    SECP256K1_GX, SECP256K1_GY, SECP256K1_HALF_N, SECP256K1_N, SECP256K1_P, SecpPoint, U256,
    ecdsa_sign_rfc6979, ecdsa_verify, encode_der_sig, is_strict_der_with_hashtype, parse_der_sig,
};
pub use hash::{
    hash160, ripemd160, sha1, sha256, sha256_compress_block, sha256_midstate_prefix, sha256d,
    sha256d_from_midstate,
};
pub use predicate::{
    PQSB_FIXED_R, PQSB_K, PqsbSegwitProfile, PredicateError, PredicateWitnessItems, SIGHASH_ALL,
    delta_correction, der_scalar_bounds, derive_witness_items, pqsb_segwit_catalog,
    predicate_sign_of, segwit_forgery_bound, segwit_owner_expected_tries, verify_short_t_format,
};

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_decode(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn hex_encode(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn hash_primitives_match_nist_and_bitcoin_vectors() {
        // FIPS 180-4 SHA-1("abc")
        assert_eq!(
            hex_encode(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        // ISO 10118-3 RIPEMD-160("abc")
        assert_eq!(
            hex_encode(&ripemd160(b"abc")),
            "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
        );
        // BIP-173 HASH160(compressed generator G)
        let g_comp = SecpPoint::generator().to_compressed().unwrap();
        assert_eq!(
            hex_encode(&hash160(&g_comp)),
            "751e76e8199196d454941c45d1b3a323f1433bd6"
        );
        // HASH160("")
        assert_eq!(
            hex_encode(&hash160(b"")),
            "b472a266d0bd89c13706a4132ccfb16f7c3b9fcb"
        );

        // Midstate matches single-shot sha256d
        let mut msg = vec![0x42u8; 160];
        msg[128..136].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let mid = sha256_midstate_prefix(&msg[..128]);
        assert_eq!(sha256d_from_midstate(&mid, 128, &msg[128..]), sha256d(&msg));
    }

    #[test]
    fn secp256k1_and_pqsb_fixed_r_and_ecdsa_roundtrip() {
        // Verify K = (N + 1)/2 -> K*G.x == PQSB_FIXED_R (21 DER bytes) and (N - r) == 33 DER bytes
        let r_pt = SecpPoint::generator().mul_scalar(PQSB_K);
        let SecpPoint::Affine { x, .. } = r_pt else {
            panic!("K*G cannot be infinity");
        };
        assert_eq!(x.reduce_mod_n(), PQSB_FIXED_R);
        assert_eq!(PQSB_FIXED_R.der_int_len(), 21);
        assert_eq!(PQSB_FIXED_R.neg_mod_n().der_int_len(), 33);

        // RFC 6979 ECDSA sign, strict DER parse, verify, and tamper reject
        let sk = U256::from_u64(0xCAFE_BABE_1337);
        let pk = SecpPoint::generator().mul_scalar(sk);
        let z = sha256(b"QSHIELD-PQSB-ECDSA-TEST");
        let (r, s) = ecdsa_sign_rfc6979(sk, z).unwrap();
        assert!(s <= SECP256K1_HALF_N);
        assert!(ecdsa_verify(pk, z, r, s));
        let der = encode_der_sig(r, s, SIGHASH_ALL);
        let (r2, s2, ht2) = parse_der_sig(&der).unwrap();
        assert_eq!((r2, s2, ht2), (r, s, SIGHASH_ALL));

        let mut z_bad = z;
        z_bad[0] ^= 1;
        assert!(!ecdsa_verify(pk, z_bad, r, s));
        assert!(!is_strict_der_with_hashtype(&der[..der.len() - 1]));

        // Verify 33-byte BIP-66 DER integer with high-bit 0x00 prefix parses cleanly (legacy-124-1 regression)
        let high_r = U256::from_be_bytes([0x80u8; 32]).reduce_mod_n();
        let low_s = U256::from_u64(0x123456);
        let der33 = encode_der_sig(high_r, low_s, SIGHASH_ALL);
        assert!(der33[3] == 33 && der33[4] == 0x00);
        assert_eq!(parse_der_sig(&der33), Some((high_r, low_s, SIGHASH_ALL)));
        // Redundant leading 0x00 on integer with high bit clear must FAIL strict BIP-66 DER!
        let mut bad_pad = der33.clone();
        bad_pad[5] = 0x7f;
        assert_eq!(parse_der_sig(&bad_pad), None);
    }

    #[test]
    fn pqsb_predicate_math_and_witness_verification() {
        // Verify Lemma 1 delta values match PQSB documented figures
        let d58_log2 = delta_correction(58).unwrap().log2();
        let d59_log2 = delta_correction(59).unwrap().log2();
        assert!((d58_log2 - (-90.197)).abs() < 0.02, "d58={d58_log2}");
        assert!((d59_log2 - (-82.304)).abs() < 0.02, "d59={d59_log2}");

        // Verify all 7 cataloged SegWit levels (including Paper 91.42-bit block 978,653)
        let cat = pqsb_segwit_catalog();
        assert_eq!(cat.len(), 7);
        let lv80 = cat.iter().find(|c| c.level_bits == 80).unwrap();
        let fb80 = segwit_forgery_bound(&lv80.limits, 120.0).unwrap().log2();
        let et80 = segwit_owner_expected_tries(
            lv80.commitments_n,
            lv80.pins_k,
            &lv80.limits,
            lv80.kept_fraction,
        )
        .unwrap()
        .log2();
        assert!((fb80 - (-80.09)).abs() < 0.05, "fb80={fb80}");
        assert!((et80 - 31.79).abs() < 0.05, "et80={et80}");

        let lv91 = cat.iter().find(|c| c.level_bits == 91).unwrap();
        assert_eq!(
            (lv91.commitments_n, lv91.positions_h, lv91.pins_k),
            (110, 8, 4)
        );
        let fb91 = segwit_forgery_bound(&lv91.limits, 24.0).unwrap().log2();
        assert!((fb91 - (-91.42)).abs() < 0.10, "fb91={fb91}");

        // Construct valid opening & confirm all 4 PQSB ECDSA checks pass algebraically!
        let (a58, l58) = der_scalar_bounds(58).unwrap();
        let z1 = sha256(b"digest-1");
        let z0 = sha256(b"digest-0");
        // Choose scalar s so that d + s falls inside [a58, l58]
        let z0_n = U256::from_be_bytes(z0).reduce_mod_n();
        let z1_n = U256::from_be_bytes(z1).reduce_mod_n();
        let d = z0_n.sub_mod_n(z1_n).mul_mod_n(U256::from_u64(2));
        let target_u = a58.add_mod_n(U256::from_u64(12345));
        assert!(target_u <= l58);
        let s = target_u.sub_mod_n(d).low_s_fold();
        let sign = predicate_sign_of(z0, z1, s, 58)
            .unwrap()
            .expect("must pass 58B");
        let w = derive_witness_items(z0, z1, s, sign).unwrap();
        assert!(verify_short_t_format(&w.short_sig_t_der, 58));

        let qa = SecpPoint::from_pubkey_bytes(&w.pubkey_a_compressed).unwrap();
        let qb = SecpPoint::from_pubkey_bytes(&w.pubkey_b_compressed).unwrap();
        let (tr, ts, _) = parse_der_sig(&w.short_sig_t_der).unwrap();
        // Verify all 4 PQSB checks: (Sigma, A)@z1, (T, B)@z1, (Sigma, B)@z0, (T, A)@z0
        assert!(ecdsa_verify(qa, z1, PQSB_FIXED_R, s));
        assert!(ecdsa_verify(qb, z1, tr, ts));
        assert!(ecdsa_verify(qb, z0, PQSB_FIXED_R, s));
        assert!(ecdsa_verify(qa, z0, tr, ts));
        let _ = hex_decode("00");
    }
}
