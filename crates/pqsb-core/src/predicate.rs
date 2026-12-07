#![forbid(unsafe_code)]

//! PQSB Short-Distance Predicate, Exact Combinatorics, Error Correction `Delta_D`,
//! and Level Catalogs (including Paper Table 1 91.42-bit `(110, 8, 4)` block `978,653`).

use crate::ec::{SECP256K1_HALF_N, SecpPoint, U256, encode_der_sig, parse_der_sig};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// `K = (N + 1) / 2` mod N (`2^-1 mod N`).
pub const PQSB_K: U256 = U256([
    0xDFE9_2F46_681B_20A1,
    0x5D57_6E73_57A4_501D,
    0xFFFF_FFFF_FFFF_FFFF,
    0x7FFF_FFFF_FFFF_FFFF,
]);

/// `X(((N + 1) / 2) * G) = 0x3b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63` (21 DER bytes).
pub const PQSB_FIXED_R: U256 = U256([
    0xAD0D_96D6_795F_9C63,
    0x89A0_ED94_14F5_AA28,
    0x0000_003B_78CE_563F,
    0x0000_0000_0000_0000,
]);

/// Bitcoin `SIGHASH_ALL` byte.
pub const SIGHASH_ALL: u8 = 0x01;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PredicateError {
    #[error("DER target length D={0} must be at least 30 bytes")]
    TargetLengthTooSmall(usize),
    #[error("PQSB scalar outside safe window bounds")]
    ScalarOutOfRange,
    #[error("Overlapping scalar acceptance windows (gap <= 2L)")]
    OverlappingScalarWindows,
    #[error("Insufficient cell width (< 2^200) for requested parameters")]
    InsufficientCellWidth,
    #[error("Unknown PQSB security level: {0}")]
    UnknownLevel(u32),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PredicateWitnessItems {
    pub short_sig_t_der: Vec<u8>,
    pub pubkey_a_compressed: Vec<u8>,
    pub pubkey_b_compressed: Vec<u8>,
    pub sign_e: i8,
}

/// `(a, L)`: `T = (PQSB_FIXED_R, u)` has exact strict DER length `d_bytes` when `a <= u <= L`.
/// Matches `predicate.bounds(D)` with `b = d_bytes - 28` (`d_bytes >= 30`, `b <= 32`).
pub fn der_scalar_bounds(d_bytes: usize) -> Result<(U256, U256), PredicateError> {
    if !(30..=60).contains(&d_bytes) {
        return Err(PredicateError::TargetLengthTooSmall(d_bytes));
    }
    let b = d_bytes - 28;
    // a = 1 << (8*b - 9), L = (1 << (8*b - 1)) - 1
    let mut a_limbs = [0u64; 4];
    let lo_bit = 8 * b - 9;
    a_limbs[lo_bit / 64] |= 1u64 << (lo_bit % 64);

    let hi_bit = 8 * b - 1;
    let mut l_limbs = [0u64; 4];
    let limb_idx = hi_bit / 64;
    let rem_bits = hi_bit % 64;
    for limb in &mut l_limbs[..limb_idx] {
        *limb = u64::MAX;
    }
    l_limbs[limb_idx] = (1u64 << rem_bits) - 1;

    Ok((U256(a_limbs), U256(l_limbs)))
}

/// Computes `sign e in {+1, -1}` such that opening `(PQSB_FIXED_R, s)` yields DER length `d_bytes`.
pub fn predicate_sign_of(
    z0: [u8; 32],
    z1: [u8; 32],
    scalar_s: U256,
    d_bytes: usize,
) -> Result<Option<i8>, PredicateError> {
    let (a, l) = der_scalar_bounds(d_bytes)?;
    let z0_n = U256::from_be_bytes(z0).reduce_mod_n();
    let z1_n = U256::from_be_bytes(z1).reduce_mod_n();
    let d = z0_n.sub_mod_n(z1_n).mul_mod_n(U256::from_u64(2));

    let t_plus = d.add_mod_n(scalar_s);
    let u_plus = t_plus.low_s_fold();
    if u_plus >= a && u_plus <= l {
        return Ok(Some(1));
    }

    let t_minus = d.sub_mod_n(scalar_s);
    let u_minus = t_minus.low_s_fold();
    if u_minus >= a && u_minus <= l {
        return Ok(Some(-1));
    }
    Ok(None)
}

/// Derives compressed witness `(T_der, A, B)` for passing `(z0, z1, scalar_s, sign_e)`.
/// Enforces PQSB zero-key safety guard (`a != 0 && b != 0`, rejecting point-at-infinity degeneracies).
pub fn derive_witness_items(
    z0: [u8; 32],
    z1: [u8; 32],
    scalar_s: U256,
    sign_e: i8,
) -> Option<PredicateWitnessItems> {
    if sign_e != 1 && sign_e != -1 {
        return None;
    }
    let z0_n = U256::from_be_bytes(z0).reduce_mod_n();
    let z1_n = U256::from_be_bytes(z1).reduce_mod_n();
    let s_signed = if sign_e == 1 {
        scalar_s.reduce_mod_n()
    } else {
        scalar_s.neg_mod_n()
    };

    let d = z0_n.sub_mod_n(z1_n).mul_mod_n(U256::from_u64(2));
    let t = d.add_mod_n(s_signed);
    let u = t.low_s_fold();
    if u == U256::ZERO {
        return None;
    }

    let c = s_signed.mul_mod_n(PQSB_K);
    let r_inv = PQSB_FIXED_R.inv_mod_n()?;
    let a = c.sub_mod_n(z1_n).mul_mod_n(r_inv);
    let b = c.neg_mod_n().sub_mod_n(z0_n).mul_mod_n(r_inv);
    if a == U256::ZERO || b == U256::ZERO {
        return None; // zero-key guard per predicate.py:48
    }

    let pub_a = SecpPoint::generator().mul_scalar(a).to_compressed()?;
    let pub_b = SecpPoint::generator().mul_scalar(b).to_compressed()?;
    let short_sig_t_der = encode_der_sig(PQSB_FIXED_R, u, SIGHASH_ALL);
    Some(PredicateWitnessItems {
        short_sig_t_der,
        pubkey_a_compressed: pub_a.to_vec(),
        pubkey_b_compressed: pub_b.to_vec(),
        sign_e,
    })
}

/// Checks whether a candidate witness `T_der` and opening `(r, s)` match PQSB short-signature criteria.
pub fn verify_short_t_format(t_der: &[u8], expected_len: usize) -> bool {
    if t_der.len() != expected_len {
        return false;
    }
    let Some((r, s, ht)) = parse_der_sig(t_der) else {
        return false;
    };
    r == PQSB_FIXED_R && s != U256::ZERO && s <= SECP256K1_HALF_N && ht == SIGHASH_ALL
}

const SECP256K1_N_F64: f64 = 1.157_920_892_373_162e77; // exact 2^256 - 4.32e38 scale for analytical bounds
const SECP256K1_PQ_DIFF_F64: f64 = 4.324_203_865_656_596e38; // p - q = 0x14551231950b75fc4402da1722fc9baee

/// Probability `p_exact(D)` that uniform `d` hits an exact `D`-byte `T` window (distinct secret windows).
pub fn p_exact(d_bytes: usize) -> Result<f64, PredicateError> {
    if !(30..=60).contains(&d_bytes) {
        return Err(PredicateError::TargetLengthTooSmall(d_bytes));
    }
    let b = d_bytes - 28;
    let a = 2.0_f64.powi((8 * b - 9) as i32);
    let l = 2.0_f64.powi((8 * b - 1) as i32) - 1.0;
    let n = l - a + 1.0;
    Ok((4.0 * n) / SECP256K1_N_F64)
}

/// Probability `p_upto(D)` for `|T| <= D` with fixed `r` (first forger distance term).
pub fn p_upto(d_bytes: usize) -> Result<f64, PredicateError> {
    if !(30..=60).contains(&d_bytes) {
        return Err(PredicateError::TargetLengthTooSmall(d_bytes));
    }
    let b = d_bytes - 28;
    let l = 2.0_f64.powi((8 * b - 1) as i32) - 1.0;
    Ok((4.0 * l) / SECP256K1_N_F64)
}

fn count_der_payload_len(len_bytes: usize, max_cap: f64) -> f64 {
    if !(1..=33).contains(&len_bytes) {
        return 0.0;
    }
    let lo = if len_bytes == 1 {
        1.0
    } else {
        2.0_f64.powi((8 * len_bytes - 9) as i32)
    };
    let hi_raw = 2.0_f64.powi((8 * len_bytes - 1) as i32) - 1.0;
    let hi = hi_raw.min(max_cap - 1.0);
    if hi >= lo { hi - lo + 1.0 } else { 0.0 }
}

/// PQSB Lemma 1 relaxation term `Delta_D` accounting for `x = -r` (33 DER bytes),
/// non-`+-r` signatures across all 256 hash types (`16*K_D / q^2`), and 4-point fibers `< p - q`.
pub fn delta_correction(d_bytes: usize) -> Result<f64, PredicateError> {
    if !(30..=60).contains(&d_bytes) {
        return Err(PredicateError::TargetLengthTooSmall(d_bytes));
    }
    let c = d_bytes as isize - 7 - 33; // N - r has der_len == 33
    let lc = if c >= 1 {
        2.0_f64.powi((8 * c - 1) as i32) - 1.0
    } else {
        0.0
    };
    let mut kd = 0.0_f64;
    let mut jd = 0.0_f64;
    for lx in 1..=33 {
        for lt in 1..=33 {
            if lx + lt > d_bytes - 7 {
                continue;
            }
            let nt = count_der_payload_len(lt, SECP256K1_N_F64);
            let nx = count_der_payload_len(lx, SECP256K1_N_F64);
            let jx = count_der_payload_len(lx, SECP256K1_PQ_DIFF_F64);
            kd += nx * nt;
            jd += jx * nt;
        }
    }
    Ok((4.0 * lc) / SECP256K1_N_F64
        + (256.0 * (16.0 * kd + 48.0 * jd)) / (SECP256K1_N_F64 * SECP256K1_N_F64))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqsbSegwitProfile {
    pub id: &'static str,
    pub level_bits: u32,
    pub positions_h: usize,
    pub commitments_n: usize,
    pub pins_k: usize,
    pub limits: Vec<usize>,
    pub script_bytes_expected: usize,
    pub kept_fraction: f64,
    pub paper_or_app_source: &'static str,
}

/// Complete catalog covering BOTH `implementation-app/` (`64, 72, 80, 87, 88, 95`)
/// AND Paper Table 1 / mainnet block `978,653` `91.42-bit` `(110, 8, 4)` closing PQSB `F-01`!
pub fn pqsb_segwit_catalog() -> Vec<PqsbSegwitProfile> {
    vec![
        PqsbSegwitProfile {
            id: "pqsb-pins-64",
            level_bits: 64,
            positions_h: 9,
            commitments_n: 79,
            pins_k: 4,
            limits: [vec![58], vec![59; 8]].concat(),
            script_bytes_expected: 1985,
            kept_fraction: 0.952,
            paper_or_app_source: "implementation-app + Paper Table 1",
        },
        PqsbSegwitProfile {
            id: "pqsb-pins-72",
            level_bits: 72,
            positions_h: 9,
            commitments_n: 79,
            pins_k: 4,
            limits: [vec![57], vec![59; 8]].concat(),
            script_bytes_expected: 1985,
            kept_fraction: 0.952,
            paper_or_app_source: "implementation-app + Paper Table 1",
        },
        PqsbSegwitProfile {
            id: "pqsb-pins-80",
            level_bits: 80,
            positions_h: 9,
            commitments_n: 79,
            pins_k: 4,
            limits: [vec![56], vec![59; 8]].concat(),
            script_bytes_expected: 1985,
            kept_fraction: 0.952,
            paper_or_app_source: "implementation-app + Paper Table 1",
        },
        PqsbSegwitProfile {
            id: "pqsb-pins-87",
            level_bits: 87,
            positions_h: 8,
            commitments_n: 88,
            pins_k: 6,
            limits: [vec![55], vec![59; 7]].concat(),
            script_bytes_expected: 2176,
            kept_fraction: 0.947,
            paper_or_app_source: "implementation-app (added after Paper)",
        },
        PqsbSegwitProfile {
            id: "pqsb-pins-88",
            level_bits: 88,
            positions_h: 9,
            commitments_n: 79,
            pins_k: 4,
            limits: [vec![55], vec![59; 8]].concat(),
            script_bytes_expected: 1985,
            kept_fraction: 0.952,
            paper_or_app_source: "implementation-app + mainnet b.978542",
        },
        PqsbSegwitProfile {
            id: "pqsb-pins-91",
            level_bits: 91,
            positions_h: 8,
            commitments_n: 110,
            pins_k: 4,
            limits: [vec![54], vec![59; 7]].concat(),
            script_bytes_expected: 2629,
            kept_fraction: 0.96,
            paper_or_app_source: "Paper Table 1 + PinsLevel91.lean + mainnet b.978653 (Q-SHIELD closes F-01)",
        },
        PqsbSegwitProfile {
            id: "pqsb-pins-95",
            level_bits: 95,
            positions_h: 8,
            commitments_n: 88,
            pins_k: 6,
            limits: [vec![55, 58], vec![59; 6]].concat(),
            script_bytes_expected: 2176,
            kept_fraction: 0.947,
            paper_or_app_source: "implementation-app",
        },
    ]
}

pub fn falling_factorial_f64(n: usize, k: usize) -> f64 {
    let mut prod = 1.0_f64;
    for i in 0..k {
        prod *= (n - i) as f64;
    }
    prod
}

/// Computes exact per-try forger bound `A * prod p_upto(D_i) + sum (h)_l prod p_upto * delta(D_{l-1})`.
pub fn segwit_forgery_bound(
    limits: &[usize],
    arrangements_cutoff: f64,
) -> Result<f64, PredicateError> {
    let h = limits.len();
    let mut p = Vec::with_capacity(h);
    let mut d = Vec::with_capacity(h);
    for &lim in limits {
        p.push(p_upto(lim)?);
        d.push(delta_correction(lim)?);
    }
    let mut first = arrangements_cutoff;
    for &pi in &p {
        first *= pi;
    }
    let mut second = 0.0_f64;
    for l in 1..=h {
        let mut prod_prev = 1.0_f64;
        for &pi in &p[..l - 1] {
            prod_prev *= pi;
        }
        second += falling_factorial_f64(h, l) * prod_prev * d[l - 1];
    }
    Ok(first + second)
}

/// Exact `owner_tries` expectation for pinned SegWit PQSB.
pub fn segwit_owner_expected_tries(
    commitments_n: usize,
    pins_k: usize,
    limits: &[usize],
    kept_fraction: f64,
) -> Result<f64, PredicateError> {
    let mut ways = 1.0_f64;
    let mut m = commitments_n;
    for (i, &lim) in limits.iter().enumerate() {
        let sub = if i < pins_k { i + 1 } else { 0 };
        ways *= ((m - sub) as f64) * p_exact(lim)?;
        m -= if i < pins_k { 2 } else { 1 };
    }
    Ok(1.0 / (ways * kept_fraction))
}
