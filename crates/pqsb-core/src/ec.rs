#![forbid(unsafe_code)]

//! Pure-Rust secp256k1 256-bit arithmetic, Jacobian/affine scalar multiplication,
//! RFC 6979 deterministic ECDSA signing, strict BIP-66 DER encoding, and low-s verification.

use crate::hash::sha256;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Exact 256-bit unsigned integer (`limbs[0]` LSB .. `limbs[3]` MSB).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct U256(pub [u64; 4]);

impl Zeroize for U256 {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&other.0[i]) {
                std::cmp::Ordering::Equal => continue,
                ord => return ord,
            }
        }
        std::cmp::Ordering::Equal
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

pub const SECP256K1_P: U256 = U256([
    0xFFFF_FFFE_FFFF_FC2F,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
]);

pub const SECP256K1_N: U256 = U256([
    0xBFD2_5E8C_D036_4141,
    0xBAAE_DCE6_AF48_A03B,
    0xFFFF_FFFF_FFFF_FFFE,
    0xFFFF_FFFF_FFFF_FFFF,
]);

pub const SECP256K1_HALF_N: U256 = U256([
    0xDFE9_2F46_681B_20A0,
    0x5D57_6E73_57A4_501D,
    0xFFFF_FFFF_FFFF_FFFF,
    0x7FFF_FFFF_FFFF_FFFF,
]);

pub const SECP256K1_GX: U256 = U256([
    0x59F2_815B_16F8_1798,
    0x029B_FCDB_2DCE_28D9,
    0x55A0_6295_CE87_0B07,
    0x79BE_667E_F9DC_BBAC,
]);

pub const SECP256K1_GY: U256 = U256([
    0x9C47_D08F_FB10_D4B8,
    0xFD17_B448_A685_5419,
    0x5DA4_FBFC_0E11_08A8,
    0x483A_DA77_26A3_C465,
]);

const SECP256K1_P_MINUS_2: U256 = U256([
    0xFFFF_FFFE_FFFF_FC2D,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
]);

const SECP256K1_N_MINUS_2: U256 = U256([
    0xBFD2_5E8C_D036_413F,
    0xBAAE_DCE6_AF48_A03B,
    0xFFFF_FFFF_FFFF_FFFE,
    0xFFFF_FFFF_FFFF_FFFF,
]);

const SECP256K1_P_PLUS_1_DIV_4: U256 = U256([
    0xFFFF_FFFF_BFFF_FF0C,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0x3FFF_FFFF_FFFF_FFFF,
]);

impl U256 {
    pub const ZERO: Self = Self([0, 0, 0, 0]);
    pub const ONE: Self = Self([1, 0, 0, 0]);

    pub const fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }

    pub fn from_be_bytes(bytes: [u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for (i, limb) in limbs.iter_mut().enumerate() {
            let start = (3 - i) * 8;
            *limb = u64::from_be_bytes(bytes[start..start + 8].try_into().unwrap());
        }
        Self(limbs)
    }

    pub fn from_be_slice(slice: &[u8]) -> Option<Self> {
        if slice.len() > 32 {
            return None;
        }
        let mut buf = [0u8; 32];
        buf[32 - slice.len()..].copy_from_slice(slice);
        Some(Self::from_be_bytes(buf))
    }

    pub fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[(3 - i) * 8..(3 - i) * 8 + 8].copy_from_slice(&self.0[i].to_be_bytes());
        }
        out
    }

    pub fn minimal_be_bytes(self) -> Vec<u8> {
        let full = self.to_be_bytes();
        let first_nz = full.iter().position(|&b| b != 0).unwrap_or(31);
        full[first_nz..].to_vec()
    }

    pub fn bit_len(self) -> usize {
        for i in (0..4).rev() {
            if self.0[i] != 0 {
                return i * 64 + (64 - self.0[i].leading_zeros() as usize);
            }
        }
        0
    }

    #[inline]
    pub fn bit(&self, idx: usize) -> bool {
        ((self.0[idx / 64] >> (idx % 64)) & 1) == 1
    }

    #[inline]
    pub fn is_even(&self) -> bool {
        (self.0[0] & 1) == 0
    }

    pub fn shl1(self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut carry = 0u64;
        for i in 0..4 {
            let next_carry = self.0[i] >> 63;
            out[i] = (self.0[i] << 1) | carry;
            carry = next_carry;
        }
        (Self(out), carry != 0)
    }

    pub fn add_raw(a: Self, b: Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let s = a.0[i] as u128 + b.0[i] as u128 + carry;
            out[i] = s as u64;
            carry = s >> 64;
        }
        (Self(out), carry != 0)
    }

    pub fn sub_raw(a: Self, b: Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut borrow = 0i128;
        for i in 0..4 {
            let d = a.0[i] as i128 - b.0[i] as i128 - borrow;
            if d < 0 {
                out[i] = (d + (1i128 << 64)) as u64;
                borrow = 1;
            } else {
                out[i] = d as u64;
                borrow = 0;
            }
        }
        (Self(out), borrow != 0)
    }

    pub fn add_mod_p(self, rhs: Self) -> Self {
        let (sum, carry) = Self::add_raw(self, rhs);
        if carry || sum >= SECP256K1_P {
            Self::sub_raw(sum, SECP256K1_P).0
        } else {
            sum
        }
    }

    pub fn sub_mod_p(self, rhs: Self) -> Self {
        let (diff, borrow) = Self::sub_raw(self, rhs);
        if borrow {
            Self::add_raw(diff, SECP256K1_P).0
        } else {
            diff
        }
    }

    pub fn mul_mod_p(self, rhs: Self) -> Self {
        let mut t = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let p = (self.0[i] as u128) * (rhs.0[j] as u128) + (t[i + j] as u128) + carry;
                t[i + j] = p as u64;
                carry = p >> 64;
            }
            t[i + 4] = carry as u64;
        }
        Self::reduce_512_mod_p(t)
    }

    fn reduce_512_mod_p(t: [u64; 8]) -> Self {
        const C: u128 = 0x1_0000_03D1;
        let mut w = [0u128; 6];
        for i in 0..4 {
            w[i] = t[i] as u128;
        }
        for i in 0..4 {
            let p = (t[i + 4] as u128) * C;
            w[i] += p & 0xFFFF_FFFF_FFFF_FFFF;
            w[i + 1] += p >> 64;
        }
        let mut limbs = [0u64; 5];
        let mut carry = 0u128;
        for i in 0..5 {
            let s = w[i] + carry;
            limbs[i] = s as u64;
            carry = s >> 64;
        }
        let top = (limbs[4] as u128) + (carry << 64);
        let fold = top * C;
        let low = U256([limbs[0], limbs[1], limbs[2], limbs[3]]);
        let extra = U256([fold as u64, (fold >> 64) as u64, 0, 0]);
        let (mut res, ovf) = Self::add_raw(low, extra);
        if ovf {
            res = Self::add_raw(res, U256([C as u64, (C >> 64) as u64, 0, 0])).0;
        }
        while res >= SECP256K1_P {
            res = Self::sub_raw(res, SECP256K1_P).0;
        }
        res
    }

    pub fn sqr_mod_p(self) -> Self {
        self.mul_mod_p(self)
    }

    pub fn pow_mod_p(self, exp: Self) -> Self {
        let mut base = self;
        let mut res = Self::ONE;
        for bit_idx in 0..256 {
            if exp.bit(bit_idx) {
                res = res.mul_mod_p(base);
            }
            base = base.sqr_mod_p();
        }
        res
    }

    pub fn inv_mod_p(self) -> Option<Self> {
        if self == Self::ZERO {
            return None;
        }
        Some(self.pow_mod_p(SECP256K1_P_MINUS_2))
    }

    pub fn reduce_mod_n(self) -> Self {
        let mut x = self;
        while x >= SECP256K1_N {
            x = Self::sub_raw(x, SECP256K1_N).0;
        }
        x
    }

    pub fn add_mod_n(self, rhs: Self) -> Self {
        let a = self.reduce_mod_n();
        let b = rhs.reduce_mod_n();
        let (sum, carry) = Self::add_raw(a, b);
        if carry || sum >= SECP256K1_N {
            Self::sub_raw(sum, SECP256K1_N).0
        } else {
            sum
        }
    }

    pub fn sub_mod_n(self, rhs: Self) -> Self {
        let a = self.reduce_mod_n();
        let b = rhs.reduce_mod_n();
        let (diff, borrow) = Self::sub_raw(a, b);
        if borrow {
            Self::add_raw(diff, SECP256K1_N).0
        } else {
            diff
        }
    }

    pub fn neg_mod_n(self) -> Self {
        let r = self.reduce_mod_n();
        if r == Self::ZERO {
            Self::ZERO
        } else {
            Self::sub_raw(SECP256K1_N, r).0
        }
    }

    pub fn mul_mod_n(self, rhs: Self) -> Self {
        let a = self.reduce_mod_n();
        let b = rhs.reduce_mod_n();
        let mut acc = Self::ZERO;
        for bit_idx in (0..256).rev() {
            acc = acc.add_mod_n(acc);
            if a.bit(bit_idx) {
                acc = acc.add_mod_n(b);
            }
        }
        acc
    }

    pub fn pow_mod_n(self, exp: Self) -> Self {
        let mut base = self.reduce_mod_n();
        let mut res = Self::ONE;
        for bit_idx in 0..256 {
            if exp.bit(bit_idx) {
                res = res.mul_mod_n(base);
            }
            base = base.mul_mod_n(base);
        }
        res
    }

    pub fn inv_mod_n(self) -> Option<Self> {
        let r = self.reduce_mod_n();
        if r == Self::ZERO {
            return None;
        }
        Some(r.pow_mod_n(SECP256K1_N_MINUS_2))
    }

    pub fn low_s_fold(self) -> Self {
        let s = self.reduce_mod_n();
        if s > SECP256K1_HALF_N {
            Self::sub_raw(SECP256K1_N, s).0
        } else {
            s
        }
    }

    /// Minimal signed BIP-66 DER payload byte count for a canonical non-zero positive integer.
    pub fn der_int_len(self) -> usize {
        let bytes = self.minimal_be_bytes();
        if (bytes[0] & 0x80) != 0 {
            bytes.len() + 1
        } else {
            bytes.len()
        }
    }
}

/// Affine point on `secp256k1: y^2 = x^3 + 7 (mod p)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecpPoint {
    Infinity,
    Affine { x: U256, y: U256 },
}

/// Jacobian projective point `[X : Y : Z]` representing `(X/Z^2, Y/Z^3)` (`Z = 0` => Infinity).
#[derive(Debug, Clone, Copy)]
struct JacobianPoint {
    x: U256,
    y: U256,
    z: U256,
}

impl JacobianPoint {
    const INFINITY: Self = Self {
        x: U256::ONE,
        y: U256::ONE,
        z: U256::ZERO,
    };

    fn from_affine(p: SecpPoint) -> Self {
        match p {
            SecpPoint::Infinity => Self::INFINITY,
            SecpPoint::Affine { x, y } => Self { x, y, z: U256::ONE },
        }
    }

    fn to_affine(self) -> SecpPoint {
        if self.z == U256::ZERO {
            return SecpPoint::Infinity;
        }
        let Some(z_inv) = self.z.inv_mod_p() else {
            return SecpPoint::Infinity;
        };
        let z_inv2 = z_inv.sqr_mod_p();
        let z_inv3 = z_inv2.mul_mod_p(z_inv);
        SecpPoint::Affine {
            x: self.x.mul_mod_p(z_inv2),
            y: self.y.mul_mod_p(z_inv3),
        }
    }

    /// Standard Jacobian point doubling (`a = 0` on secp256k1).
    fn double(self) -> Self {
        if self.z == U256::ZERO || self.y == U256::ZERO {
            return Self::INFINITY;
        }
        let s = self.x.mul_mod_p(self.y.sqr_mod_p());
        let s = s.add_mod_p(s);
        let s = s.add_mod_p(s); // 4 * X * Y^2
        let x2 = self.x.sqr_mod_p();
        let m = x2.add_mod_p(x2).add_mod_p(x2); // 3 * X^2
        let x3 = m.sqr_mod_p().sub_mod_p(s.add_mod_p(s));
        let y2 = self.y.sqr_mod_p();
        let y4 = y2.sqr_mod_p();
        let y4_2 = y4.add_mod_p(y4);
        let y4_4 = y4_2.add_mod_p(y4_2);
        let y4_8 = y4_4.add_mod_p(y4_4);
        let y3 = m.mul_mod_p(s.sub_mod_p(x3)).sub_mod_p(y4_8);
        let yz = self.y.mul_mod_p(self.z);
        let z3 = yz.add_mod_p(yz);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Mixed Jacobian + affine addition (falls back cleanly on equal/opposite X).
    fn add_affine(self, rhs: SecpPoint) -> Self {
        let SecpPoint::Affine { x: x2, y: y2 } = rhs else {
            return self;
        };
        if self.z == U256::ZERO {
            return Self::from_affine(rhs);
        }
        let z1_2 = self.z.sqr_mod_p();
        let u2 = x2.mul_mod_p(z1_2);
        let z1_3 = z1_2.mul_mod_p(self.z);
        let s2 = y2.mul_mod_p(z1_3);
        let h = u2.sub_mod_p(self.x);
        let r = s2.sub_mod_p(self.y);
        if h == U256::ZERO {
            if r == U256::ZERO {
                return self.double();
            } else {
                return Self::INFINITY;
            }
        }
        let h2 = h.sqr_mod_p();
        let h3 = h2.mul_mod_p(h);
        let u1_h2 = self.x.mul_mod_p(h2);
        let x3 = r
            .sqr_mod_p()
            .sub_mod_p(h3)
            .sub_mod_p(u1_h2.add_mod_p(u1_h2));
        let y3 = r
            .mul_mod_p(u1_h2.sub_mod_p(x3))
            .sub_mod_p(self.y.mul_mod_p(h3));
        let z3 = self.z.mul_mod_p(h);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn add_jacobian(self, rhs: Self) -> Self {
        if self.z == U256::ZERO {
            return rhs;
        }
        if rhs.z == U256::ZERO {
            return self;
        }
        let z1_2 = self.z.sqr_mod_p();
        let z2_2 = rhs.z.sqr_mod_p();
        let u1 = self.x.mul_mod_p(z2_2);
        let u2 = rhs.x.mul_mod_p(z1_2);
        let s1 = self.y.mul_mod_p(z2_2.mul_mod_p(rhs.z));
        let s2 = rhs.y.mul_mod_p(z1_2.mul_mod_p(self.z));
        let h = u2.sub_mod_p(u1);
        let r = s2.sub_mod_p(s1);
        if h == U256::ZERO {
            if r == U256::ZERO {
                return self.double();
            } else {
                return Self::INFINITY;
            }
        }
        let h2 = h.sqr_mod_p();
        let h3 = h2.mul_mod_p(h);
        let u1_h2 = u1.mul_mod_p(h2);
        let x3 = r
            .sqr_mod_p()
            .sub_mod_p(h3)
            .sub_mod_p(u1_h2.add_mod_p(u1_h2));
        let y3 = r.mul_mod_p(u1_h2.sub_mod_p(x3)).sub_mod_p(s1.mul_mod_p(h3));
        let z3 = self.z.mul_mod_p(rhs.z).mul_mod_p(h);
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }
}

impl SecpPoint {
    pub const fn generator() -> Self {
        Self::Affine {
            x: SECP256K1_GX,
            y: SECP256K1_GY,
        }
    }

    pub fn is_on_curve(self) -> bool {
        match self {
            Self::Infinity => true,
            Self::Affine { x, y } => {
                if x >= SECP256K1_P || y >= SECP256K1_P {
                    return false;
                }
                let lhs = y.sqr_mod_p();
                let rhs = x.sqr_mod_p().mul_mod_p(x).add_mod_p(U256::from_u64(7));
                lhs == rhs
            }
        }
    }

    pub fn to_compressed(self) -> Option<[u8; 33]> {
        let Self::Affine { x, y } = self else {
            return None;
        };
        let mut out = [0u8; 33];
        out[0] = if y.is_even() { 0x02 } else { 0x03 };
        out[1..].copy_from_slice(&x.to_be_bytes());
        Some(out)
    }

    pub fn from_pubkey_bytes(bytes: &[u8]) -> Option<Self> {
        match bytes.len() {
            33 if bytes[0] == 0x02 || bytes[0] == 0x03 => {
                let x = U256::from_be_bytes(bytes[1..33].try_into().ok()?);
                if x >= SECP256K1_P {
                    return None;
                }
                let rhs = x.sqr_mod_p().mul_mod_p(x).add_mod_p(U256::from_u64(7));
                let y0 = rhs.pow_mod_p(SECP256K1_P_PLUS_1_DIV_4);
                if y0.sqr_mod_p() != rhs {
                    return None;
                }
                let want_even = bytes[0] == 0x02;
                let y = if y0.is_even() == want_even {
                    y0
                } else {
                    SECP256K1_P.sub_mod_p(y0)
                };
                Some(Self::Affine { x, y })
            }
            65 if bytes[0] == 0x04 => {
                let x = U256::from_be_bytes(bytes[1..33].try_into().ok()?);
                let y = U256::from_be_bytes(bytes[33..65].try_into().ok()?);
                let pt = Self::Affine { x, y };
                if pt.is_on_curve() { Some(pt) } else { None }
            }
            _ => None,
        }
    }

    pub fn mul_scalar(self, scalar: U256) -> Self {
        let k = scalar.reduce_mod_n();
        if k == U256::ZERO || matches!(self, Self::Infinity) {
            return Self::Infinity;
        }
        let mut acc = JacobianPoint::INFINITY;
        for bit_idx in (0..256).rev() {
            acc = acc.double();
            if k.bit(bit_idx) {
                acc = acc.add_affine(self);
            }
        }
        acc.to_affine()
    }

    /// Simultaneous dual scalar multiplication `u1 * G + u2 * Q` via Shamir's trick.
    pub fn shamir_mul_g_and_q(u1: U256, u2: U256, q: Self) -> Self {
        let k1 = u1.reduce_mod_n();
        let k2 = u2.reduce_mod_n();
        let g = Self::generator();
        let g_j = JacobianPoint::from_affine(g);
        let q_j = JacobianPoint::from_affine(q);
        let g_plus_q = g_j.add_jacobian(q_j);

        let mut acc = JacobianPoint::INFINITY;
        for bit_idx in (0..256).rev() {
            acc = acc.double();
            match (k1.bit(bit_idx), k2.bit(bit_idx)) {
                (true, true) => acc = acc.add_jacobian(g_plus_q),
                (true, false) => acc = acc.add_jacobian(g_j),
                (false, true) => acc = acc.add_jacobian(q_j),
                (false, false) => {}
            }
        }
        acc.to_affine()
    }
}

/// Validates Bitcoin BIP-66 strict DER signature encoding (including 1-byte hashtype suffix).
pub fn is_strict_der_with_hashtype(sig: &[u8]) -> bool {
    let n = sig.len();
    if !(9..=73).contains(&n) || sig[0] != 0x30 || sig[1] as usize != n - 3 {
        return false;
    }
    let lr = sig[3] as usize;
    if 5 + lr >= n {
        return false;
    }
    let ls = sig[5 + lr] as usize;
    if lr + ls + 7 != n || sig[2] != 0x02 || lr == 0 || (sig[4] & 0x80) != 0 {
        return false;
    }
    if lr > 1 && sig[4] == 0 && (sig[5] & 0x80) == 0 {
        return false;
    }
    if sig[lr + 4] != 0x02 || ls == 0 || (sig[lr + 6] & 0x80) != 0 {
        return false;
    }
    if ls > 1 && sig[lr + 6] == 0 && (sig[lr + 7] & 0x80) == 0 {
        return false;
    }
    true
}

fn encode_der_int(val: U256) -> Vec<u8> {
    let min = val.minimal_be_bytes();
    let mut out = Vec::with_capacity(min.len() + 1);
    if (min[0] & 0x80) != 0 {
        out.push(0x00);
    }
    out.extend_from_slice(&min);
    out
}

/// Encode `(r, s, hashtype)` into strict BIP-66 DER signature bytes (automatically normalizing low-`s`? No, callers fold first if desired).
pub fn encode_der_sig(r: U256, s: U256, hashtype: u8) -> Vec<u8> {
    let rb = encode_der_int(r);
    let sb = encode_der_int(s);
    let seq_len = 4 + rb.len() + sb.len();
    let mut out = Vec::with_capacity(seq_len + 3);
    out.push(0x30);
    out.push(seq_len as u8);
    out.push(0x02);
    out.push(rb.len() as u8);
    out.extend_from_slice(&rb);
    out.push(0x02);
    out.push(sb.len() as u8);
    out.extend_from_slice(&sb);
    out.push(hashtype);
    out
}

/// Parse strict BIP-66 DER `(r, s, hashtype)`. Returns `None` on any non-strict encoding.
pub fn parse_der_sig(sig: &[u8]) -> Option<(U256, U256, u8)> {
    if !is_strict_der_with_hashtype(sig) {
        return None;
    }
    let lr = sig[3] as usize;
    let ls = sig[5 + lr] as usize;
    let r_raw = &sig[4..4 + lr];
    let s_raw = &sig[6 + lr..6 + lr + ls];
    let r_slice = if r_raw.len() > 1 && r_raw[0] == 0x00 {
        &r_raw[1..]
    } else {
        r_raw
    };
    let s_slice = if s_raw.len() > 1 && s_raw[0] == 0x00 {
        &s_raw[1..]
    } else {
        s_raw
    };
    let r = U256::from_be_slice(r_slice)?;
    let s = U256::from_be_slice(s_slice)?;
    let ht = *sig.last()?;
    Some((r, s, ht))
}

/// HMAC-SHA256 helper for RFC 6979 deterministic nonce derivation.
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        let kh = sha256(key);
        k_pad[..32].copy_from_slice(&kh);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let ih = sha256(&inner);
    let mut outer = Vec::with_capacity(64 + 32);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&ih);
    sha256(&outer)
}

/// RFC 6979 deterministic ECDSA signing with low-s normalization (BIP-62/146 compliant).
pub fn ecdsa_sign_rfc6979(sk: U256, z_digest: [u8; 32]) -> Option<(U256, U256)> {
    let d = sk.reduce_mod_n();
    if d == U256::ZERO {
        return None;
    }
    let z = U256::from_be_bytes(z_digest).reduce_mod_n();

    let mut v = [0x01u8; 32];
    let mut k = [0x00u8; 32];
    let d_bytes = d.to_be_bytes();
    let z_bytes = z.to_be_bytes();

    let mut msg0 = Vec::with_capacity(32 + 1 + 32 + 32);
    msg0.extend_from_slice(&v);
    msg0.push(0x00);
    msg0.extend_from_slice(&d_bytes);
    msg0.extend_from_slice(&z_bytes);
    k = hmac_sha256(&k, &msg0);
    v = hmac_sha256(&k, &v);

    let mut msg1 = Vec::with_capacity(32 + 1 + 32 + 32);
    msg1.extend_from_slice(&v);
    msg1.push(0x01);
    msg1.extend_from_slice(&d_bytes);
    msg1.extend_from_slice(&z_bytes);
    k = hmac_sha256(&k, &msg1);
    v = hmac_sha256(&k, &v);

    loop {
        v = hmac_sha256(&k, &v);
        let cand_k = U256::from_be_bytes(v);
        if cand_k != U256::ZERO
            && cand_k < SECP256K1_N
            && let SecpPoint::Affine { x, .. } = SecpPoint::generator().mul_scalar(cand_k)
        {
            let r = x.reduce_mod_n();
            if r != U256::ZERO {
                let k_inv = cand_k.inv_mod_n()?;
                let s = k_inv.mul_mod_n(z.add_mod_n(r.mul_mod_n(d)));
                if s != U256::ZERO {
                    return Some((r, s.low_s_fold()));
                }
            }
        }
        let mut retry0 = Vec::with_capacity(33);
        retry0.extend_from_slice(&v);
        retry0.push(0x00);
        k = hmac_sha256(&k, &retry0);
        v = hmac_sha256(&k, &v);
    }
}

/// Consensus-compatible ECDSA verification for public key point `Q`, digest `z`, `(r, s)`.
pub fn ecdsa_verify(q: SecpPoint, z_digest: [u8; 32], r: U256, s: U256) -> bool {
    if matches!(q, SecpPoint::Infinity)
        || r == U256::ZERO
        || r >= SECP256K1_N
        || s == U256::ZERO
        || s >= SECP256K1_N
        || !q.is_on_curve()
    {
        return false;
    }
    let Some(w) = s.inv_mod_n() else {
        return false;
    };
    let z = U256::from_be_bytes(z_digest).reduce_mod_n();
    let u1 = z.mul_mod_n(w);
    let u2 = r.mul_mod_n(w);
    match SecpPoint::shamir_mul_g_and_q(u1, u2, q) {
        SecpPoint::Affine { x, .. } => x.reduce_mod_n() == r,
        SecpPoint::Infinity => false,
    }
}
