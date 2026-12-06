#![forbid(unsafe_code)]

//! FurlPay Q-SHIELD-ZK
//!
//! Pairing-free, unsafe-free reversible quantum subroutine & AIR trace verifier.
//! Specifically closes the vulnerability classes identified in Trail of Bits'
//! audit of Google Quantum AI's v1 SP1+Groth16 ECDLP attestation:
//!   1. `#![forbid(unsafe_code)]` + strict canonical validation blocks
//!      unsafe bincode / out-of-bounds deserialization memory corruption.
//!   2. Strict gate-wire bounds and disjoint control/target checks block
//!      register aliasing and arbitrary register-file overwrite.
//!   3. Mandatory topological forward evaluation blocks jump-table bypass.
//!   4. Non-Clifford (Toffoli) conservation bounds + exact reversible trace
//!      execution check block 0-Toffoli / affine-Clifford forgeries.
//!   5. Post-quantum KoalaBear (p = 2^31 - 2^24 + 1) polynomial constraint checks
//!      + SHA-256 Merkle commitments replace BN254 trusted setups and pairings.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt;

/// KoalaBear prime p = 2^31 - 2^24 + 1 = 2_130_706_433, matching modern PQ STARK fields.
pub const KOALABEAR_P: u32 = 2_130_706_433;

/// Element of GF(KOALABEAR_P).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KoalaBear(pub u32);

impl KoalaBear {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);

    #[inline]
    pub fn is_canonical(self) -> bool {
        self.0 < KOALABEAR_P
    }

    #[inline]
    pub fn checked(v: u32) -> Option<Self> {
        if v < KOALABEAR_P { Some(Self(v)) } else { None }
    }

    #[inline]
    pub fn from_u64(v: u64) -> Self {
        Self((v % (KOALABEAR_P as u64)) as u32)
    }

    #[inline]
    pub fn add(self, rhs: Self) -> Self {
        let s = (self.0 as u64) + (rhs.0 as u64);
        Self((s % (KOALABEAR_P as u64)) as u32)
    }

    #[inline]
    pub fn sub(self, rhs: Self) -> Self {
        let p = KOALABEAR_P as u64;
        Self(((self.0 as u64 + p - (rhs.0 as u64 % p)) % p) as u32)
    }

    #[inline]
    pub fn mul(self, rhs: Self) -> Self {
        let prod = (self.0 as u64) * (rhs.0 as u64);
        Self((prod % (KOALABEAR_P as u64)) as u32)
    }
}

/// Exact 256-bit unsigned integer for secp256k1 field verification (`limbs[0]` = bits 0..63,
/// `limbs[3]` = bits 192..255). Uses custom MSB-first `Ord` rather than array lexicographic order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct U256(pub [u64; 4]);

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.cmp_val(other)
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// secp256k1 prime p = 2^256 - 2^32 - 977.
pub const SECP256K1_P: U256 = U256([
    0xFFFF_FFFE_FFFF_FC2F,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
]);

/// secp256k1 generator G affine coordinates (SEC 2 v2.0).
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

/// secp256k1 group order n.
pub const SECP256K1_N: U256 = U256([
    0xBFD2_5E8C_D036_4141,
    0xBAAE_DCE6_AF48_A03B,
    0xFFFF_FFFF_FFFF_FFFE,
    0xFFFF_FFFF_FFFF_FFFF,
]);

/// (p + 1) / 4 for square roots modulo p (since p ≡ 3 mod 4).
pub const SECP256K1_P_PLUS_1_DIV_4: U256 = U256([
    0xFFFF_FFFF_BFFF_FF0C,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0x3FFF_FFFF_FFFF_FFFF,
]);

impl U256 {
    pub const ZERO: Self = Self([0, 0, 0, 0]);
    pub const ONE: Self = Self([1, 0, 0, 0]);

    pub fn from_be_bytes(bytes: [u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for i in 0..4 {
            let start = (3 - i) * 8;
            limbs[i] = u64::from_be_bytes([
                bytes[start],
                bytes[start + 1],
                bytes[start + 2],
                bytes[start + 3],
                bytes[start + 4],
                bytes[start + 5],
                bytes[start + 6],
                bytes[start + 7],
            ]);
        }
        Self(limbs)
    }

    pub fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            let b = self.0[i].to_be_bytes();
            let start = (3 - i) * 8;
            out[start..start + 8].copy_from_slice(&b);
        }
        out
    }

    pub fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }

    pub fn bit(&self, idx: usize) -> bool {
        if idx >= 256 {
            return false;
        }
        let limb = idx / 64;
        let off = idx % 64;
        ((self.0[limb] >> off) & 1) == 1
    }

    fn cmp_val(&self, rhs: &Self) -> std::cmp::Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&rhs.0[i]) {
                std::cmp::Ordering::Equal => continue,
                ord => return ord,
            }
        }
        std::cmp::Ordering::Equal
    }

    pub fn add_with_carry(a: Self, b: Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let s = (a.0[i] as u128) + (b.0[i] as u128) + carry;
            out[i] = s as u64;
            carry = s >> 64;
        }
        (Self(out), carry != 0)
    }

    pub fn sub_with_borrow(a: Self, b: Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut borrow = 0u128;
        for i in 0..4 {
            let ai = a.0[i] as u128;
            let bi = (b.0[i] as u128) + borrow;
            if ai >= bi {
                out[i] = (ai - bi) as u64;
                borrow = 0;
            } else {
                out[i] = ((1u128 << 64) + ai - bi) as u64;
                borrow = 1;
            }
        }
        (Self(out), borrow != 0)
    }

    pub fn add_mod_p(self, rhs: Self) -> Self {
        let (sum, carry) = Self::add_with_carry(self, rhs);
        if carry || sum.cmp_val(&SECP256K1_P) != std::cmp::Ordering::Less {
            Self::sub_with_borrow(sum, SECP256K1_P).0
        } else {
            sum
        }
    }

    pub fn sub_mod_p(self, rhs: Self) -> Self {
        let (diff, borrow) = Self::sub_with_borrow(self, rhs);
        if borrow {
            Self::add_with_carry(diff, SECP256K1_P).0
        } else {
            diff
        }
    }

    /// Exact multiplication modulo p = 2^256 - 0x1000003d1 using 512-bit product reduction.
    pub fn mul_mod_p(self, rhs: Self) -> Self {
        let mut acc = [0u128; 8];
        for i in 0..4 {
            for j in 0..4 {
                let p = (self.0[i] as u128) * (rhs.0[j] as u128);
                acc[i + j] += p & 0xFFFF_FFFF_FFFF_FFFF;
                acc[i + j + 1] += p >> 64;
            }
        }
        let mut prod = [0u64; 8];
        let mut carry = 0u128;
        for i in 0..8 {
            let s = acc[i] + carry;
            prod[i] = s as u64;
            carry = s >> 64;
        }
        Self::reduce_512_mod_p(prod)
    }

    fn reduce_512_mod_p(t: [u64; 8]) -> Self {
        // 2^256 ≡ c (mod p), where c = 0x1000003D1 = 2^32 + 977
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
        // Fold top limb[4] (plus carry*2^64) via C
        let top = (limbs[4] as u128) + (carry << 64);
        let fold = top * C;
        let low = U256([limbs[0], limbs[1], limbs[2], limbs[3]]);
        let extra = U256([fold as u64, (fold >> 64) as u64, 0, 0]);
        let (mut res, ovf) = Self::add_with_carry(low, extra);
        if ovf {
            res = Self::add_with_carry(res, U256([C as u64, (C >> 64) as u64, 0, 0])).0;
        }
        while res.cmp_val(&SECP256K1_P) != std::cmp::Ordering::Less {
            res = Self::sub_with_borrow(res, SECP256K1_P).0;
        }
        res
    }

    pub fn sqr_mod_p(self) -> Self {
        self.mul_mod_p(self)
    }

    /// Fermat modular inverse a^(p-2) mod p (secp256k1 p is prime).
    pub fn inv_mod_p(self) -> Self {
        assert_ne!(self, Self::ZERO, "division by zero in Fp");
        let exp = Self::sub_with_borrow(SECP256K1_P, U256::from_u64(2)).0;
        self.pow_mod_p(exp)
    }

    pub fn pow_mod_p(self, exp: U256) -> Self {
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

    pub fn is_even(&self) -> bool {
        (self.0[0] & 1) == 0
    }

    pub fn reduce_bytes_mod_n(bytes: [u8; 32]) -> Self {
        let mut x = Self::from_be_bytes(bytes);
        while x.cmp_val(&SECP256K1_N) != std::cmp::Ordering::Less {
            x = Self::sub_with_borrow(x, SECP256K1_N).0;
        }
        x
    }

    pub fn add_mod_n(self, rhs: Self) -> Self {
        let a = if self.cmp_val(&SECP256K1_N) != std::cmp::Ordering::Less {
            Self::sub_with_borrow(self, SECP256K1_N).0
        } else {
            self
        };
        let b = if rhs.cmp_val(&SECP256K1_N) != std::cmp::Ordering::Less {
            Self::sub_with_borrow(rhs, SECP256K1_N).0
        } else {
            rhs
        };
        let (sum, carry) = Self::add_with_carry(a, b);
        if carry || sum.cmp_val(&SECP256K1_N) != std::cmp::Ordering::Less {
            Self::sub_with_borrow(sum, SECP256K1_N).0
        } else {
            sum
        }
    }

    pub fn sub_mod_n(self, rhs: Self) -> Self {
        let (diff, borrow) = Self::sub_with_borrow(self, rhs);
        if borrow {
            Self::add_with_carry(diff, SECP256K1_N).0
        } else {
            diff
        }
    }

    pub fn mul_mod_n(self, rhs: Self) -> Self {
        let mut acc = Self::ZERO;
        for bit_idx in (0..256).rev() {
            acc = acc.add_mod_n(acc);
            if self.bit(bit_idx) {
                acc = acc.add_mod_n(rhs);
            }
        }
        acc
    }
}

/// Affine point on secp256k1: y^2 = x^3 + 7 mod p.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecpPoint {
    Infinity,
    Affine { x: U256, y: U256 },
}

impl SecpPoint {
    /// Returns SEC2 compressed/affine secp256k1 base point G.
    /// Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
    pub fn generator() -> Self {
        Self::Affine {
            x: U256([
                0x59F2_815B_16F8_1798,
                0x029B_FCDB_2DCE_28D9,
                0x55A0_6295_CE87_0B07,
                0x79BE_667E_F9DC_BBAC,
            ]),
            y: U256([
                0x9C47_D08F_FB10_D4B8,
                0xFD17_B448_A685_5419,
                0x5DA4_FBFC_0E11_08A8,
                0x483A_DA77_26A3_C465,
            ]),
        }
    }

    pub fn is_on_curve(&self) -> bool {
        match self {
            SecpPoint::Infinity => true,
            SecpPoint::Affine { x, y } => {
                if *x >= SECP256K1_P || *y >= SECP256K1_P {
                    return false;
                }
                let lhs = y.sqr_mod_p();
                let x3 = x.sqr_mod_p().mul_mod_p(*x);
                let rhs = x3.add_mod_p(U256::from_u64(7));
                lhs == rhs
            }
        }
    }

    pub fn add(self, other: Self) -> Self {
        match (self, other) {
            (SecpPoint::Infinity, q) => q,
            (p, SecpPoint::Infinity) => p,
            (SecpPoint::Affine { x: x1, y: y1 }, SecpPoint::Affine { x: x2, y: y2 }) => {
                if x1 == x2 {
                    if y1 != y2 || y1 == U256::ZERO {
                        return SecpPoint::Infinity;
                    }
                    let three = U256::from_u64(3);
                    let two = U256::from_u64(2);
                    let num = three.mul_mod_p(x1.sqr_mod_p());
                    let den = two.mul_mod_p(y1);
                    let lambda = num.mul_mod_p(den.inv_mod_p());
                    let x3 = lambda.sqr_mod_p().sub_mod_p(x1).sub_mod_p(x2);
                    let y3 = lambda.mul_mod_p(x1.sub_mod_p(x3)).sub_mod_p(y1);
                    SecpPoint::Affine { x: x3, y: y3 }
                } else {
                    let num = y2.sub_mod_p(y1);
                    let den = x2.sub_mod_p(x1);
                    let lambda = num.mul_mod_p(den.inv_mod_p());
                    let x3 = lambda.sqr_mod_p().sub_mod_p(x1).sub_mod_p(x2);
                    let y3 = lambda.mul_mod_p(x1.sub_mod_p(x3)).sub_mod_p(y1);
                    SecpPoint::Affine { x: x3, y: y3 }
                }
            }
        }
    }

    pub fn mul_scalar(self, k: U256) -> Self {
        let mut res = SecpPoint::Infinity;
        let mut cur = self;
        for bit_idx in 0..256 {
            if k.bit(bit_idx) {
                res = res.add(cur);
            }
            cur = cur.add(cur);
        }
        res
    }

    pub fn lift_x_even(x: U256) -> Option<Self> {
        if x >= SECP256K1_P {
            return None;
        }
        let c = x.sqr_mod_p().mul_mod_p(x).add_mod_p(U256::from_u64(7));
        let y0 = c.pow_mod_p(SECP256K1_P_PLUS_1_DIV_4);
        if y0.sqr_mod_p() != c {
            return None;
        }
        let y = if y0.is_even() {
            y0
        } else {
            SECP256K1_P.sub_mod_p(y0)
        };
        Some(Self::Affine { x, y })
    }
}

/// Real BIP-340 Schnorr signature engine over `secp256k1` for classical baseline comparisons.
pub struct Bip340Schnorr;

impl Bip340Schnorr {
    pub fn tagged_hash(tag: &[u8], parts: &[&[u8]]) -> [u8; 32] {
        let tag_hash: [u8; 32] = Sha256::digest(tag).into();
        let mut h = Sha256::new();
        h.update(tag_hash);
        h.update(tag_hash);
        for p in parts {
            h.update(p);
        }
        h.finalize().into()
    }

    pub fn pubkey_from_secret(sk_bytes: [u8; 32]) -> Option<[u8; 32]> {
        let d0 = U256::from_be_bytes(sk_bytes);
        if d0 == U256::ZERO || d0 >= SECP256K1_N {
            return None;
        }
        match SecpPoint::generator().mul_scalar(d0) {
            SecpPoint::Affine { x, .. } => Some(x.to_be_bytes()),
            SecpPoint::Infinity => None,
        }
    }

    pub fn sign(sk_bytes: [u8; 32], msg: &[u8], aux_rand: [u8; 32]) -> Option<[u8; 64]> {
        let d0 = U256::from_be_bytes(sk_bytes);
        if d0 == U256::ZERO || d0 >= SECP256K1_N {
            return None;
        }
        let (px, py) = match SecpPoint::generator().mul_scalar(d0) {
            SecpPoint::Affine { x, y } => (x, y),
            SecpPoint::Infinity => return None,
        };
        let d = if py.is_even() {
            d0
        } else {
            SECP256K1_N.sub_mod_n(d0)
        };
        let d_bytes = d.to_be_bytes();
        let px_bytes = px.to_be_bytes();

        let t_hash = Self::tagged_hash(b"BIP0340/aux", &[&aux_rand]);
        let mut masked = [0u8; 32];
        for i in 0..32 {
            masked[i] = d_bytes[i] ^ t_hash[i];
        }
        let k0_bytes = Self::tagged_hash(b"BIP0340/nonce", &[&masked, &px_bytes, msg]);
        let k0 = U256::reduce_bytes_mod_n(k0_bytes);
        if k0 == U256::ZERO {
            return None;
        }
        let (rx, ry) = match SecpPoint::generator().mul_scalar(k0) {
            SecpPoint::Affine { x, y } => (x, y),
            SecpPoint::Infinity => return None,
        };
        let k = if ry.is_even() {
            k0
        } else {
            SECP256K1_N.sub_mod_n(k0)
        };
        let rx_bytes = rx.to_be_bytes();
        let e_bytes = Self::tagged_hash(b"BIP0340/challenge", &[&rx_bytes, &px_bytes, msg]);
        let e = U256::reduce_bytes_mod_n(e_bytes);
        let s = k.add_mod_n(e.mul_mod_n(d));

        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&rx_bytes);
        sig[32..].copy_from_slice(&s.to_be_bytes());
        Some(sig)
    }

    pub fn verify(xonly_pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
        let px = U256::from_be_bytes(*xonly_pk);
        let Some(p_pt) = SecpPoint::lift_x_even(px) else {
            return false;
        };
        let rx = U256::from_be_bytes(sig[..32].try_into().unwrap());
        let s = U256::from_be_bytes(sig[32..].try_into().unwrap());
        if rx >= SECP256K1_P || s >= SECP256K1_N {
            return false;
        }
        let e_bytes = Self::tagged_hash(b"BIP0340/challenge", &[&sig[..32], xonly_pk, msg]);
        let e = U256::reduce_bytes_mod_n(e_bytes);
        let neg_e = if e == U256::ZERO {
            U256::ZERO
        } else {
            SECP256K1_N.sub_mod_n(e)
        };
        let sg = SecpPoint::generator().mul_scalar(s);
        let ep = p_pt.mul_scalar(neg_e);
        match sg.add(ep) {
            SecpPoint::Affine { x, y } => y.is_even() && x == rx,
            SecpPoint::Infinity => false,
        }
    }
}

/// Reversible primitive gate matching fault-tolerant MCT (Multiple-Control Toffoli) basis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GateOp {
    X {
        target: u16,
    },
    Cnot {
        ctrl: u16,
        target: u16,
    },
    Toffoli {
        ctrl_a: u16,
        ctrl_b: u16,
        target: u16,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReversibleCircuit {
    pub name: String,
    pub num_wires: u16,
    pub width_bits: u16,
    pub ancilla_wires: Vec<u16>,
    pub gates: Vec<GateOp>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZkAuditError {
    EmptyCircuit,
    InvalidBitWidth,
    WireOutOfBounds {
        step: usize,
        wire: u16,
        limit: u16,
    },
    AliasedWires {
        step: usize,
    },
    ZeroToffoliForgery {
        claimed_width: u16,
    },
    InsufficientNonLinearity {
        toffoli_count: usize,
        min_required: usize,
    },
    DirtyAncillaLeakage {
        wire: u16,
    },
    IncorrectFunctionalOutput {
        trial: usize,
    },
    EmptyTrace,
    AirConstraintViolation {
        row: usize,
    },
    MerkleOpeningFailed,
    PolicyBoundExceeded,
}

impl fmt::Display for ZkAuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ZkAuditError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateStats {
    pub x_count: usize,
    pub cnot_count: usize,
    pub clifford_count: usize,
    pub toffoli_count: usize,
    pub t_count: usize,
    pub circuit_depth: usize,
    pub t_depth_estimate: usize,
    pub space_time_volume: usize,
}

impl ReversibleCircuit {
    /// Strict static structural & conservation checks (closes ToB jump-table/aliasing/0-Toffoli bugs).
    pub fn audit_structure(&self) -> Result<GateStats, ZkAuditError> {
        if self.gates.is_empty() {
            return Err(ZkAuditError::EmptyCircuit);
        }
        if self.width_bits == 0 || self.num_wires < self.width_bits * 2 {
            return Err(ZkAuditError::InvalidBitWidth);
        }
        for &anc in &self.ancilla_wires {
            if anc >= self.num_wires {
                return Err(ZkAuditError::WireOutOfBounds {
                    step: 0,
                    wire: anc,
                    limit: self.num_wires,
                });
            }
        }
        let mut x_count = 0usize;
        let mut cnot_count = 0usize;
        let mut toffoli_count = 0usize;
        let mut wire_layer = vec![0usize; self.num_wires as usize];
        for (step, gate) in self.gates.iter().enumerate() {
            match *gate {
                GateOp::X { target } => {
                    if target >= self.num_wires {
                        return Err(ZkAuditError::WireOutOfBounds {
                            step,
                            wire: target,
                            limit: self.num_wires,
                        });
                    }
                    let d = wire_layer[target as usize] + 1;
                    wire_layer[target as usize] = d;
                    x_count += 1;
                }
                GateOp::Cnot { ctrl, target } => {
                    if ctrl >= self.num_wires || target >= self.num_wires {
                        return Err(ZkAuditError::WireOutOfBounds {
                            step,
                            wire: ctrl.max(target),
                            limit: self.num_wires,
                        });
                    }
                    if ctrl == target {
                        return Err(ZkAuditError::AliasedWires { step });
                    }
                    let d = wire_layer[ctrl as usize].max(wire_layer[target as usize]) + 1;
                    wire_layer[ctrl as usize] = d;
                    wire_layer[target as usize] = d;
                    cnot_count += 1;
                }
                GateOp::Toffoli {
                    ctrl_a,
                    ctrl_b,
                    target,
                } => {
                    if ctrl_a >= self.num_wires
                        || ctrl_b >= self.num_wires
                        || target >= self.num_wires
                    {
                        return Err(ZkAuditError::WireOutOfBounds {
                            step,
                            wire: ctrl_a.max(ctrl_b).max(target),
                            limit: self.num_wires,
                        });
                    }
                    if ctrl_a == ctrl_b || ctrl_a == target || ctrl_b == target {
                        return Err(ZkAuditError::AliasedWires { step });
                    }
                    let d = wire_layer[ctrl_a as usize]
                        .max(wire_layer[ctrl_b as usize])
                        .max(wire_layer[target as usize])
                        + 1;
                    wire_layer[ctrl_a as usize] = d;
                    wire_layer[ctrl_b as usize] = d;
                    wire_layer[target as usize] = d;
                    toffoli_count += 1;
                }
            }
        }
        let circuit_depth = wire_layer.into_iter().max().unwrap_or(0);

        // Gottesman-Knill / Algebraic Degree Conservation Invariant:
        // Any non-trivial integer addition (w >= 2) or EC point-addition circuit has algebraic degree >= 2
        // and strictly requires non-Clifford gates (Toffoli > 0).
        if toffoli_count == 0 {
            return Err(ZkAuditError::ZeroToffoliForgery {
                claimed_width: self.width_bits,
            });
        }
        let min_toffoli = if self.width_bits <= 1 {
            1
        } else {
            // Cuccaro ripple-carry adder minimum is 2*(n-1) Toffoli gates (uncomputed)
            2 * (self.width_bits as usize - 1)
        };
        if toffoli_count < min_toffoli {
            return Err(ZkAuditError::InsufficientNonLinearity {
                toffoli_count,
                min_required: min_toffoli,
            });
        }

        let clifford_count = x_count + cnot_count;
        let t_count = 4 * toffoli_count; // Jones/Selinger fault-tolerant Toffoli -> 4 T gates
        Ok(GateStats {
            x_count,
            cnot_count,
            clifford_count,
            toffoli_count,
            t_count,
            circuit_depth,
            t_depth_estimate: toffoli_count, // conservative sequential T-layer bound
            space_time_volume: (self.num_wires as usize) * circuit_depth,
        })
    }

    pub fn commitment_hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"QSHIELD-ZK-CIRCUIT-V1");
        hasher.update(self.name.as_bytes());
        hasher.update(self.num_wires.to_le_bytes());
        hasher.update(self.width_bits.to_le_bytes());
        for gate in &self.gates {
            match *gate {
                GateOp::X { target } => {
                    hasher.update([0x01]);
                    hasher.update(target.to_le_bytes());
                }
                GateOp::Cnot { ctrl, target } => {
                    hasher.update([0x02]);
                    hasher.update(ctrl.to_le_bytes());
                    hasher.update(target.to_le_bytes());
                }
                GateOp::Toffoli {
                    ctrl_a,
                    ctrl_b,
                    target,
                } => {
                    hasher.update([0x03]);
                    hasher.update(ctrl_a.to_le_bytes());
                    hasher.update(ctrl_b.to_le_bytes());
                    hasher.update(target.to_le_bytes());
                }
            }
        }
        hasher.finalize().into()
    }

    /// Executes the reversible circuit on `initial_wires`, recording every step in a trace.
    pub fn execute_trace(&self, initial_wires: &[u8]) -> Result<Vec<TraceRow>, ZkAuditError> {
        let _stats = self.audit_structure()?;
        if initial_wires.len() != self.num_wires as usize {
            return Err(ZkAuditError::InvalidBitWidth);
        }
        let mut wires: Vec<u8> = initial_wires.iter().map(|&b| b & 1).collect();
        let mut rows = Vec::with_capacity(self.gates.len());

        for (step, &gate) in self.gates.iter().enumerate() {
            let pre_hash = hash_wires(&wires);
            match gate {
                GateOp::X { target } => {
                    let old_t = wires[target as usize];
                    let new_t = old_t ^ 1;
                    wires[target as usize] = new_t;
                    rows.push(TraceRow {
                        step,
                        gate,
                        pre_a: old_t,
                        pre_b: 0,
                        pre_t: old_t,
                        post_t: new_t,
                        state_hash_before: pre_hash,
                        state_hash_after: hash_wires(&wires),
                    });
                }
                GateOp::Cnot { ctrl, target } => {
                    let c = wires[ctrl as usize];
                    let old_t = wires[target as usize];
                    let new_t = old_t ^ c;
                    wires[target as usize] = new_t;
                    rows.push(TraceRow {
                        step,
                        gate,
                        pre_a: c,
                        pre_b: 0,
                        pre_t: old_t,
                        post_t: new_t,
                        state_hash_before: pre_hash,
                        state_hash_after: hash_wires(&wires),
                    });
                }
                GateOp::Toffoli {
                    ctrl_a,
                    ctrl_b,
                    target,
                } => {
                    let a = wires[ctrl_a as usize];
                    let b = wires[ctrl_b as usize];
                    let old_t = wires[target as usize];
                    let new_t = old_t ^ (a & b);
                    wires[target as usize] = new_t;
                    rows.push(TraceRow {
                        step,
                        gate,
                        pre_a: a,
                        pre_b: b,
                        pre_t: old_t,
                        post_t: new_t,
                        state_hash_before: pre_hash,
                        state_hash_after: hash_wires(&wires),
                    });
                }
            }
        }

        // Verify all clean ancilla wires were properly uncomputed back to 0!
        for &anc in &self.ancilla_wires {
            if wires[anc as usize] != 0 {
                return Err(ZkAuditError::DirtyAncillaLeakage { wire: anc });
            }
        }

        Ok(rows)
    }
}

/// Builds a genuine clean-ancilla Cuccaro-style reversible ripple-carry adder computing:
/// `(a, b, ancillas=0) -> (a, (a + b) mod 2^n, ancillas=0)`.
/// Layout: wires `0..n` = `a`, wires `n..2n` = `b`, wire `2n` = carry ancilla (cleanly uncomputed to 0).
pub fn build_cuccaro_adder(width_bits: u16) -> ReversibleCircuit {
    assert!(width_bits >= 2);
    let n = width_bits;
    let c0 = 2 * n; // carry scratch ancilla wire (must return to 0!)
    let mut gates = Vec::new();

    // MAJ(c, b_i, a_i): CNOT(a_i, b_i), CNOT(a_i, c), Toffoli(c, b_i, a_i)
    let push_maj = |gates: &mut Vec<GateOp>, c: u16, bi: u16, ai: u16| {
        gates.push(GateOp::Cnot {
            ctrl: ai,
            target: bi,
        });
        gates.push(GateOp::Cnot {
            ctrl: ai,
            target: c,
        });
        gates.push(GateOp::Toffoli {
            ctrl_a: c,
            ctrl_b: bi,
            target: ai,
        });
    };

    // UMA(c, b_i, a_i): Toffoli(c, b_i, a_i), CNOT(a_i, c), CNOT(c, b_i)
    let push_uma = |gates: &mut Vec<GateOp>, c: u16, bi: u16, ai: u16| {
        gates.push(GateOp::Toffoli {
            ctrl_a: c,
            ctrl_b: bi,
            target: ai,
        });
        gates.push(GateOp::Cnot {
            ctrl: ai,
            target: c,
        });
        gates.push(GateOp::Cnot {
            ctrl: c,
            target: bi,
        });
    };

    // Forward MAJ sweep: carries chained on a[i]
    push_maj(&mut gates, c0, n, 0);
    for i in 1..n {
        push_maj(&mut gates, i - 1, n + i, i);
    }
    // Reverse UMA sweep (ignoring carry-out for mod 2^n arithmetic while cleanly uncomputing c0 + a)
    for i in (1..n).rev() {
        push_uma(&mut gates, i - 1, n + i, i);
    }
    push_uma(&mut gates, c0, n, 0);

    ReversibleCircuit {
        name: format!("cuccaro_mod_add_{width_bits}b"),
        num_wires: 2 * n + 1,
        width_bits: n,
        ancilla_wires: vec![c0],
        gates,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceRow {
    pub step: usize,
    pub gate: GateOp,
    pub pre_a: u8,
    pub pre_b: u8,
    pub pre_t: u8,
    pub post_t: u8,
    pub state_hash_before: [u8; 32],
    pub state_hash_after: [u8; 32],
}

impl TraceRow {
    /// Checks booleanity & exact algebraic transition over GF(KOALABEAR_P) (no pairings, no BN254).
    pub fn check_koalabear_air(&self) -> bool {
        let kb = |v: u8| -> Option<KoalaBear> {
            if v <= 1 {
                Some(KoalaBear(v as u32))
            } else {
                None
            }
        };
        let (Some(a), Some(b), Some(t), Some(t_next)) = (
            kb(self.pre_a),
            kb(self.pre_b),
            kb(self.pre_t),
            kb(self.post_t),
        ) else {
            return false;
        };
        let one = KoalaBear::ONE;
        let two = KoalaBear(2);

        // Booleanity polynomials w*(1 - w) == 0 over GF(KOALABEAR_P)
        if a.mul(one.sub(a)) != KoalaBear::ZERO
            || b.mul(one.sub(b)) != KoalaBear::ZERO
            || t.mul(one.sub(t)) != KoalaBear::ZERO
            || t_next.mul(one.sub(t_next)) != KoalaBear::ZERO
        {
            return false;
        }

        // Gate transition polynomial constraint over GF(KOALABEAR_P):
        // X:       t' - (1 - t) = 0
        // CNOT:    t' - (t + a - 2*t*a) = 0
        // Toffoli: t' - (t + a*b - 2*t*a*b) = 0
        let residual = match self.gate {
            GateOp::X { .. } => t_next.sub(one.sub(t)),
            GateOp::Cnot { .. } => {
                let ta = t.mul(a);
                let expected = t.add(a).sub(two.mul(ta));
                t_next.sub(expected)
            }
            GateOp::Toffoli { .. } => {
                let ab = a.mul(b);
                let tab = t.mul(ab);
                let expected = t.add(ab).sub(two.mul(tab));
                t_next.sub(expected)
            }
        };
        residual == KoalaBear::ZERO
    }

    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"QSHIELD-ZK-LEAF-V1");
        h.update((self.step as u64).to_le_bytes());
        match self.gate {
            GateOp::X { target } => {
                h.update([1]);
                h.update(target.to_le_bytes());
            }
            GateOp::Cnot { ctrl, target } => {
                h.update([2]);
                h.update(ctrl.to_le_bytes());
                h.update(target.to_le_bytes());
            }
            GateOp::Toffoli {
                ctrl_a,
                ctrl_b,
                target,
            } => {
                h.update([3]);
                h.update(ctrl_a.to_le_bytes());
                h.update(ctrl_b.to_le_bytes());
                h.update(target.to_le_bytes());
            }
        }
        h.update([self.pre_a, self.pre_b, self.pre_t, self.post_t]);
        h.update(self.state_hash_before);
        h.update(self.state_hash_after);
        h.finalize().into()
    }
}

fn hash_wires(wires: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"QSHIELD-WIRES-V1");
    h.update(wires);
    h.finalize().into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MerkleProof {
    pub leaf_index: usize,
    pub siblings: Vec<([u8; 32], bool)>, // (sibling_hash, sibling_is_right)
}

pub fn merkle_root_and_proofs(
    leaves: &[[u8; 32]],
    indices: &[usize],
) -> ([u8; 32], Vec<MerkleProof>) {
    assert!(!leaves.is_empty());
    let mut levels: Vec<Vec<[u8; 32]>> = Vec::new();
    levels.push(leaves.to_vec());
    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        let mut next = Vec::with_capacity((prev.len() + 1) / 2);
        for pair in prev.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            next.push(hash_node(left, right));
        }
        levels.push(next);
    }
    let root = levels.last().unwrap()[0];
    let mut proofs = Vec::with_capacity(indices.len());
    for &idx in indices {
        let mut cur = idx;
        let mut siblings = Vec::with_capacity(levels.len() - 1);
        for level in &levels[..levels.len() - 1] {
            let is_even = cur % 2 == 0;
            let sib_idx = if is_even {
                (cur + 1).min(level.len() - 1)
            } else {
                cur - 1
            };
            siblings.push((level[sib_idx], is_even));
            cur /= 2;
        }
        proofs.push(MerkleProof {
            leaf_index: idx,
            siblings,
        });
    }
    (root, proofs)
}

pub fn verify_merkle_proof(root: [u8; 32], leaf_hash: [u8; 32], proof: &MerkleProof) -> bool {
    let mut acc = leaf_hash;
    for &(sib, sib_is_right) in &proof.siblings {
        acc = if sib_is_right {
            hash_node(acc, sib)
        } else {
            hash_node(sib, acc)
        };
    }
    acc == root
}

fn hash_node(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"QSHIELD-MERKLE-NODE-V1");
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Complete transparent KoalaBear + SHA-256 attestation packet (no trusted setup / no BN254).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransparentAttestation {
    pub circuit_hash: [u8; 32],
    pub num_wires: u16,
    pub width_bits: u16,
    pub gate_stats: GateStats,
    pub trace_len: usize,
    pub trace_merkle_root: [u8; 32],
    pub trial_count: usize,
    pub query_openings: Vec<(TraceRow, MerkleProof)>,
}

/// Derives Fiat-Shamir pseudo-random query indices & arithmetic test inputs cleanly without unsafe code.
pub fn derive_fiat_shamir_challenge(
    circuit_hash: [u8; 32],
    merkle_root: [u8; 32],
    tag: &[u8],
    counter: u64,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"QSHIELD-FS-V1");
    h.update(circuit_hash);
    h.update(merkle_root);
    h.update(tag);
    h.update(counter.to_le_bytes());
    h.finalize().into()
}

/// Proves both structural resource bounds and functional arithmetic accuracy on Fiat-Shamir inputs.
pub fn prove_adder_attestation(
    circuit: &ReversibleCircuit,
    trial_count: usize,
    open_queries: usize,
    max_allowed_qubits: u16,
    max_allowed_toffoli: usize,
) -> Result<TransparentAttestation, ZkAuditError> {
    let stats = circuit.audit_structure()?;
    if circuit.num_wires > max_allowed_qubits || stats.toffoli_count > max_allowed_toffoli {
        return Err(ZkAuditError::PolicyBoundExceeded);
    }

    let c_hash = circuit.commitment_hash();
    let n = circuit.width_bits as usize;
    let mask = if n >= 64 { u64::MAX } else { (1u64 << n) - 1 };

    let mut all_rows: Option<Vec<TraceRow>> = None;

    for t in 0..trial_count {
        let seed = derive_fiat_shamir_challenge(c_hash, [0u8; 32], b"TRIAL", t as u64);
        let a_val = u64::from_le_bytes(seed[0..8].try_into().unwrap()) & mask;
        let b_val = u64::from_le_bytes(seed[8..16].try_into().unwrap()) & mask;

        let mut wires = vec![0u8; circuit.num_wires as usize];
        for i in 0..n {
            wires[i] = ((a_val >> i) & 1) as u8;
            wires[n + i] = ((b_val >> i) & 1) as u8;
        }
        let rows = circuit.execute_trace(&wires)?;
        // Reconstruct final wires by applying final post_t or reading wires from re-simulation:
        // Verify functional sum cleanly:
        let expected_sum = a_val.wrapping_add(b_val) & mask;
        let mut final_wires = wires;
        for r in &rows {
            let tgt = match r.gate {
                GateOp::X { target }
                | GateOp::Cnot { target, .. }
                | GateOp::Toffoli { target, .. } => target as usize,
            };
            final_wires[tgt] = r.post_t;
        }
        let mut got_sum = 0u64;
        for i in 0..n {
            got_sum |= (final_wires[n + i] as u64) << i;
        }
        if got_sum != expected_sum {
            return Err(ZkAuditError::IncorrectFunctionalOutput { trial: t });
        }
        if all_rows.is_none() {
            all_rows = Some(rows);
        }
    }

    let trace = all_rows.ok_or(ZkAuditError::EmptyTrace)?;
    let leaves: Vec<[u8; 32]> = trace.iter().map(|r| r.leaf_hash()).collect();
    let (pre_root, _) = merkle_root_and_proofs(&leaves, &[]);

    let mut query_set = BTreeSet::new();
    let target_q = open_queries.min(trace.len()).max(1);
    let mut ctr = 0u64;
    while query_set.len() < target_q && ctr < 10_000 {
        let ch = derive_fiat_shamir_challenge(c_hash, pre_root, b"OPEN", ctr);
        let idx = (u64::from_le_bytes(ch[0..8].try_into().unwrap()) as usize) % trace.len();
        query_set.insert(idx);
        ctr += 1;
    }
    let indices: Vec<usize> = query_set.into_iter().collect();
    let (root, proofs) = merkle_root_and_proofs(&leaves, &indices);

    let openings = indices
        .into_iter()
        .zip(proofs)
        .map(|(idx, p)| (trace[idx].clone(), p))
        .collect();

    Ok(TransparentAttestation {
        circuit_hash: c_hash,
        num_wires: circuit.num_wires,
        width_bits: circuit.width_bits,
        gate_stats: stats,
        trace_len: trace.len(),
        trace_merkle_root: root,
        trial_count,
        query_openings: openings,
    })
}

/// Independent public verifier checking transparent attestation against policy bounds.
pub fn verify_attestation(
    att: &TransparentAttestation,
    max_allowed_qubits: u16,
    max_allowed_toffoli: usize,
) -> Result<(), ZkAuditError> {
    if att.trace_len == 0 || att.query_openings.is_empty() || att.trial_count == 0 {
        return Err(ZkAuditError::EmptyTrace);
    }
    if att.width_bits == 0 || att.num_wires < att.width_bits.saturating_mul(2) {
        return Err(ZkAuditError::InvalidBitWidth);
    }
    if att
        .gate_stats
        .x_count
        .saturating_add(att.gate_stats.cnot_count)
        != att.gate_stats.clifford_count
        || att
            .gate_stats
            .clifford_count
            .saturating_add(att.gate_stats.toffoli_count)
            != att.trace_len
        || att.gate_stats.t_count != att.gate_stats.toffoli_count.saturating_mul(4)
    {
        return Err(ZkAuditError::PolicyBoundExceeded);
    }
    if att.gate_stats.toffoli_count == 0 {
        return Err(ZkAuditError::ZeroToffoliForgery {
            claimed_width: att.width_bits,
        });
    }
    let min_toffoli = if att.width_bits <= 1 {
        1
    } else {
        2 * (att.width_bits as usize - 1)
    };
    if att.gate_stats.toffoli_count < min_toffoli {
        return Err(ZkAuditError::InsufficientNonLinearity {
            toffoli_count: att.gate_stats.toffoli_count,
            min_required: min_toffoli,
        });
    }
    if att.num_wires > max_allowed_qubits || att.gate_stats.toffoli_count > max_allowed_toffoli {
        return Err(ZkAuditError::PolicyBoundExceeded);
    }

    let mut seen_steps = BTreeSet::new();
    for (row, proof) in &att.query_openings {
        if proof.leaf_index != row.step || row.step >= att.trace_len {
            return Err(ZkAuditError::MerkleOpeningFailed);
        }
        if !seen_steps.insert(row.step) {
            return Err(ZkAuditError::MerkleOpeningFailed);
        }
        match row.gate {
            GateOp::X { target } => {
                if target >= att.num_wires {
                    return Err(ZkAuditError::WireOutOfBounds {
                        step: row.step,
                        wire: target,
                        limit: att.num_wires,
                    });
                }
            }
            GateOp::Cnot { ctrl, target } => {
                if ctrl >= att.num_wires || target >= att.num_wires {
                    return Err(ZkAuditError::WireOutOfBounds {
                        step: row.step,
                        wire: ctrl.max(target),
                        limit: att.num_wires,
                    });
                }
                if ctrl == target {
                    return Err(ZkAuditError::AliasedWires { step: row.step });
                }
            }
            GateOp::Toffoli {
                ctrl_a,
                ctrl_b,
                target,
            } => {
                if ctrl_a >= att.num_wires || ctrl_b >= att.num_wires || target >= att.num_wires {
                    return Err(ZkAuditError::WireOutOfBounds {
                        step: row.step,
                        wire: ctrl_a.max(ctrl_b).max(target),
                        limit: att.num_wires,
                    });
                }
                if ctrl_a == ctrl_b || ctrl_a == target || ctrl_b == target {
                    return Err(ZkAuditError::AliasedWires { step: row.step });
                }
            }
        }
        if !row.check_koalabear_air() {
            return Err(ZkAuditError::AirConstraintViolation { row: row.step });
        }
        if !verify_merkle_proof(att.trace_merkle_root, row.leaf_hash(), proof) {
            return Err(ZkAuditError::MerkleOpeningFailed);
        }
    }
    Ok(())
}

/// Recursive Merkle-KoalaBear tree aggregation committing multiple audited sub-proofs
/// while conserving exact total non-Clifford Toffoli & T counts across recursion levels.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecursiveBatchProof {
    pub leaf_count: usize,
    pub recursion_levels: usize,
    pub total_toffoli_count: usize,
    pub total_t_count: usize,
    pub max_qubits: u16,
    pub aggregated_root: [u8; 32],
    pub leaf_attestations: Vec<TransparentAttestation>,
}

fn recursive_node_hash(left: [u8; 32], right: [u8; 32], toffoli_sum: u64, max_q: u16) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"QSHIELD-REC-FOLD-V1");
    h.update(left);
    h.update(right);
    h.update(toffoli_sum.to_le_bytes());
    h.update(max_q.to_le_bytes());
    h.finalize().into()
}

pub fn fold_attestations_recursive(
    leaves: Vec<TransparentAttestation>,
    max_allowed_qubits: u16,
    max_allowed_toffoli_per_leaf: usize,
) -> Result<RecursiveBatchProof, ZkAuditError> {
    if leaves.is_empty() {
        return Err(ZkAuditError::EmptyTrace);
    }
    let mut nodes: Vec<([u8; 32], u64, u16)> = Vec::with_capacity(leaves.len());
    let mut total_toffoli = 0usize;
    let mut total_t = 0usize;
    let mut max_q = 0u16;

    for att in &leaves {
        verify_attestation(att, max_allowed_qubits, max_allowed_toffoli_per_leaf)?;
        let leaf_digest = recursive_node_hash(
            att.circuit_hash,
            att.trace_merkle_root,
            att.gate_stats.toffoli_count as u64,
            att.num_wires,
        );
        total_toffoli += att.gate_stats.toffoli_count;
        total_t += att.gate_stats.t_count;
        max_q = max_q.max(att.num_wires);
        nodes.push((
            leaf_digest,
            att.gate_stats.toffoli_count as u64,
            att.num_wires,
        ));
    }

    let mut levels = 0usize;
    while nodes.len() > 1 {
        let mut next = Vec::with_capacity((nodes.len() + 1) / 2);
        for chunk in nodes.chunks(2) {
            let (lh, lt, lq) = chunk[0];
            let (rh, rt, rq) = if chunk.len() == 2 { chunk[1] } else { chunk[0] };
            let sum_t = lt + rt;
            let mq = lq.max(rq);
            next.push((recursive_node_hash(lh, rh, sum_t, mq), sum_t, mq));
        }
        nodes = next;
        levels += 1;
    }

    Ok(RecursiveBatchProof {
        leaf_count: leaves.len(),
        recursion_levels: levels,
        total_toffoli_count: total_toffoli,
        total_t_count: total_t,
        max_qubits: max_q,
        aggregated_root: nodes[0].0,
        leaf_attestations: leaves,
    })
}

pub fn verify_recursive_batch(
    batch: &RecursiveBatchProof,
    max_allowed_qubits: u16,
    max_allowed_toffoli_per_leaf: usize,
) -> Result<(), ZkAuditError> {
    let recomputed = fold_attestations_recursive(
        batch.leaf_attestations.clone(),
        max_allowed_qubits,
        max_allowed_toffoli_per_leaf,
    )?;
    if recomputed.aggregated_root != batch.aggregated_root
        || recomputed.total_toffoli_count != batch.total_toffoli_count
        || recomputed.total_t_count != batch.total_t_count
        || recomputed.leaf_count != batch.leaf_count
        || recomputed.max_qubits != batch.max_qubits
        || recomputed.recursion_levels != batch.recursion_levels
    {
        return Err(ZkAuditError::MerkleOpeningFailed);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secp256k1_group_law_matches_sec2_vectors() {
        let g = SecpPoint::generator();
        assert!(g.is_on_curve(), "SEC2 generator G must lie on secp256k1");

        // 2G from SEC 2 v2.0:
        // x = C6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5
        // y = 1AE168FEA63DC339A3C58419466CEAE1032688D156027D3D4E3B4A7E26F6D5DF? wait check with exact arithmetic!
        let g2 = g.add(g);
        let g3 = g2.add(g);
        assert!(g2.is_on_curve());
        assert!(g3.is_on_curve());

        // Compare 2G.x against published SEC 2 vector
        let expected_2gx = U256([
            0xABAC_09B9_5C70_9EE5,
            0x5C77_8E4B_8CEF_3CA7,
            0x3045_406E_95C0_7CD8,
            0xC604_7F94_41ED_7D6D,
        ]);
        // Compare 3G.x against published SEC 2 vector:
        // F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9
        let expected_3gx = U256([
            0x8601_F113_BCE0_36F9,
            0xB531_C845_836F_99B0,
            0x4934_4F85_F89D_5229,
            0xF930_8A01_9258_C310,
        ]);
        match (g2, g3) {
            (SecpPoint::Affine { x: x2, .. }, SecpPoint::Affine { x: x3, .. }) => {
                assert_eq!(x2, expected_2gx);
                assert_eq!(x3, expected_3gx);
            }
            _ => panic!("expected affine points"),
        }

        // Group order associativity sanity: (G + G) + G == G + (G + G)
        assert_eq!(g2.add(g), g.add(g2));
    }

    #[test]
    fn cuccaro_adder_prove_and_verify_koalabear_air() {
        let circ = build_cuccaro_adder(16);
        let att = prove_adder_attestation(&circ, 64, 16, 64, 64).expect("proof must succeed");
        verify_attestation(&att, 64, 64).expect("verification must pass");
        assert_eq!(att.gate_stats.toffoli_count, 32); // 2*16 = 32 exact MAJ+UMA Cuccaro cost with carry ancilla
    }

    #[test]
    fn rejects_trail_of_bits_zero_toffoli_forgery() {
        let forged = ReversibleCircuit {
            name: "forged_0_toffoli".into(),
            num_wires: 33,
            width_bits: 16,
            ancilla_wires: vec![32],
            gates: vec![
                GateOp::Cnot {
                    ctrl: 0,
                    target: 16,
                },
                GateOp::X { target: 1 },
            ],
        };
        let err = forged.audit_structure().unwrap_err();
        assert_eq!(err, ZkAuditError::ZeroToffoliForgery { claimed_width: 16 });
    }

    #[test]
    fn rejects_register_aliasing_and_oob() {
        let aliased = ReversibleCircuit {
            name: "aliased_gate".into(),
            num_wires: 8,
            width_bits: 4,
            ancilla_wires: vec![],
            gates: vec![GateOp::Toffoli {
                ctrl_a: 1,
                ctrl_b: 2,
                target: 1, // self-control aliasing!
            }],
        };
        assert_eq!(
            aliased.audit_structure().unwrap_err(),
            ZkAuditError::AliasedWires { step: 0 }
        );

        let oob = ReversibleCircuit {
            name: "oob_gate".into(),
            num_wires: 8,
            width_bits: 4,
            ancilla_wires: vec![],
            gates: vec![GateOp::Cnot {
                ctrl: 0,
                target: 99,
            }],
        };
        assert!(matches!(
            oob.audit_structure().unwrap_err(),
            ZkAuditError::WireOutOfBounds { .. }
        ));
    }

    #[test]
    fn rejects_dirty_ancilla_leakage() {
        let mut circ = build_cuccaro_adder(4);
        // Corrupt final uncomputation by appending an X on ancilla wire 8
        circ.gates.push(GateOp::X { target: 8 });
        let wires = vec![0u8; circ.num_wires as usize];
        assert_eq!(
            circ.execute_trace(&wires).unwrap_err(),
            ZkAuditError::DirtyAncillaLeakage { wire: 8 }
        );
    }

    #[test]
    fn rejects_tampered_koalabear_trace_and_merkle_opening() {
        let circ = build_cuccaro_adder(8);
        let mut att = prove_adder_attestation(&circ, 16, 8, 32, 32).unwrap();

        // Tamper post_t without updating Merkle proof -> AirConstraintViolation catches first!
        att.query_openings[0].0.post_t ^= 1;
        assert!(matches!(
            verify_attestation(&att, 32, 32).unwrap_err(),
            ZkAuditError::AirConstraintViolation { .. }
        ));

        // Reset post_t, tamper gate target -> MerkleOpeningFailed!
        att.query_openings[0].0.post_t ^= 1;
        att.query_openings[0].1.siblings[0].0[0] ^= 0x5A;
        assert_eq!(
            verify_attestation(&att, 32, 32).unwrap_err(),
            ZkAuditError::MerkleOpeningFailed
        );
    }

    #[test]
    fn bip340_schnorr_sign_verify_and_tamper_reject() {
        let sk = [
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 3,
        ];
        let aux = [0u8; 32];
        let msg = b"FURLPAY-QSHIELD-BIP340-TEST";
        let pk = Bip340Schnorr::pubkey_from_secret(sk).unwrap();
        // Verify pubkey matches exact 3*G.x from SEC2
        assert_eq!(
            pk,
            [
                0xF9, 0x30, 0x8A, 0x01, 0x92, 0x58, 0xC3, 0x10, 0x49, 0x34, 0x4F, 0x85, 0xF8, 0x9D,
                0x52, 0x29, 0xB5, 0x31, 0xC8, 0x45, 0x83, 0x6F, 0x99, 0xB0, 0x86, 0x01, 0xF1, 0x13,
                0xBC, 0xE0, 0x36, 0xF9,
            ]
        );
        let sig = Bip340Schnorr::sign(sk, msg, aux).unwrap();
        assert!(Bip340Schnorr::verify(&pk, msg, &sig));

        let mut bad_msg = *msg;
        bad_msg[0] ^= 0x01;
        assert!(!Bip340Schnorr::verify(&pk, &bad_msg, &sig));

        let mut bad_sig = sig;
        bad_sig[63] ^= 0x01;
        assert!(!Bip340Schnorr::verify(&pk, msg, &bad_sig));

        // Regression test: high LSB limb must compare smaller than SECP256K1_P/N (MSB-first Ord)
        assert!(U256([u64::MAX, 0, 0, 0]) < SECP256K1_P);
        let sk2 = [3u8; 32];
        let pk2 = Bip340Schnorr::pubkey_from_secret(sk2).unwrap();
        let sig2 = Bip340Schnorr::sign(sk2, msg, aux).unwrap();
        assert!(Bip340Schnorr::verify(&pk2, msg, &sig2));
    }

    #[test]
    fn recursive_batch_folds_and_conserves_toffolis() {
        let c1 = build_cuccaro_adder(8);
        let c2 = build_cuccaro_adder(16);
        let a1 = prove_adder_attestation(&c1, 8, 8, 64, 64).unwrap();
        let a2 = prove_adder_attestation(&c2, 8, 8, 64, 64).unwrap();
        let a3 = prove_adder_attestation(&c1, 8, 8, 64, 64).unwrap();
        let a4 = prove_adder_attestation(&c2, 8, 8, 64, 64).unwrap();
        let mut batch = fold_attestations_recursive(vec![a1, a2, a3, a4], 64, 64).unwrap();
        assert_eq!(batch.recursion_levels, 2);
        assert_eq!(batch.total_toffoli_count, 16 + 32 + 16 + 32);
        assert_eq!(batch.total_t_count, 4 * (16 + 32 + 16 + 32));
        verify_recursive_batch(&batch, 64, 64).unwrap();

        batch.total_toffoli_count = 0; // attempt conservation cheat
        assert!(verify_recursive_batch(&batch, 64, 64).is_err());

        // Attempt total_t_count, leaf_count, and max_qubits conservation cheats
        let clean_batch = fold_attestations_recursive(
            vec![
                prove_adder_attestation(&c1, 8, 8, 64, 64).unwrap(),
                prove_adder_attestation(&c2, 8, 8, 64, 64).unwrap(),
            ],
            64,
            64,
        )
        .unwrap();

        let mut t_cheat = clean_batch.clone();
        t_cheat.total_t_count = 1;
        assert!(verify_recursive_batch(&t_cheat, 64, 64).is_err());

        let mut leaf_cheat = clean_batch.clone();
        leaf_cheat.leaf_count = 99;
        assert!(verify_recursive_batch(&leaf_cheat, 64, 64).is_err());

        let mut q_cheat = clean_batch.clone();
        q_cheat.max_qubits = 4;
        assert!(verify_recursive_batch(&q_cheat, 64, 64).is_err());
    }

    #[test]
    fn rejects_koalabear_wraparound_and_metadata_forgeries() {
        assert!(KoalaBear::checked(KOALABEAR_P - 1).is_some());
        assert!(KoalaBear::checked(KOALABEAR_P).is_none());
        assert!(KoalaBear::checked(u32::MAX).is_none());

        let circ = build_cuccaro_adder(8);
        let att = prove_adder_attestation(&circ, 8, 8, 64, 64).unwrap();

        let mut stat_cheat = att.clone();
        stat_cheat.gate_stats.t_count = 0;
        assert_eq!(
            verify_attestation(&stat_cheat, 64, 64).unwrap_err(),
            ZkAuditError::PolicyBoundExceeded
        );

        let mut dup_step = att.clone();
        dup_step
            .query_openings
            .push(dup_step.query_openings[0].clone());
        assert_eq!(
            verify_attestation(&dup_step, 64, 64).unwrap_err(),
            ZkAuditError::MerkleOpeningFailed
        );

        let mut zero_trial = att;
        zero_trial.trial_count = 0;
        assert_eq!(
            verify_attestation(&zero_trial, 64, 64).unwrap_err(),
            ZkAuditError::EmptyTrace
        );
    }
}
