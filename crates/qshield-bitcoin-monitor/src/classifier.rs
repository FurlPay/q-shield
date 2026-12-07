use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Classification of Bitcoin ScriptPubKey types by quantum public-key exposure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptExposureType {
    P2pk,
    P2tr,
    P2ms,
    P2pkh,
    P2wpkh,
    P2sh,
    P2wsh,
    P2mrResearch,
    OpReturnOrUnspendable,
    NonStandard,
}

impl ScriptExposureType {
    /// True if raw EC/Schnorr public-key material is visible in the output ScriptPubKey at rest.
    pub const fn is_exposed_at_rest(self) -> bool {
        matches!(self, Self::P2pk | Self::P2tr | Self::P2ms)
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::P2pk => "P2PK",
            Self::P2tr => "P2TR",
            Self::P2ms => "P2MS",
            Self::P2pkh => "P2PKH",
            Self::P2wpkh => "P2WPKH",
            Self::P2sh => "P2SH",
            Self::P2wsh => "P2WSH",
            Self::P2mrResearch => "P2MR_RESEARCH",
            Self::OpReturnOrUnspendable => "OP_RETURN",
            Self::NonStandard => "NON_STANDARD",
        }
    }

    /// Reference rule number aligning with Q-SHIELD's Bitcoin quantum-exposure taxonomy (015..022).
    pub const fn rule_id(self) -> &'static str {
        match self {
            Self::P2pk => "015",
            Self::P2pkh | Self::P2wpkh => "016",
            Self::P2tr => "019",
            Self::P2ms => "020",
            Self::P2sh | Self::P2wsh => "021",
            Self::P2mrResearch | Self::OpReturnOrUnspendable | Self::NonStandard => "000",
        }
    }
}

/// Three primary Bitcoin exposure monitoring buckets separating Taproot structural, legacy P2PK/P2MS,
/// and operational address reuse cleanly (matching Glassnode / ChainQuery / BTC.network distinctions).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExposureCategory {
    P2trStructural,
    P2pkLegacy,
    AddressReuse,
    NotExposed,
}

impl ExposureCategory {
    pub const fn label(self) -> &'static str {
        match self {
            Self::P2trStructural => "P2TR_STRUCTURAL",
            Self::P2pkLegacy => "P2PK_LEGACY",
            Self::AddressReuse => "ADDRESS_REUSE",
            Self::NotExposed => "NOT_EXPOSED",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptClassification {
    pub script_type: ScriptExposureType,
    pub exposed_at_rest: bool,
    pub rule_id: &'static str,
    pub extracted_pubkeys_hex: Vec<String>,
    pub script_hash_hex: Option<String>,
}

pub fn decode_hex(input: &str) -> Option<Vec<u8>> {
    let s = input.trim();
    if s.is_empty() {
        return Some(Vec::new());
    }
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char).to_digit(16)? as u8;
        let lo = (bytes[i + 1] as char).to_digit(16)? as u8;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

pub fn encode_hex(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for &b in data {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn is_valid_secp256k1_pubkey_encoding(bytes: &[u8]) -> bool {
    match bytes.len() {
        33 => matches!(bytes[0], 0x02 | 0x03),
        65 => bytes[0] == 0x04,
        _ => false,
    }
}

/// Canonicalizes a Bitcoin ScriptPubKey into exposure classification & extracted public keys.
pub fn classify_script_pubkey(script: &[u8]) -> ScriptClassification {
    // 1. P2TR (BIP-341): OP_1 (0x51) OP_PUSHBYTES_32 (0x20) <32-byte x-only key>
    if script.len() == 34 && script[0] == 0x51 && script[1] == 0x20 {
        return ScriptClassification {
            script_type: ScriptExposureType::P2tr,
            exposed_at_rest: true,
            rule_id: "019",
            extracted_pubkeys_hex: vec![encode_hex(&script[2..34])],
            script_hash_hex: None,
        };
    }

    // 2. Research BIP-360 P2MR check (witness v2 commitment-only: OP_2 0x20 <32-byte merkle root>)
    if script.len() == 34 && script[0] == 0x52 && script[1] == 0x20 {
        return ScriptClassification {
            script_type: ScriptExposureType::P2mrResearch,
            exposed_at_rest: false,
            rule_id: "000",
            extracted_pubkeys_hex: vec![],
            script_hash_hex: Some(encode_hex(&script[2..34])),
        };
    }

    // 3. P2WPKH: OP_0 (0x00) OP_PUSHBYTES_20 (0x14) <20-byte hash160(pubkey)>
    if script.len() == 22 && script[0] == 0x00 && script[1] == 0x14 {
        return ScriptClassification {
            script_type: ScriptExposureType::P2wpkh,
            exposed_at_rest: false,
            rule_id: "016",
            extracted_pubkeys_hex: vec![],
            script_hash_hex: Some(encode_hex(&script[2..22])),
        };
    }

    // 4. P2WSH: OP_0 (0x00) OP_PUSHBYTES_32 (0x20) <32-byte sha256(witnessScript)>
    if script.len() == 34 && script[0] == 0x00 && script[1] == 0x20 {
        return ScriptClassification {
            script_type: ScriptExposureType::P2wsh,
            exposed_at_rest: false,
            rule_id: "021",
            extracted_pubkeys_hex: vec![],
            script_hash_hex: Some(encode_hex(&script[2..34])),
        };
    }

    // 5. P2PKH: OP_DUP (76) OP_HASH160 (a9) 0x14 <20B> OP_EQUALVERIFY (88) OP_CHECKSIG (ac)
    if script.len() == 25
        && script[0] == 0x76
        && script[1] == 0xa9
        && script[2] == 0x14
        && script[23] == 0x88
        && script[24] == 0xac
    {
        return ScriptClassification {
            script_type: ScriptExposureType::P2pkh,
            exposed_at_rest: false,
            rule_id: "016",
            extracted_pubkeys_hex: vec![],
            script_hash_hex: Some(encode_hex(&script[3..23])),
        };
    }

    // 6. P2SH: OP_HASH160 (a9) 0x14 <20B> OP_EQUAL (87)
    if script.len() == 23 && script[0] == 0xa9 && script[1] == 0x14 && script[22] == 0x87 {
        return ScriptClassification {
            script_type: ScriptExposureType::P2sh,
            exposed_at_rest: false,
            rule_id: "021",
            extracted_pubkeys_hex: vec![],
            script_hash_hex: Some(encode_hex(&script[2..22])),
        };
    }

    // 7. P2PK (compressed 33B or uncompressed 65B): <len> <pubkey> OP_CHECKSIG (ac)
    if ((script.len() == 35 && script[0] == 33) || (script.len() == 67 && script[0] == 65))
        && *script.last().unwrap_or(&0) == 0xac
    {
        let pk = &script[1..script.len() - 1];
        if is_valid_secp256k1_pubkey_encoding(pk) {
            return ScriptClassification {
                script_type: ScriptExposureType::P2pk,
                exposed_at_rest: true,
                rule_id: "015",
                extracted_pubkeys_hex: vec![encode_hex(pk)],
                script_hash_hex: None,
            };
        }
    }

    // 8. OP_RETURN unspendable data carrier
    if !script.is_empty() && script[0] == 0x6a {
        return ScriptClassification {
            script_type: ScriptExposureType::OpReturnOrUnspendable,
            exposed_at_rest: false,
            rule_id: "000",
            extracted_pubkeys_hex: vec![],
            script_hash_hex: None,
        };
    }

    // 9. P2MS (bare multisig): OP_1..OP_16 <pk_1>..<pk_n> OP_1..OP_16 OP_CHECKMULTISIG (0xae)
    if script.len() >= 37
        && (0x51..=0x60).contains(&script[0])
        && *script.last().unwrap_or(&0) == 0xae
        && let Some(keys) = parse_bare_multisig_pubkeys(script)
    {
        return ScriptClassification {
            script_type: ScriptExposureType::P2ms,
            exposed_at_rest: true,
            rule_id: "020",
            extracted_pubkeys_hex: keys,
            script_hash_hex: None,
        };
    }

    ScriptClassification {
        script_type: ScriptExposureType::NonStandard,
        exposed_at_rest: false,
        rule_id: "000",
        extracted_pubkeys_hex: vec![],
        script_hash_hex: None,
    }
}

fn parse_bare_multisig_pubkeys(script: &[u8]) -> Option<Vec<String>> {
    if script.len() < 4 || *script.last()? != 0xae {
        return None;
    }
    let m_op = script[0];
    if !(0x51..=0x60).contains(&m_op) {
        return None;
    }
    let n_op = script[script.len() - 2];
    if !(0x51..=0x60).contains(&n_op) {
        return None;
    }
    let m = (m_op - 0x50) as usize;
    let n = (n_op - 0x50) as usize;
    if m == 0 || m > n {
        return None;
    }

    let mut pos = 1usize;
    let end = script.len() - 2;
    let mut keys = Vec::new();
    while pos < end {
        let len = script[pos] as usize;
        pos += 1;
        if (len != 33 && len != 65) || pos + len > end {
            return None;
        }
        let pk = &script[pos..pos + len];
        if !is_valid_secp256k1_pubkey_encoding(pk) {
            return None;
        }
        keys.push(encode_hex(pk));
        pos += len;
    }

    if pos == end && keys.len() == n {
        Some(keys)
    } else {
        None
    }
}

/// Scans spending witness/scriptSig items for revealed secp256k1 public keys (33B/65B)
/// or embedded multisig keys in witnessScript/redeemScript (Rules 016 & 021).
pub fn extract_revealed_pubkeys_from_spend(
    script_sig_hex: Option<&str>,
    witness_hex: &[String],
) -> Vec<String> {
    let mut found = Vec::new();

    for item in witness_hex {
        if let Some(raw) = decode_hex(item) {
            if is_valid_secp256k1_pubkey_encoding(&raw) {
                found.push(encode_hex(&raw));
            } else {
                // Witness script (Rule 021) may contain P2PK or bare multisig / CHECKSIG pushdata
                scan_script_pushes_for_pubkeys(&raw, &mut found);
            }
        }
    }

    if let Some(ss_hex) = script_sig_hex
        && let Some(raw_ss) = decode_hex(ss_hex)
    {
        scan_script_pushes_for_pubkeys(&raw_ss, &mut found);
    }

    found.sort();
    found.dedup();
    found
}

fn scan_script_pushes_for_pubkeys(script: &[u8], out: &mut Vec<String>) {
    let mut i = 0usize;
    while i < script.len() {
        let op = script[i];
        i += 1;
        if (1..=75).contains(&op) {
            let len = op as usize;
            if i + len <= script.len() {
                let slice = &script[i..i + len];
                if is_valid_secp256k1_pubkey_encoding(slice) {
                    out.push(encode_hex(slice));
                }
                // Check if slice itself is a redeemScript/witnessScript containing embedded pubkeys
                if len >= 35 && slice.contains(&0xac) {
                    let cls = classify_script_pubkey(slice);
                    out.extend(cls.extracted_pubkeys_hex);
                }
            }
            i = i.saturating_add(len);
        } else if op == 0x4c && i < script.len() {
            let len = script[i] as usize;
            i += 1 + len;
        } else if op == 0x4d && i + 1 < script.len() {
            let len = u16::from_le_bytes([script[i], script[i + 1]]) as usize;
            i += 2 + len;
        } else if op == 0x4e && i + 3 < script.len() {
            let len = u32::from_le_bytes([script[i], script[i + 1], script[i + 2], script[i + 3]])
                as usize;
            i += 4usize.saturating_add(len);
        }
    }
}

/// Normalizes a full compressed/uncompressed secp256k1 pubkey or x-only key into a canonical
/// 32-byte x-coordinate identity key for cross-address reuse detection (P2PKH + P2TR reuse, Rule 022).
pub fn canonical_x_only_key(pubkey_hex: &str) -> String {
    let norm = pubkey_hex.trim().to_ascii_lowercase();
    if let Some(raw) = decode_hex(&norm) {
        if raw.len() == 32 {
            return norm;
        }
        if (raw.len() == 33 || raw.len() == 65) && is_valid_secp256k1_pubkey_encoding(&raw) {
            return encode_hex(&raw[1..33]);
        }
    }
    let digest = Sha256::digest(norm.as_bytes());
    encode_hex(&digest)
}

// ---- R4 Phase 1: x-only output-key curve validity (BIP-341) ----------------

/// Curve-membership outcome for a syntactically valid P2TR witness program.
/// This is an accounting axis only: `ScriptExposureType::P2tr` is never
/// downgraded by it, because structural exposure is a property of the output
/// key's public visibility, not of its curve validity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum P2trSpendability {
    NotP2tr,
    ValidOutputKey,
    ProvablyUnspendable,
}

/// True when `q` is the x-coordinate of a valid secp256k1 point.
fn x_only_key_lifts(q: [u8; 32]) -> bool {
    secp256k1::XOnlyPublicKey::from_slice(&q).is_ok()
}

/// Classify a P2TR scriptPubKey by output-key curve validity.
pub fn classify_p2tr_spendability(script: &[u8]) -> P2trSpendability {
    if script.len() != 34 || script[0] != 0x51 || script[1] != 0x20 {
        return P2trSpendability::NotP2tr;
    }
    let mut q = [0u8; 32];
    q.copy_from_slice(&script[2..34]);
    if x_only_key_lifts(q) {
        P2trSpendability::ValidOutputKey
    } else {
        P2trSpendability::ProvablyUnspendable
    }
}

#[cfg(test)]
mod r4_phase1_tests {
    use super::*;

    fn script_from_q(q: &[u8; 32]) -> Vec<u8> {
        let mut s = vec![0x51u8, 0x20];
        s.extend_from_slice(q);
        s
    }

    // Test A: an x-coordinate that does not lift is provably unspendable,
    // while the script type remains P2TR (structural exposure preserved).
    #[test]
    fn invalid_x_only_key_is_provably_unspendable() {
        let mut bad = None;
        for i in 1u8..=64 {
            let mut q = [0u8; 32];
            q[31] = i;
            if secp256k1::XOnlyPublicKey::from_slice(&q).is_err() {
                bad = Some(q);
                break;
            }
        }
        let q = bad.expect("a non-lifting x-coordinate exists");
        let s = script_from_q(&q);
        assert_eq!(
            classify_p2tr_spendability(&s),
            P2trSpendability::ProvablyUnspendable,
            "non-lifting x must be flagged unspendable"
        );
        let c = classify_script_pubkey(&s);
        assert_eq!(c.script_type, ScriptExposureType::P2tr);
        assert!(
            c.exposed_at_rest,
            "structural exposure must NOT be downgraded"
        );
    }
}

// ---- Test B: BIP-341 NUMS-derived Taproot output key ----------------------
#[cfg(test)]
mod r4_phase1_nums_tests {
    use super::*;
    use secp256k1::{Parity, PublicKey, Scalar, Secp256k1, XOnlyPublicKey};
    use sha2::{Digest, Sha256};

    // BIP-341 canonical NUMS point H = lift_x(50929b74...).
    const H_BYTES: [u8; 32] = [
        0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a,
        0x5e, 0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80,
        0x3a, 0xc0,
    ];

    fn tap_tweak(p_x: &XOnlyPublicKey) -> Scalar {
        let tag = Sha256::digest(b"TapTweak");
        let mut h = Sha256::new();
        h.update(tag);
        h.update(tag);
        h.update(p_x.serialize());
        Scalar::from_be_bytes(h.finalize().into()).expect("tweak < n")
    }

    #[test]
    fn nums_internal_key_output_remains_structurally_exposed() {
        let secp = Secp256k1::verification_only();
        // Disclosed, deterministic, test-only NUMS offset r = 1.
        let r = Scalar::from_be_bytes({
            let mut b = [0u8; 32];
            b[31] = 1;
            b
        })
        .expect("r");

        let h = XOnlyPublicKey::from_slice(&H_BYTES).expect("BIP-341 H lifts");
        let p_full = PublicKey::from_x_only_public_key(h, Parity::Even)
            .add_exp_tweak(&secp, &r)
            .expect("P = H + rG");
        let (p_x, _) = p_full.x_only_public_key();

        // No script tree: t = H_TapTweak(x(P)), Q = P + tG.
        let t = tap_tweak(&p_x);
        let (q, _parity) = p_x.add_tweak(&secp, &t).expect("Q = P + tG");

        assert!(
            x_only_key_lifts(q.serialize()),
            "NUMS-derived Q must be a valid curve point"
        );
        let mut script = vec![0x51u8, 0x20];
        script.extend_from_slice(&q.serialize());
        assert_eq!(
            classify_p2tr_spendability(&script),
            P2trSpendability::ValidOutputKey
        );
        let c = classify_script_pubkey(&script);
        assert_eq!(c.script_type, ScriptExposureType::P2tr);
        assert!(
            c.exposed_at_rest,
            "NUMS internal key must NOT downgrade exposure"
        );
        println!("P={} Q={}", hex(&p_x.serialize()), hex(&q.serialize()));
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}

// ---- R4 Phase 1: satoshi accounting with conservation invariants ----------
/// Satoshi ledger keeping structural exposure independent of spendability.
/// Every output is recorded exactly once; nothing is silently dropped.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExposureLedger {
    pub total_observed_sats: u64,
    pub p2tr_structural_sats: u64,
    pub p2tr_spendable_sats: u64,
    pub p2tr_unspendable_sats: u64,
    pub non_p2tr_sats: u64,
}

impl ExposureLedger {
    /// Record one output. `value_sats` is preserved verbatim in every bucket
    /// that applies; the buckets partition the total, so nothing is lost.
    pub fn record(&mut self, script: &[u8], value_sats: u64) {
        self.total_observed_sats = self.total_observed_sats.saturating_add(value_sats);
        match classify_p2tr_spendability(script) {
            P2trSpendability::NotP2tr => {
                self.non_p2tr_sats = self.non_p2tr_sats.saturating_add(value_sats);
            }
            P2trSpendability::ValidOutputKey => {
                self.p2tr_structural_sats = self.p2tr_structural_sats.saturating_add(value_sats);
                self.p2tr_spendable_sats = self.p2tr_spendable_sats.saturating_add(value_sats);
            }
            P2trSpendability::ProvablyUnspendable => {
                self.p2tr_structural_sats = self.p2tr_structural_sats.saturating_add(value_sats);
                self.p2tr_unspendable_sats = self.p2tr_unspendable_sats.saturating_add(value_sats);
            }
        }
    }

    /// Both conservation laws must hold at all times.
    pub fn is_conserved(&self) -> bool {
        self.total_observed_sats == self.p2tr_structural_sats.saturating_add(self.non_p2tr_sats)
            && self.p2tr_structural_sats
                == self
                    .p2tr_spendable_sats
                    .saturating_add(self.p2tr_unspendable_sats)
    }
}

#[cfg(test)]
mod r4_phase1_accounting_tests {
    use super::*;

    fn valid_q() -> [u8; 32] {
        let mut q = [0u8; 32];
        for i in 1u8..=64 {
            q[31] = i;
            if secp256k1::XOnlyPublicKey::from_slice(&q).is_ok() {
                return q;
            }
        }
        panic!("no lifting x found");
    }

    fn bad_q() -> [u8; 32] {
        let mut q = [0u8; 32];
        for i in 1u8..=64 {
            q[31] = i;
            if secp256k1::XOnlyPublicKey::from_slice(&q).is_err() {
                return q;
            }
        }
        panic!("no non-lifting x found");
    }

    fn p2tr(q: &[u8; 32]) -> Vec<u8> {
        let mut s = vec![0x51u8, 0x20];
        s.extend_from_slice(q);
        s
    }

    #[test]
    fn conservation_holds_and_nothing_is_dropped() {
        let mut ledger = ExposureLedger::default();
        ledger.record(&p2tr(&valid_q()), 50_000_000); // 0.5 BTC spendable
        ledger.record(&p2tr(&bad_q()), 12_345); // unspendable, must survive
        ledger.record(&[0x6a], 0); // OP_RETURN
        let p2pkh = [
            0x76u8, 0xa9, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0xac,
        ];
        ledger.record(&p2pkh, 7_000_000);

        assert_eq!(ledger.total_observed_sats, 57_012_345);
        assert_eq!(ledger.p2tr_structural_sats, 50_012_345);
        assert_eq!(ledger.p2tr_spendable_sats, 50_000_000);
        assert_eq!(ledger.p2tr_unspendable_sats, 12_345);
        assert_eq!(ledger.non_p2tr_sats, 7_000_000);
        assert!(ledger.is_conserved());
    }

    #[test]
    fn unspendable_p2tr_still_counts_as_structurally_exposed() {
        let ledger_parts = {
            let mut l = ExposureLedger::default();
            l.record(&p2tr(&bad_q()), 999);
            l
        };
        assert_eq!(ledger_parts.p2tr_structural_sats, 999);
        assert_eq!(ledger_parts.p2tr_unspendable_sats, 999);
        assert_eq!(ledger_parts.p2tr_spendable_sats, 0);
        assert!(ledger_parts.is_conserved());
    }
}

// ---- Official BIP-341 wallet test vector (scriptPubKey case 1) ------------
#[cfg(test)]
mod r4_phase1_bip341_vector {
    use super::*;
    use secp256k1::{Scalar, Secp256k1, XOnlyPublicKey};
    use sha2::{Digest, Sha256};

    fn a32(s: &str) -> [u8; 32] {
        let v = decode_hex(s).expect("hex");
        let mut a = [0u8; 32];
        a.copy_from_slice(&v);
        a
    }

    // https://github.com/bitcoin/bips/blob/master/bip-0341/wallet-test-vectors.json
    const P: &str = "d6889cb081036e0faefa3a35157ad71086b123b2b144b649798b494c300a961d";
    const Q: &str = "53a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343";
    const SPK: &str = "512053a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343";

    #[test]
    fn official_bip341_wallet_vector_matches() {
        let secp = Secp256k1::verification_only();
        let p = XOnlyPublicKey::from_slice(&a32(P)).expect("P lifts");
        // No merkle root: t = H_TapTweak(x(P)).
        let tag = Sha256::digest(b"TapTweak");
        let mut h = Sha256::new();
        h.update(tag);
        h.update(tag);
        h.update(p.serialize());
        let t = Scalar::from_be_bytes(h.finalize().into()).expect("t < n");
        let (q, _parity) = p.add_tweak(&secp, &t).expect("Q = P + tG");
        assert_eq!(encode_hex(&q.serialize()), Q, "output key mismatch");

        let mut spk = vec![0x51u8, 0x20];
        spk.extend_from_slice(&q.serialize());
        assert_eq!(encode_hex(&spk), SPK, "scriptPubKey mismatch");

        let cls = classify_script_pubkey(&spk);
        assert_eq!(cls.script_type, ScriptExposureType::P2tr);
        assert!(cls.exposed_at_rest);
        assert_eq!(
            classify_p2tr_spendability(&spk),
            P2trSpendability::ValidOutputKey
        );
    }
}

// ---- R4 Phase 2: additive adversarial edge-case tests ---------------------
#[cfg(test)]
mod r4_phase2_edge_cases {
    use super::*;
    use secp256k1::{Parity, PublicKey, Scalar, Secp256k1, XOnlyPublicKey};

    const N_HEX: &str = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";

    fn a32(s: &str) -> [u8; 32] {
        let v = decode_hex(s).expect("hex");
        let mut a = [0u8; 32];
        a.copy_from_slice(&v);
        a
    }

    fn valid_x() -> [u8; 32] {
        let mut q = [0u8; 32];
        for i in 1u8..=64 {
            q[31] = i;
            if XOnlyPublicKey::from_slice(&q).is_ok() {
                return q;
            }
        }
        panic!("no lifting x");
    }

    fn bad_x() -> [u8; 32] {
        let mut q = [0u8; 32];
        for i in 1u8..=64 {
            q[31] = i;
            if XOnlyPublicKey::from_slice(&q).is_err() {
                return q;
            }
        }
        panic!("no non-lifting x");
    }

    // A. Invalid tweak scalar: n and n+1 must be rejected, not reduced.
    #[test]
    fn tweak_scalar_out_of_range_is_rejected() {
        assert!(
            Scalar::from_be_bytes(a32(N_HEX)).is_err(),
            "t = n must be rejected"
        );
        let mut np1 = a32(N_HEX);
        np1[31] = 0x42;
        assert!(
            Scalar::from_be_bytes(np1).is_err(),
            "t > n must be rejected"
        );
        let one = Scalar::from_be_bytes(a32(&format!("{:0>64}", "1"))).expect("t = 1");
        assert!(
            Scalar::from_be_bytes(a32(N_HEX)).is_err(),
            "no silent reduction (t=1 ok, synthetic)"
        );
        let _ = one;
    }

    // B. Zero tweak leaves the x-coordinate unchanged.
    #[test]
    fn zero_tweak_preserves_x_only_key() {
        let secp = Secp256k1::verification_only();
        let p = XOnlyPublicKey::from_slice(&valid_x()).expect("p");
        let zero = Scalar::from_be_bytes([0u8; 32]).expect("t = 0");
        let (q, parity) = p.add_tweak(&secp, &zero).expect("zero tweak allowed");
        assert_eq!(q.serialize(), p.serialize(), "x unchanged for t = 0");
        assert_eq!(parity, Parity::Even);
    }

    // C. Point at infinity: P + (-P) must error, never panic or serialize.
    #[test]
    fn infinity_from_inverse_points_is_an_error() {
        let secp = Secp256k1::verification_only();
        let p = XOnlyPublicKey::from_slice(&valid_x()).expect("p");
        let full = PublicKey::from_x_only_public_key(p, Parity::Even);
        let neg = full.negate(&secp);
        assert!(
            full.combine(&neg).is_err(),
            "P + (-P) must not produce a point"
        );
    }

    // D. Malformed P2TR scripts are not classified as P2TR.
    #[test]
    fn malformed_p2tr_scripts_are_not_p2tr() {
        let mut long = vec![0x51u8, 0x20];
        long.extend_from_slice(&[0u8; 33]); // 35 bytes
        assert_ne!(
            classify_script_pubkey(&long).script_type,
            ScriptExposureType::P2tr
        );

        let mut short = vec![0x51u8, 0x1f];
        short.extend_from_slice(&[0u8; 31]); // OP_1 PUSH31
        assert_ne!(
            classify_script_pubkey(&short).script_type,
            ScriptExposureType::P2tr
        );

        let truncated = vec![0x51u8, 0x20, 0x01, 0x02, 0x03];
        assert_ne!(
            classify_script_pubkey(&truncated).script_type,
            ScriptExposureType::P2tr
        );
        assert_eq!(
            classify_p2tr_spendability(&truncated),
            P2trSpendability::NotP2tr
        );

        let mut bad = vec![0x51u8, 0x20];
        bad.extend_from_slice(&bad_x());
        let cls = classify_script_pubkey(&bad);
        assert_eq!(cls.script_type, ScriptExposureType::P2tr);
        assert!(cls.exposed_at_rest);
        assert_eq!(
            classify_p2tr_spendability(&bad),
            P2trSpendability::ProvablyUnspendable
        );
    }

    // E. Witness v2 (P2MR research) must not be confused with P2TR.
    #[test]
    fn witness_v2_is_not_p2tr() {
        let mut p2mr = vec![0x52u8, 0x20];
        p2mr.extend_from_slice(&[0x11u8; 32]);
        assert_eq!(
            classify_script_pubkey(&p2mr).script_type,
            ScriptExposureType::P2mrResearch
        );
        assert_eq!(classify_p2tr_spendability(&p2mr), P2trSpendability::NotP2tr);
    }
}

// ---- R4 Phase 2: F-2 / F-3 investigation fixtures (documenting current behaviour) ----
#[cfg(test)]
mod r4_phase2_findings {
    use super::*;

    fn compressed_key(seed: u8) -> Vec<u8> {
        let mut k = vec![0x02u8];
        k.extend_from_slice(&[seed; 32]);
        k
    }

    // F-2(a): a pushed P2PK script IS extracted (contains 0xac, classifies as P2pk).
    #[test]
    fn f2_pushed_p2pk_script_is_extracted() {
        let key = compressed_key(0x11);
        let mut p2pk = vec![0x21u8];
        p2pk.extend_from_slice(&key);
        p2pk.push(0xac);
        let mut script = vec![p2pk.len() as u8];
        script.extend_from_slice(&p2pk);
        let mut out = Vec::new();
        scan_script_pushes_for_pubkeys(&script, &mut out);
        assert!(
            out.contains(&encode_hex(&key)),
            "P2PK push should be extracted"
        );
    }

    // F-2(b): a pushed P2MS script is NOT extracted - it ends 0xae, so the
    // `contains(&0xac)` gate rejects it even though it is a real multisig script.
    #[test]
    fn f2_pushed_multisig_script_is_missed() {
        let k1 = compressed_key(0x21);
        let k2 = compressed_key(0x22);
        let mut p2ms = vec![0x51u8, 0x21];
        p2ms.extend_from_slice(&k1);
        p2ms.push(0x21);
        p2ms.extend_from_slice(&k2);
        p2ms.extend_from_slice(&[0x52, 0xae]);
        assert!(!p2ms.contains(&0xac), "fixture must not contain 0xac");
        let mut script = vec![p2ms.len() as u8];
        script.extend_from_slice(&p2ms);
        let mut out = Vec::new();
        scan_script_pushes_for_pubkeys(&script, &mut out);
        assert!(
            !out.contains(&encode_hex(&k1)),
            "KNOWN FALSE NEGATIVE: multisig witness script is not scanned"
        );
    }

    // F-2(c): PUSHDATA1 payloads are skipped entirely (no extraction, no classification).
    #[test]
    fn f2_pushdata1_payload_is_skipped() {
        let key = compressed_key(0x31);
        let mut p2pk = vec![0x21u8];
        p2pk.extend_from_slice(&key);
        p2pk.push(0xac);
        let mut script = vec![0x4cu8, p2pk.len() as u8];
        script.extend_from_slice(&p2pk);
        let mut out = Vec::new();
        scan_script_pushes_for_pubkeys(&script, &mut out);
        assert!(
            !out.contains(&encode_hex(&key)),
            "KNOWN GAP: PUSHDATA1 payload is not scanned"
        );
    }

    // F-3(a): 32-byte input is returned verbatim with no curve validation.
    #[test]
    fn f3_non_lifting_32_byte_input_is_accepted() {
        let mut bad = [0u8; 32];
        bad[31] = 1;
        while secp256k1::XOnlyPublicKey::from_slice(&bad).is_ok() {
            bad[31] += 1;
            if bad[31] == 0 {
                break;
            }
        }
        let hex = encode_hex(&bad);
        assert_eq!(
            canonical_x_only_key(&hex),
            hex,
            "no curve check on 32-byte input"
        );
    }

    // F-3(b): arbitrary non-hex strings become a SHA-256 identity.
    #[test]
    fn f3_non_hex_input_becomes_sha256_identity() {
        let id = canonical_x_only_key("not a key");
        assert_eq!(id.len(), 64, "fabricated 32-byte identity");
        assert_eq!(id, canonical_x_only_key("not a key"), "deterministic");
        assert_ne!(
            id,
            canonical_x_only_key("still not a key"),
            "distinct inputs differ"
        );
    }

    // F-3(c): uppercase and 33-byte compressed forms normalise consistently.
    #[test]
    fn f3_case_and_compression_normalisation() {
        let key = compressed_key(0x41);
        let hex33 = encode_hex(&key);
        let x = encode_hex(&key[1..33]);
        assert_eq!(canonical_x_only_key(&hex33), x, "33-byte strips prefix");
        assert_eq!(
            canonical_x_only_key(&hex33.to_uppercase()),
            x,
            "case-insensitive"
        );
        assert_eq!(canonical_x_only_key(&x), x, "32-byte preserved");
    }
}

// ---- Q-SHIELD fuzzing harness: classifier adversarial input (ASCII only) ----
#[cfg(test)]
mod qshield_fuzz_classifier {
    use super::*;

    struct XorShift(u64);
    impl XorShift {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
    }

    const ITERATIONS: u32 = 20_000;

    #[test]
    fn classifier_survives_adversarial_inputs() {
        let mut rng = XorShift(0x9E37_79B9_7F4A_7C15);
        let mut executed = 0u32;
        let mut p2tr_seen = 0u32;
        let mut unspendable_seen = 0u32;
        for _ in 0..ITERATIONS {
            let len = (rng.next() % 64) as usize;
            let mut script = Vec::with_capacity(len);
            for _ in 0..len {
                script.push((rng.next() & 0xff) as u8);
            }
            match rng.next() % 5 {
                0 if script.len() >= 34 => {
                    script[0] = 0x51;
                    script[1] = 0x20;
                }
                1 if script.len() >= 34 => {
                    script[0] = 0x52;
                    script[1] = 0x20;
                }
                2 if !script.is_empty() => {
                    script[0] = 0x6a;
                }
                3 if script.len() >= 2 => {
                    script[0] = 0x00;
                    script[1] = 0x14;
                }
                _ => {}
            }

            let first = classify_script_pubkey(&script);
            let second = classify_script_pubkey(&script);
            assert_eq!(first, second, "classification is not deterministic");

            let spend = classify_p2tr_spendability(&script);
            let is_p2tr_pattern = script.len() == 34 && script[0] == 0x51 && script[1] == 0x20;
            match spend {
                P2trSpendability::NotP2tr => {
                    assert!(!is_p2tr_pattern, "P2TR pattern returned NotP2tr");
                }
                P2trSpendability::ValidOutputKey => {
                    assert!(is_p2tr_pattern, "ValidOutputKey on non-P2TR script");
                    p2tr_seen += 1;
                }
                P2trSpendability::ProvablyUnspendable => {
                    assert!(is_p2tr_pattern, "ProvablyUnspendable on non-P2TR script");
                    unspendable_seen += 1;
                }
            }

            if first.script_type == ScriptExposureType::P2tr {
                assert!(first.exposed_at_rest, "P2TR must stay structurally exposed");
            }
            executed += 1;
        }
        println!(
            "fuzz: iterations={} p2tr_valid={} p2tr_unspendable={}",
            executed, p2tr_seen, unspendable_seen
        );
        assert_eq!(executed, ITERATIONS);
    }
}
