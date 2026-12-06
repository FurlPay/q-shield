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
