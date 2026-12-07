use sha2::{Digest, Sha256};

/// Lowercase hexadecimal SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Build a stable identifier from a prefix and labelled components.
///
/// Components are hashed with a unit separator so that `("ab", "c")` and
/// `("a", "bc")` cannot collide. The visible suffix is the first 20 hex
/// characters (80 bits) of the digest, which is ample for finding IDs while
/// remaining readable in reports. The full digest is retained in evidence
/// manifests where collision resistance matters.
pub fn stable_id(prefix: &str, parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part.as_bytes());
        hasher.update([0x1f]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    format!("{prefix}-{}", hex[..20].to_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn stable_id_is_deterministic_and_component_safe() {
        let a = stable_id("QSH", &["rule", "file.rs", "10"]);
        let b = stable_id("QSH", &["rule", "file.rs", "10"]);
        let c = stable_id("QSH", &["rulefile.rs", "10", ""]);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(a.starts_with("QSH-"));
        assert_eq!(a.len(), 24);
    }
}
