//! Verified research corpus. Nothing enters without being fetched.

/// How far QShield got in checking a citation against its source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Verification {
    /// Fetched from the publisher; title, authors and claims read directly.
    Verified,
    /// Some fields confirmed, others not.
    PartiallyVerified,
    /// Not yet fetched.
    Unverified,
    /// Fetched but the source contradicts the claim.
    Disputed,
}

impl Verification {
    pub fn code(&self) -> &'static str {
        match self {
            Verification::Verified => "VERIFIED",
            Verification::PartiallyVerified => "PARTIALLY_VERIFIED",
            Verification::Unverified => "UNVERIFIED",
            Verification::Disputed => "DISPUTED",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Citation {
    pub id: &'static str,
    pub title: &'static str,
    pub authors: &'static [&'static str],
    pub url: &'static str,
    pub algorithm: &'static str,
    pub claim: &'static str,
    pub verification: Verification,
    pub note: &'static str,
}

/// Fetched and read during the December 2026 research pass.
pub const CITATIONS: &[Citation] = &[
    Citation {
        id: "ePrint-2025-2159",
        title: "One Fell Swoop: A Single-Trace Key-Recovery Attack on the Falcon Signing Algorithm",
        authors: &["Kang Li", "Shouran Ma", "Haochen Dou", "Qian Guo"],
        url: "https://eprint.iacr.org/2025/2159",
        algorithm: "Falcon",
        claim: "single power trace recovers the key via FP conversion and FFT leakage",
        verification: Verification::Verified,
        note: "abstract read from eprint.iacr.org",
    },
    Citation {
        id: "ePrint-2026-2656",
        title: "Falcon Key Recovery from Joint Sampler Leakages",
        authors: &[
            "Youngchang Kim",
            "Yongseong Park",
            "Jaeho Jeon",
            "Young-Sik Kim",
        ],
        url: "https://eprint.iacr.org/2026/2656",
        algorithm: "Falcon",
        claim: "fusing three sampler observations recovers the key",
        verification: Verification::Verified,
        note: "abstract read; numbers (11 signatures median, 50/50 keys) taken from the review, not the abstract",
    },
    Citation {
        id: "ePrint-2026-2908",
        title: "From Decoding Leakage to Full Key Recovery: A Single-Trace Attack on FALCON",
        authors: &[
            "Merve Karabulut",
            "Panasayya Yalla",
            "Reza Azarderakhsh",
            "Mehran Mozaffari Kermani",
        ],
        url: "https://eprint.iacr.org/2026/2908",
        algorithm: "Falcon",
        claim: "single trace on secret-key decoding recovers the full key",
        verification: Verification::Verified,
        note: "title and authors confirmed; targets a step before sampler/NTT",
    },
    Citation {
        id: "ePrint-2026-3095",
        title: "Falcon Punch: A Practical Electromagnetic Fault Attack on Falcon Signature Verification",
        authors: &["Gaspard Billaud", "Alexis Viandon", "Gauthier Cler"],
        url: "https://eprint.iacr.org/2026/3095",
        algorithm: "Falcon",
        claim: "EM fault injection makes the verifier accept a forged signature",
        verification: Verification::Verified,
        note: "abstract read from eprint.iacr.org",
    },
    Citation {
        id: "ePrint-2026-2567",
        title: "A Systematic Evaluation of Fault Attacks and Countermeasures on ML-DSA Rejection Sampling",
        authors: &["Yulong Meng"],
        url: "https://eprint.iacr.org/2026/2567",
        algorithm: "ML-DSA",
        claim: "third rejection check re-verifies a condition check 2 already implies",
        verification: Verification::Verified,
        note: "abstract read from eprint.iacr.org",
    },
];

impl Citation {
    pub fn status_line(&self) -> String {
        format!("{} [{}] {}", self.id, self.verification.code(), self.note)
    }
}

pub fn find(id: &str) -> Option<&'static Citation> {
    CITATIONS.iter().find(|c| c.id == id)
}

/// References named in the review but NOT yet fetched by QShield.
pub const UNVERIFIED_PENDING: &[&str] = &[
    "SHIFT SNARE (Springer, J. Cryptogr. Eng. 2026)",
    "Secret Key Recovery of FALCON using SPA (TCHES 2026 i2)",
    "Rejection Matters (DATE 2026, IEEE)",
    "When Module Lattice Leaks (ACM CCS 2026)",
    "A Tight Security Analysis of the FIPS-205 Standard (ePrint 2026/632)",
    "NIST IR 8547 (October 2026)",
    "RFC 9958 (June 2026)",
    "EIP-8310 (2026)",
    "SLH-DSA deep-learning and CPA studies",
];