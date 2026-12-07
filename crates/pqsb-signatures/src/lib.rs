#![forbid(unsafe_code)]

//! FurlPay Q-SHIELD Phase 3 — `pqsb-signatures`
//!
//! Independent implementations of:
//!   1. `pqsb_lock`: SegWit P2WSH PQSB with & without pins (including Paper 91.42-bit `(110,8,4)`),
//!      exact arrangement counting, cell-separated key generation, witness generation, and
//!      parallel SHA-256 midstate multi-thread solver.
//!   2. `hash_based`: Clean-room WOTS+ (`w=4`, `w=16`, 256-bit and 128-bit truncated research variants),
//!      Lamport OTS, stateful Merkle-XMSS, and SLH-DSA comparison metrics.

pub mod hash_based;
pub mod pqsb_lock;

pub use hash_based::{
    LamportSignature, LamportSigner, SignatureSchemeSummary, WotsPlusSignature, WotsPlusSigner,
    XmssSignature, XmssSigner, scheme_comparison_table,
};
pub use pqsb_lock::{PqsbPinLock, PqsbSolveResult, count_arrangements, picks_and_pins};
