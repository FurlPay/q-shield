//! Cross-check `estimate_ecdlp_resources` against published analytic bounds.
//!
//! Two independent published references, both fetched from primary sources:
//!   RWZ2017 (arXiv:1706.06752): logical qubits 9n + 2*ceil(log2 n) + 10;
//!            Toffoli 448 n^3 log2(n) + 4090 n^3 (delta-1 correction excluded).
//!   arXiv:2603.28846 / PRX Quantum: 256-bit ECDLP in either 1200 logical qubits
//!            with 90e6 Toffoli, or 1450 logical qubits with 70e6 Toffoli.

use qshield_qa::{CircuitVariant, HardwarePlatform, estimate_ecdlp_resources};

fn rwz2017_qubits(n: u32) -> f64 {
    let lg = (n as f64).log2().ceil();
    9.0 * n as f64 + 2.0 * lg + 10.0
}

fn rwz2017_toffoli(n: u32) -> f64 {
    let nf = n as f64;
    let lg = nf.log2();
    448.0 * nf.powi(3) * lg + 4090.0 * nf.powi(3)
}

fn main() {
    let hw = HardwarePlatform::fast_superconducting();
    println!(
        "{:>5} | {:>10} {:>10} {:>8} | {:>12} {:>12} {:>8}",
        "n", "q(qubits)", "q(RWZ17)", "match", "toffoli", "toffoli(RWZ17)", "ratio"
    );
    for n in [128u32, 192, 224, 256, 384, 512] {
        let e = estimate_ecdlp_resources(n, CircuitVariant::LowGate, "c", &hw, true, 1);
        let rq = rwz2017_qubits(n);
        let rt = rwz2017_toffoli(n);
        println!(
            "{:>5} | {:>10} {:>10.0} {:>8} | {:>12.3e} {:>12.3e} {:>8.1}",
            n,
            e.logical_qubits,
            rq,
            e.logical_qubits as f64 <= rq,
            e.toffoli_gates as f64,
            rt,
            rt / e.toffoli_gates as f64
        );
    }
    println!();
    let e256 = estimate_ecdlp_resources(256, CircuitVariant::LowGate, "secp256k1", &hw, true, 1);
    println!(
        "256-bit LowGate  : {} logical qubits, {:.2e} Toffoli",
        e256.logical_qubits, e256.toffoli_gates as f64
    );
    println!("arXiv:2603.28846 : 1450 logical qubits, 7.00e7 Toffoli (LowGate variant)");
    println!(
        "RWZ2017 upper bd : {:.0} logical qubits, {:.2e} Toffoli",
        rwz2017_qubits(256),
        rwz2017_toffoli(256)
    );
}
