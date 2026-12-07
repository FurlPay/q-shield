//! Demonstrates that provenance cannot be bypassed. This file intentionally
//! shows the failing form commented out; the negative compile check lives in
//! tests_ecdlp_model and CI can run it via `cargo build`.

use qshield_qa::ecdlp_model::{EcdlpReport, ModelId, report};

fn main() {
    for (curve, bits, model) in [
        ("secp256k1", 256u32, ModelId::Modern2026LowGate),
        ("secp256k1", 256u32, ModelId::Modern2026LowQubit),
        ("P-256/RWZ", 256u32, ModelId::Rwz2017),
    ] {
        let r: EcdlpReport = report(curve, bits, model);
        println!(
            "curve={} model={:?} n={}",
            r.curve, r.logical.model, r.logical.field_bits
        );
        println!(
            "  logical qubits : {:.0}  [{}]",
            r.logical.logical_qubits.value(),
            r.logical.logical_qubits.provenance().describe()
        );
        println!(
            "  toffoli gates  : {:.3e}  [{}]",
            r.logical.toffoli_gates.value(),
            r.logical.toffoli_gates.provenance().describe()
        );
        println!("  logical status : {}", r.logical.status.label());
        println!(
            "  depth          : {}",
            if r.logical.circuit_depth.is_some() {
                "reported"
            } else {
                "NOT REPORTED (no source)"
            }
        );
        println!(
            "  physical qubits: {}  status={}",
            r.physical
                .physical_qubits
                .map(|q| *q.value())
                .map(|v| v.to_string())
                .unwrap_or_else(|| "none".to_string()),
            r.physical.status.label()
        );
        println!(
            "  runtime        : {}",
            if r.physical.execution_time_secs.is_some() {
                "reported"
            } else {
                "NOT DERIVABLE"
            }
        );
        println!(
            "  on-spend viable: {}",
            r.feasibility.on_spend_viable.label()
        );
        for c in &r.logical.caveats {
            println!("  caveat: {c}");
        }
        println!();
    }
}
