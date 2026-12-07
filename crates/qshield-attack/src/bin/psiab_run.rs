//! Run the PSIAB catalog and emit an audit artifact.

use qshield_attack::{papers, state};
use qshield_attack::{Harness, Outcome};

fn main() {
    let harness = Harness::new();
    let evidence = harness.run_all();

    let executed = evidence.iter().filter(|e| e.outcome.executed()).count();
    let not_run = evidence.len() - executed;

    let rows: Vec<serde_json::Value> = evidence
        .iter()
        .map(|e| {
            serde_json::json!({
                "id": e.id,
                "target": e.target,
                "requirement": e.requirement.code(),
                "outcome": e.outcome.code(),
                "note": e.note,
            })
        })
        .collect();

    let citations: Vec<serde_json::Value> = papers::CITATIONS
        .iter()
        .map(|c| {
            serde_json::json!({
                "id": c.id,
                "title": c.title,
                "authors": c.authors,
                "url": c.url,
                "algorithm": c.algorithm,
                "verification": c.verification.code(),
                "note": c.note,
            })
        })
        .collect();

    let doc = serde_json::json!({
        "schema": "qshield-psiab/1.0",
        "cpu": harness.hardware.cpu,
        "capabilities": {
            "software": harness.hardware.caps.software,
            "timing_samples": harness.hardware.caps.timing_samples,
            "power_traces": harness.hardware.caps.power_traces,
            "em_traces": harness.hardware.caps.em_traces,
            "fault_injection": harness.hardware.caps.fault_injection,
        },
        "experiments": rows,
        "summary": {
            "total": evidence.len(),
            "executed": executed,
            "not_run": not_run,
            "observed": evidence.iter().filter(|e| e.outcome == Outcome::Observed).count(),
        },
        "citations": citations,
        "unverified_pending": papers::UNVERIFIED_PENDING,
        "state_fault_codes": [
            state::StateFault::IndexReuse.code(),
            state::StateFault::Rollback.code(),
            state::StateFault::ConcurrentAdvance.code(),
            state::StateFault::Exhausted.code(),
        ],
        "caveat": "No power, EM or fault experiment was executed. NOT_RUN means the hardware was absent, not that the attack failed.",
    });

    let out = std::path::Path::new("../results/qshield_psiab.json");
    if let Some(d) = out.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    std::fs::write(out, serde_json::to_string_pretty(&doc).unwrap()).expect("write audit");

    println!("PSIAB: {} experiments, {} executed, {} NOT_RUN", evidence.len(), executed, not_run);
    for e in &evidence {
        println!("  {:<18} {:<18} {}", e.id, e.outcome.code(), e.note);
    }
    println!("citations verified: {}/{}", papers::CITATIONS.len(), papers::CITATIONS.len() + papers::UNVERIFIED_PENDING.len());
    println!("wrote {}", out.display());
}