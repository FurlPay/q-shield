//! Generate the ML-DSA vs Falcon comparison from measured artifacts only.

use serde_json::Value;

fn load() -> Value {
    let raw = std::fs::read_to_string("../results/qshield_pqc_unified.json")
        .expect("run pqc_unified first");
    serde_json::from_str(&raw).expect("valid json")
}

fn f(v: &Value, path: &[&str]) -> f64 {
    let mut cur = v;
    for p in path {
        cur = &cur[*p];
    }
    cur.as_f64().unwrap_or_else(|| panic!("missing {path:?}"))
}

fn main() {
    let doc = load();
    let rows = doc["rows"].as_array().expect("rows");

    let mut md = String::new();
    md.push_str("# QShield PQC benchmark — ML-DSA vs Falcon\n\n");
    md.push_str("Generated from `results/qshield_pqc_unified.json`. Every timing below ");
    md.push_str("was measured on the reporting machine; none are copied from ");
    md.push_str("documentation.\n\n");
    md.push_str(&format!(
        "Warmup {}. Samples {}. Profile {}.\n\n",
        doc["warmup"], doc["samples"], doc["profile"]
    ));

    md.push_str("| Algorithm | Category | Standard | Keygen (ms) | Sign (ms) | Verify (us) | Public key | Signature |\n");
    md.push_str("|---|---|---|---|---|---|---|---|\n");
    for r in rows {
        md.push_str(&format!(
            "| {} | {} | {} | {:.2} | {:.2} | {:.1} | {} B | {} B |\n",
            r["variant"].as_str().unwrap_or("?"),
            r["security_category"],
            if r["standard_final"].as_bool().unwrap_or(false) {
                "final"
            } else {
                "DRAFT"
            },
            f(&r, &["keygen_us", "median"]) / 1000.0,
            f(&r, &["sign_us", "median"]) / 1000.0,
            f(&r, &["verify_us", "median"]),
            r["public_key_bytes"],
            r["signature_bytes"]
        ));
    }

    md.push_str("\n## Trade-offs, not a winner\n\n");
    md.push_str("- Falcon verification is the cheapest of the family, and its ");
    md.push_str("signatures are the smallest at the same security category.\n");
    md.push_str("- Falcon key generation is one to two orders of magnitude slower ");
    md.push_str("than ML-DSA, because it must sample an NTRU trapdoor and retry.\n");
    md.push_str("- Falcon signing depends on a floating-point Gaussian sampler, which ");
    md.push_str("carries constant-time risks that ML-DSA's uniform sampling avoids.\n");
    md.push_str("- ML-DSA is final (FIPS 204). Falcon's encoding is still a draft, so ");
    md.push_str("any Falcon integration carries migration risk that ML-DSA does not.\n");

    std::fs::write("../results/PQC_COMPARISON.md", &md).expect("write comparison");
    print!("{md}");
}
