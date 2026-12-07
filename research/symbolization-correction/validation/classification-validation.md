# Fail-Closed Classification Validation

**Script:** `scripts/validate_symbolization_correction.js` (Node.js, no dependencies)  
**Behaviour:** exits `1` on any failure; exits `0` only if every check passes.  
It **never repairs** anything it finds.

## Checks

| # | Check | Fails when |
|---|---|---|
| 1 | Four classifications UNKNOWN | any JSON/`dataflow.rs` site retains PUBLIC/SECRET/MIXED |
| 2 | Five affected files corrected | a file is missing or unreadable |
| 3 | Correction block present | phrase absent from the three Markdown files |
| 4 | `753316c` referenced | reference missing from correction block or this directory |
| 5 | Evidence directory populated | any required file absent |
| 6 | Both JSON files parse | `JSON.parse` throws |
| 7 | No `Dependency::Public` in `measured_sites()` | the Rust source still classifies |
| 8 | Historical evidence preserved | `historical_mappings` / `historical_results` / `## 9. Historical record` absent |
| 9 | Whole-binary milestone BLOCKED | any document claims the milestone complete |

## Result

Run and recorded at commit time. See the commit body and the PR description.

## Why it is fail-closed rather than fail-open

A validator that passed on missing evidence would recreate the defect this whole
correction exists to fix. Missing evidence, unparseable JSON and absent markers
all yield a non-zero exit.