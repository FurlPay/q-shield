# Q-SECURITY platform — implemented foundation

Status date: 2026-12-06. This document describes what actually exists in this
repository. It does not repeat the README's historical headline numbers and it
does not claim capabilities that are still planned.

## What is implemented

A single vertical slice is complete and tested:

```
fixtures/vulnerable-dapp
        │
        ▼
qshield-crypto (100 deterministic rules: 40 crypto inventory + 60 patterns)
        │  ScanReport: hits with file/line/column, redacted snippet, tags
        ▼
qsec-orchestrator
        │  Finding::new + evidence + separate operational/quantum scores
        │  stable fingerprint, lifecycle validation, dedup/reopen logic
        ▼
qsec-storage (append-only JSONL, SHA-256 hash chain)
        │
        ├── qsec-report → findings.json / .csv / .sarif / SUMMARY.md
        ├── qsec-policy → release decision and alert eligibility
        └── qsec-alerts → qshield-alerts FindingRecord (delivery gated)
```

| Component | State | Notes |
|---|---|---|
| `qsec-core` | implemented | products, severity, confidence, lifecycle, quantum classes, exploitability, criticality, exposure, deterministic IDs, RFC 3339 time, redaction |
| `qsec-evidence` | implemented | redacted evidence, SHA-256 per item, sealed bundle, plus the QSEC-02 `EvidenceCase` lifecycle (hash-sealed, append-only) |
| `qsec-findings` | implemented | normalized finding, validation, transitions, stable fingerprint, alert eligibility, evidence-case binding |
| `qsec-validation` | implemented | deterministic 15-rule validator, fail-closed lifecycle driver, audit integration |
| `qsec-risk` | implemented | separate operational and quantum scores, priority, quantum planning urgency |
| `qsec-scope` | implemented | expiring scope, path/domain/CIDR/repository/endpoint matching, offensive gate, hash-bound authorization token |
| `qsec-storage` | implemented | append-only JSONL with `seq`, `prev_hash`, canonical `hash`; reopen and verify |
| `qsec-policy` | implemented | defensive/research/offensive-authorized modes, release gate, alert gate |
| `qsec-report` | implemented | JSON, CSV, SARIF 2.1.0, Markdown |
| `qshield-crypto` | implemented | 100 rules (40 crypto inventory + 60 present-day patterns), ignore directives, binary/large-file skips, secret redaction, hybrid precedence |
| `qsec-orchestrator` | implemented | scan → finding → risk → evidence → dedup → store |
| `qsec-alerts` | implemented bridge | maps to existing `qshield-alerts`; sending still requires confirmation |
| `qshield-cli` | implemented | `scan`, `findings`, `verify-store`, `rules`, `scope-check`, `version`, `help` |
| `qsec-products` | implemented | product registry, capability profiles, fail-closed offensive authorization permit |
| `qsec-audit` | implemented | append-only hash-chained audit log; tamper and reorder detection |
| `qsec-product-cli` | implemented | six product binaries; shared status/modules/scope/audit commands |
| Q-THREAT / Q-EXPOSE / Q-BREAK / Q-ATTACK / Q-UNSHIELD / Q-BREACH | scaffolded | own CLI, modules and permission model; engines are not implemented |
| HTTP API, database, scheduler, web UI | not implemented | deliberately deferred until the single pipeline is proven |
| AI-model orchestration and benchmark harness | not implemented | planned; benchmark targets are targets, not results |

## Reproduce the slice

```bash
cd crates
cargo test --offline -p qsec-core -p qsec-evidence -p qsec-findings \
  -p qsec-risk -p qsec-scope -p qsec-storage -p qsec-report \
  -p qsec-policy -p qshield-crypto -p qsec-orchestrator \
  -p qsec-alerts -p qshield-cli -p qsec-products -p qsec-audit \
  -p qsec-product-cli -p qshield-alerts -p qshield-bitcoin-monitor \
  -p qsec-validation

cd ..
cargo run --offline --manifest-path crates/Cargo.toml -p qshield-cli -- \
  scan fixtures/vulnerable-dapp \
  --store qshield-data/demo/findings.jsonl \
  --out qshield-data/demo-reports
```

Verified 2026-12-06 (R2 revision): `179` tests pass across these 18 packages with
`0` failures, and the full workspace runs `217` tests across `82` suites with `0`
failures. `cargo fmt --check` and `cargo clippy -- -D warnings` are clean for this
18-package slice, and `qsec-validation` is additionally gated in CI.
Workspace-wide `clippy -D warnings` still reports 9 pre-existing lints outside
this slice (`qshield-zk` ×8, `qshield-qa` ×1); they are unrelated to these
changes and were left untouched. Expected scan result: 32 findings, 27 at high
severity, exit code `2` because the built-in defensive policy fails at `high`.
The tool proves inventory and lifecycle, not exploitability: all findings remain
`discovered` and `NOT_DEMONSTRATED` until an independent validation run.

The negative control:

```bash
cargo run --offline --manifest-path crates/Cargo.toml -p qshield-cli -- \
  scan fixtures/clean-service --no-store \
  --out qshield-data/clean-reports --fail-on critical
```

Expected: 6 findings, no `SHOR_BROKEN`, exit code `0`. Post-quantum algorithm
names are reported as `PQ_IMPLEMENTED_UNVERIFIED`, never as proof of security.

## Security invariants

1. **A match is not a vulnerability.** Scanner output starts at `discovered`
   with `high` confidence in the *detection*, and `NOT_DEMONSTRATED`
   exploitability. Promotion to `confirmed` or `verified` is explicit.
2. **No alert before confirmation.** `Finding::is_alertable()` requires a
   confirmed-or-later lifecycle state and evidence. The existing
   `qshield-alerts` dispatcher independently suppresses unconfirmed findings.
3. **Quantum risk ≠ exploitability.** They are separate fields, separate scores
   and separate SARIF properties. No single headline number combines them.
4. **PQ names are not PQ proof.** ML-KEM/ML-DSA/SLH-DSA references are
   `PQ_IMPLEMENTED_UNVERIFIED`. A hybrid name is not an AND-combiner proof.
5. **Scope is fail-closed and expiring.** Offensive products require an
   explicit `offensive_authorized` scope, the exact written approval reference,
   the `authorized-offensive-testing` action, a named actor and an audit log;
   local Q-SHIELD scans get an implicit one-hour read-only scope.
6. **Evidence is traceable.** Each item stores a redacted excerpt and a SHA-256
   digest of the stored bytes; bundles detect tampering.
7. **The store is tamper-evident.** Each JSONL record hashes its canonical
   finding with the previous hash. `verify-store` recomputes the chain.
8. **Secrets stay out of reports.** Redaction runs before snippets are stored or
   hashed. It covers credential assignments (`password=`, `api_key:`), quoted
   assignments with spaces, CLI flags (`--token …`), well-known token formats
   (`AKIA…`, `ghp_…`, `xoxb-…`, `sk_live_…`, JWTs) and PEM blocks. For any
   `secret`-family rule, every string literal in the excerpt is additionally
   masked, so a credential reached through an environment fallback is still not
   persisted. `tests/pattern_coverage.rs` asserts that no seeded secret value
   survives into a report.
9. **The evidence lifecycle is monotonic and versioned.** Cases advance only
   `DISCOVERED → EVIDENCE_COLLECTED → VALIDATED → DEMONSTRATED → REMEDIATED`,
   with `REJECTED` reachable from any non-terminal state. Each case is sealed and
   its transition history is verified before every decision.
10. **A model claim is never evidence.** The `independent_origin` rule rejects
    any case whose evidence is entirely AI-generated, regardless of what the text
    asserts.
11. **Validation is deterministic and auditable.** The validator takes its clock
    as an argument, so identical inputs produce a byte-identical sealed report,
    and every decision lands in the hash-chained audit log.

## QSEC-02 evidence lifecycle and independent validation

`qsec-validation` is the only component that may move an evidence case past
`EVIDENCE_COLLECTED`. The lifecycle is versioned (`qsec-evidence/2.0`) and
monotonic:

```text
DISCOVERED → EVIDENCE_COLLECTED → VALIDATED → DEMONSTRATED → REMEDIATED
                    ↘_________________ REJECTED ________________↙
```

`REJECTED` is reachable from any non-terminal state and is itself terminal.
Scanner output enters at `EVIDENCE_COLLECTED`; nothing in the pipeline can jump
to `VALIDATED`.

Each decision is a sealed `ValidationReport` carrying seventeen deterministic rule
outcomes in a fixed order:

| Rule | Blocks promotion when |
|---|---|
| `evidence_present` | the case references evidence that is not attached |
| `case_binding` | `case.finding_id` or `case_id` does not match the finding |
| `case_integrity` | the case seal or transition history does not verify |
| `evidence_integrity` | an excerpt digest or record digest does not verify |
| `evidence_binding` | an evidence item belongs to another finding |
| `provenance_complete` | tool, version, ruleset, invocation or collector is blank |
| `independent_origin` | every item is AI-generated (a model claim is not proof) |
| `evidence_freshness` | capture time is older than the window or in the future |
| `finding_consistency` | finding validation fails or state contradicts the case |
| `severity_escalation` | the claimed severity exceeds the catalogue bound for that rule |
| `quantum_escalation` | the claimed quantum class is not the catalogue class for that rule |
| `validator_independence` | the producing module, or the sole collector, validates |
| `lifecycle_precondition` | the target state is unreachable from the current one |
| `reproduction_reference` | `DEMONSTRATED`/`REMEDIATED` without a sealed reference |
| `verification_reference` | `DEMONSTRATED`/`REMEDIATED` without a sealed reference |
| `remediation_reference` | `REMEDIATED` without a sealed reference |
| `decision_reason` | `REJECTED` without a written reason |

Rejection deliberately skips the evidence-quality rules: refusing a finding is a
statement about the finding, not a certification of its evidence. Conversely,
integrity can never be disabled by policy — relaxing the policy only turns
freshness, provenance and independent-origin checks into explicit
`not_applicable` outcomes.

Promotion is atomic: every check runs on a clone, and a failed postcondition
leaves the finding byte-identical.

```rust
let validator = Validator::default();
validator.advance_and_audit(
    &mut finding,
    &mut audit_log,
    EvidenceLifecycle::Validated,
    "reviewer@example.test",
    &now_rfc3339(),
    "deterministic checks passed",
)?;
```

`advance_and_audit` appends one `AuditDecision::Allowed` or `Denied` record to the
hash-chained audit log and re-verifies the chain before returning. A denial
returns `ValidationError::Rejected`, which carries the full sealed report.

### State effects

| Target | Finding status | Confidence | Exploitability |
|---|---|---|---|
| `VALIDATED` | `confirmed` | `confirmed` | unchanged (`NOT_DEMONSTRATED`) |
| `DEMONSTRATED` | unchanged (`confirmed`) | unchanged | `PRESENT_DAY_EXPLOITABLE` |
| `REMEDIATED` | `verified` (via `fixed`) | unchanged | unchanged |
| `REJECTED` | `false_positive` | unchanged | unchanged |

`DEMONSTRATED` is the only transition that can produce
`PRESENT_DAY_EXPLOITABLE`, and it requires both a reproduction and a verification
reference. Quantum-only exposure therefore never becomes "exploitable today".

### R2 — evidence-validated assessment

The validator is now reachable from the product surface, and it is the engine —
not a cosmetic flag:

| Control | Behaviour | Exit |
|---|---|---|
| `scan --validate` | validates every scanned finding; only passing findings are promoted | — |
| Missing provenance | `HOLD`; the finding keeps its scanned state and must be re-collected | `5` |
| Stale evidence | `HOLD` | `5` |
| Tampered / unbound / unsigned evidence | rejected, never promoted | `6` |
| Severity above the catalogue bound | rejected | `6` |
| Quantum class differing from the catalogue | rejected | `6` |
| Rule absent from the catalogue | rejected (fail-closed) | `6` |
| Broken findings-store or audit chain | `verify-chain` verification failure | `3` |
| Unredacted credential in evidence or snippet | artifact is not written at all | `3` |

`HOLD` is deliberately distinct from `REJECT`: incomplete or stale evidence is
re-collectable, whereas an integrity, binding, independence, escalation or
lifecycle failure invalidates the claim. Both are audited when `--audit` is
given, and every decision produces a sealed report whose `record_sha256` makes
re-running the same inputs byte-comparable apart from the timestamp.

### Reproduce QSEC-02

```bash
cd crates
cargo test -p qsec-validation
cargo test -p qsec-validation --test fixtures_lifecycle
```

The fixture suite runs the real pipeline against `fixtures/vulnerable-dapp` and
the `fixtures/clean-service` negative control. Nothing in it executes a
vulnerability; both fixtures are inert source text.

## Scan rules and precision

Two versioned rule sets run in one pass:

- `qshield-crypto-rules/2026.12.1` — 40 cryptographic inventory rules across
  public-key crypto, symmetric crypto, hashes/MACs/KDFs, PQC, wallets, ZK,
  TLS/protocols and randomness. These carry a quantum classification.
- `qshield-vuln-patterns/2026.12.1` — 60 present-day vulnerability patterns
  (`QS-VULN-001` … `QS-VULN-060`). These are always
  `quantum_risk = NOT_APPLICABLE`, so a pattern hit never inflates the quantum
  score.

| Family | Rules | Examples |
|---|---|---|
| `secret` | 001–010 | AWS/GitHub/Slack/Stripe tokens, PEM blocks, mnemonics, hardcoded passwords, bearer/JWT literals |
| `injection` | 011–018 | dynamic eval, shell construction, regex-replacement substitution, SQL assembly, HTML sinks, template injection, path traversal, SSRF |
| `memory` | 019–024 | `strcpy`/`strcat`/`sprintf`/`gets`, unchecked `memcpy`, runtime-sized stack buffers, format strings |
| `unsafe-rust` | 025–028 | `unsafe` blocks, `transmute`/`from_raw_parts`, mutable statics, panic-on-input |
| `tls` | 029–031 | verification disabled, protocol floors removed, certificate checks bypassed |
| `auth` | 032–035 | JWT `alg: none`, unverified decode, client-supplied identity headers, non-constant-time comparison |
| `deserialization` | 036–037 | pickle/YAML/native deserialisers, permissive XML parsers |
| `crypto-weak` | 038–044 | ECB mode, static IV, hardcoded keys, weak RNG for security values, fast password hashes, low PBKDF2 counts, fixed ECDSA nonces |
| `consensus` | 045–051 | cache keys without length delimiters, 32-bit positions, nonce reuse, reissuance authority, blinding, exposed RPC |
| `config` | 052–057 | wildcard CORS, debug mode, `chmod 777`, `0.0.0.0` binds, disabled host-key checks, secrets on the command line |
| `supply-chain` | 058–060 | git/branch dependencies, download-and-execute, unverified artifacts |

Four rules encode specific public incident root causes rather than textbook bug
classes: `QS-VULN-013` (regex replacement where a literal replace was intended —
the Bitcoin Core `-walletnotify` command-injection class) and `QS-VULN-045`,
`QS-VULN-046`, `QS-VULN-047` (cache-key ambiguity, 32-bit positions, nonce reuse).

Every rule declares severity, family, remediation, tags and a per-file hit cap.

Measurements on the three fixtures:

| Fixture | Findings | High/Critical | Exit |
|---|---|---|---|
| `fixtures/vulnerable-dapp` | 32 | 27 | 2 |
| `fixtures/vulnerable-patterns` | 67 | 46 | 2 |
| `fixtures/clean-service` | 6 | 0 | 0 |

`fixtures/vulnerable-patterns` is the adversarial corpus for the `QS-VULN`
families: each file seeds a different family, and
`crates/qshield-crypto/tests/pattern_coverage.rs` asserts that every family is
detected. The clean fixture is the negative control: all 60 new rules are silent
on it, so the expansion added zero false positives to that tree.

Precision controls:

- `qshield:ignore-file` skips a file;
- `qshield:ignore-next-line` skips the following line;
- `qshield:ignore QS-CRYPTO-004` on a line suppresses that rule for that line;
- dependency lockfiles, build output, binaries and files over 1 MiB are skipped;
- overlapping classifications are explicit: `X25519MLKEM768` produces the
  hybrid rule, not standalone X25519 or ML-KEM.

This is a lexical inventory scanner. It does not perform data-flow, symbolic
execution or semantic resolution. Those are separate scanner programmes.

## CLI reference

```
qshield scan <path> [--store <file>] [--out <dir>] [--engagement <id>]
                    [--scope <file>] [--policy <file>] [--fail-on <level>]
                    [--validate] [--validator <id>] [--audit <file>]
                    [--no-store] [--json]
qshield validate [<findings.json|.jsonl|dir>] [--no-promote] [--out <dir>]
                    [--validator <id>] [--audit <file>] [--json]
qshield verify-chain <audit.jsonl|findings.jsonl> [--json]
qshield findings [--store <file>] [--status <status>] [--json]
qshield verify-store [--store <file>]
qshield rules [--json]
qshield scope-check <scope.json> <target> [--product <product>]
```

`validate` builds claim bounds from the shipped catalogue and therefore fails
closed on any rule it does not know. `--no-promote` evaluates without advancing a
single lifecycle state. `verify-chain` accepts either a findings store or an
audit log and re-derives the whole hash chain.

Defaults: store `qshield-data/findings.jsonl`, reports
`qshield-data/reports`. Exit codes: `0` policy passed, `2` policy failed, `3`
usage or runtime error.

`scan` writes: `findings.json`, `findings.csv`, `findings.sarif`, `SUMMARY.md`,
`scan.json`, `run.json`, `evidence-manifest.json`. `run.json` records the
engagement, scope token, approval reference, ruleset version and limitations.

## Product CLIs

Six product binaries share one implementation but ship separately:

```
q-threat    status | modules | scope-check <scope> <target> | verify-audit <log>
q-expose    ...
q-break     ...
q-attack    ... plus authorize and execute
q-unshield  ... plus authorize and execute
q-breach    ... plus authorize and execute
```

Defensive products cannot call `authorize` or `execute`. Offensive products
require all of the following before a permit is produced:

1. the scope lists the product and target and has not expired;
2. `offensive_authorized` is true;
3. `allowed_actions` contains `authorized-offensive-testing`;
4. `--approval` exactly matches the scope's written `approval_reference`;
5. `--actor` is non-empty;
6. `--audit` names a writable audit log.

Every grant, denial and execution attempt is appended to the audit log and the
chain is verified after each append. `execute` currently returns exit code `4`
with `refused_not_implemented`: authorization is validated and audited, but no
offensive engine runs. This is deliberate. A permit is an audit artifact and
never expands the scope.

```
q-attack authorize scope.json <target> \
  --approval DEMO-APPROVAL-001 --actor demo-operator --audit audit.jsonl
q-attack execute scope.json <target> \
  --approval DEMO-APPROVAL-001 --actor demo-operator --audit audit.jsonl  # exit 4
q-attack verify-audit audit.jsonl
```

The demo scope in `qshield-data/demo/scope-offensive.json` is generated for the
fixture path; it is not a reusable authorization. Real engagements must issue
their own scope with their own written approval and expiry.

## Team workflow

1. Run `qshield scan` in read-only mode; findings appear as `discovered`.
2. A human triages each finding and records evidence-backed confirmation.
3. `qshield-alerts` may notify only confirmed findings (severity ≥ high by
   default for the alert policy).
4. Remediation is planned, applied and marked `fixed`.
5. An independent verification marks `verified`; a regression test is expected.
6. If the same fingerprint appears again, the next scan reopens it and counts
   the observation.

## Deliberate limitations

- The scanner is lexical and rule-based; it does not prove implementation
  correctness, side-channel resistance or protocol composition.
- Provider and chain capabilities (Turnkey, AWS KMS, Ethereum, Arbitrum, Solana,
  USDC, Circle, passkeys) are outside its evidence. They stay UNVERIFIED until
  independently tested.
- Reports are local files. There is no server, database, scheduler or UI yet.
- The "≥95% detection / ≤2% false positives" figures in strategy documents are
  targets. No independent benchmark has been run, so this platform makes no
  performance claim.
- Offensive engines are not implemented. Their authorization gate, audit log and
  per-product CLIs are implemented and tested; execution is refused after a
  valid permit until a real engine is built and independently reviewed.
- Audit logs are local files. Production use requires shipping them to a
  separate append-only sink with its own retention and access controls.
- `qsec-validation` decides whether evidence is complete, intact, fresh,
  bound to the finding and independently collected. It does not re-derive the
  vulnerability, so `VALIDATED` means "the evidence supports the claim", not
  "the claim is true in production". `DEMONSTRATED` adds a recorded
  reproduction and verification artifact; it is still scoped to that artifact.
- Validation is an explicit library call. No CLI command invokes it yet, so
  `qshield-cli scan` continues to leave every finding at `EVIDENCE_COLLECTED`.

## Next milestones

QSEC-02 (evidence intelligence and independent validation) is complete in this
revision: the versioned lifecycle, the deterministic validator, audit
integration, fixtures and schema tests all ship here. The remaining work:

1. Implement the first real Q-THREAT or Q-EXPOSE module on top of the shared
   finding contract; keep its CLI scope-based and auditable.
2. Add dependency/secret scanners to Q-SHIELD with the same evidence and
   lifecycle contract.
3. Build the benchmark corpus and publish measured precision/recall with
   methodology; do not reuse the strategy targets as results.
4. Add a remote audit sink and API/storage backend only after the multi-product
   contract is stable.
5. Do not implement an offensive engine until its rules of engagement,
   containment, abort and evidence requirements are independently reviewed.
