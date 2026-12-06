# Q-SECURITY JSON schemas

Draft 2020-12 schemas for the data contracts shared by all seven products.
They are documentation, review aids and CI inputs; the authoritative validation
remains the Rust types in `qsec-core`, `qsec-evidence`, `qsec-findings`,
`qsec-scope` and `qsec-policy`.

| Schema | Produced by | Validated by |
|---|---|---|
| `qsec-finding.schema.json` | `qsec-findings` | `Finding::validate()` |
| `qsec-scope.schema.json` | operators / GRC | `ScopeDocument::validate()` |
| `qsec-policy.schema.json` | security engineering | `Policy::validate()` |
| `qshield-scan.schema.json` | `qshield-crypto` | scanner tests |
| `qsec-evidence-manifest.schema.json` | `qshield scan` | `EvidenceBundle::verify()` |
| `qsec-offensive-permit.schema.json` | `q-attack` / `q-unshield` / `q-breach` authorize | `qsec-products::authorize_offensive()` |
| `qsec-audit-event.schema.json` | product CLI audit log | `qsec-audit::AuditLog::verify()` |
| `qsec-evidence-case.schema.json` | `qsec-evidence` / `qsec-orchestrator` | `EvidenceCase::verify()` |
| `qsec-validation-report.schema.json` | `qsec-validation` | `ValidationReport::verify()` |

Invariants the schemas intentionally encode:

- product IDs use the fixed prefixes `QSH`, `QTH`, `QAT`, `QBK`, `QEX`, `QUN`, `QBR`;
- evidence digests are lowercase SHA-256 hex;
- `quantum_risk` and `exploitability` are separate fields;
- scope targets are typed (`path`, `domain`, `ip_cidr`, `repository`,
  `wallet_address`, `chain`, `endpoint`);
- an offensive policy is rejected unless `require_scope` is true;
- the evidence lifecycle is monotonic
  (`DISCOVERED → EVIDENCE_COLLECTED → VALIDATED → DEMONSTRATED → REMEDIATED`)
  with `REJECTED` reachable from any non-terminal state and terminal itself.

Validation commands (any draft 2020-12 validator):

```bash
check-jsonschema --schemafile schemas/qsec-policy.schema.json policies/defensive.json
check-jsonschema --schemafile schemas/qsec-finding.schema.json qshield-data/reports/findings.json
```

The finding report wraps a `summary` plus a `findings` array; point the
validator at an individual finding or use the report-level schema in the
`qsec-report` crate documentation.
