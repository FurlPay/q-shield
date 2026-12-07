# R4 Phase 2 - Classifier findings

HEAD 920f4f8 | branch maintenance/rust-format-cleanup | 2026-12-07

## F-2 corrected interpretation: false negatives, not false positives
| Fixture | Expected | Current |
|---|---|---|
| Pushed P2PK ending 0xac | extracted | extracted (correct) |
| Pushed bare multisig ending 0xae | extracted | NOT extracted |
| PUSHDATA1 containing P2PK | extracted | not scanned |

Causes: the gate len >= 35 && slice.contains(&0xac) keys on a byte only P2PK
terminates with; multisig ends 0xae and never reaches classify_script_pubkey;
the 0x4c/0x4d/0x4e branches skip payloads entirely.

Effect: any revealed-key metric on this path under-counts multisig and all
PUSHDATA-encoded scripts. No aggregate recall percentage is claimed.

## F-3 normalization
| Input | Behaviour |
|---|---|
| Valid 33-byte compressed | prefix stripped to 32-byte x |
| Uppercase hex | lowercased |
| Invalid 32-byte non-lifting value | accepted verbatim, no curve check |
| Non-hex string | SHA-256 of the string used as a fabricated identity |

Both defects feed reuse clustering. Recommended semantics: Result/Option,
invalid inputs unclusterable, no fabricated identities.

## F-1 design (not implemented)
Structural visibility, encoding validity, curve membership and spendability are
four distinct properties. P2MS key bytes remain structurally exposed when
published regardless of curve validity. A valid curve point alone does not
prove spendability. Aggregate exposure statistics remain visibility-based.