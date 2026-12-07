# R4 Phase 1 — Cryptographic evidence

Branch `maintenance/rust-format-cleanup` · HEAD `920f4f8` · 2026-12-07

## Scope
P2TR output-key curve validation and BIP-341 output-key derivation in `crates/qshield-bitcoin-monitor`.

## Official BIP-341 wallet vector — VERIFIED TESTED
Source: bitcoin/bips `bip-0341/wallet-test-vectors.json`, scriptPubKey case 1.

| Field | Value |
|---|---|
| Internal key P | `d6889cb081036e0faefa3a35157ad71086b123b2b144b649798b494c300a961d` |
| Merkle root | null |
| TapTweak t | `b86e7be8f39bab32a6f2c0443abbc210f0edac0e2c53d501b36b64437d9c6c70` |
| Output key Q | `53a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343` |
| scriptPubKey | `512053a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343` |

Test: `official_bip341_wallet_vector_matches` — constructs `OP_1 PUSH32 Q` and compares all 34 bytes.
Reproduced by an independent pure-Python secp256k1 implementation and by Rust.

## NUMS derivation — INDEPENDENTLY REPRODUCED
BIP-341 `H = lift_x(50929b74...803ac0)`, offset r = 1:
- P = `337b7285fc31a330c3e05d10c1cbbc009bf37c9c5dcf192adfd221bc8450d79a` (raw H+G has odd Y)
- t = `54e17b15ec9257a675dcee4654b5cd90c7215a978cc99841fdbe6e17f8cb8624`
- Q = `3890f047c45dd25c70a858becc261274963f463a30b28bfcb32f0bc2a138720e` (even parity)

Three-way agreement required correcting the verification harness: the tweak must be added to `lift_x(x(H+G))`, not to the raw odd-Y point.

## Verification qualification
The Python verifier passes known-answer tests: 2G, 3G and n·G = 8.

## Limitations
- One published vector only; not comprehensive conformance.
- Production TapTweak remains unimplemented (test-only derivation).
- No invalid-tweak / overflow / point-at-infinity vectors yet.