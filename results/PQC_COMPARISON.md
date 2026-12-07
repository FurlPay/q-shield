# QShield PQC benchmark — ML-DSA vs Falcon

Generated from `results/qshield_pqc_unified.json`. Every timing below was measured on the reporting machine; none are copied from documentation.

Warmup 20. Samples 200. Profile "release".

| Algorithm | Category | Standard | Keygen (ms) | Sign (ms) | Verify (us) | Public key | Signature |
|---|---|---|---|---|---|---|---|
| ML-DSA-44 | 2 | final | 0.24 | 0.93 | 115.3 | 1312 B | 2420 B |
| ML-DSA-65 | 3 | final | 0.54 | 1.65 | 178.4 | 1952 B | 3309 B |
| ML-DSA-87 | 5 | final | 0.62 | 1.54 | 275.1 | 2592 B | 4627 B |
| Falcon-512 | 1 | DRAFT | 26.43 | 1.34 | 26.9 | 897 B | 666 B |
| Falcon-1024 | 5 | DRAFT | 49.78 | 2.95 | 51.3 | 1793 B | 1280 B |

## Trade-offs, not a winner

- Falcon verification is the cheapest of the family, and its signatures are the smallest at the same security category.
- Falcon key generation is one to two orders of magnitude slower than ML-DSA, because it must sample an NTRU trapdoor and retry.
- Falcon signing depends on a floating-point Gaussian sampler, which carries constant-time risks that ML-DSA's uniform sampling avoids.
- ML-DSA is final (FIPS 204). Falcon's encoding is still a draft, so any Falcon integration carries migration risk that ML-DSA does not.
