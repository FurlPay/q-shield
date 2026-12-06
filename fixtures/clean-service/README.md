# Clean-service fixture

Negative control for the Q-SHIELD pipeline. It uses AES-256-GCM, SHA-256 and an
OS CSPRNG, and only *mentions* post-quantum algorithms in a migration plan.

Expected behaviour:

- no `SHOR_BROKEN` or `CLASSICALLY_BROKEN` hits;
- PQ references are classified `PQ_IMPLEMENTED_UNVERIFIED`, never `PQ_READY`;
- the defensive policy passes if the only findings are informational or low.

The fixture proves that the scanner does not equate a PQ algorithm name with a
verified post-quantum implementation.
