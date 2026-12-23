# Testing and verification

| Check | Command | Result recorded in |
|---|---|---|
| JVM unit/negative/fuzz/vector tests | `./gradlew :core:test` (JUnit 4) | formal/results/kotlin-tests.txt (31/31 passed, run with a JUnit-API shim + kotlinc 2.0.20 / JDK 21) |
| Independent implementation | `python3 tools/scf5_ref.py docs/test-vectors/scf5-v1.txt` (needs `cryptography`) | formal/results/python-reference.txt |
| State machine model | `java -cp tla2tools.jar tlc2.TLC -config formal/SCF5Stream_ok.cfg -deadlock formal/SCF5Stream.tla` | formal/results/tlc-*.txt |
| Symbolic protocol model | `tamarin-prover --derivcheck-timeout=0 --prove formal/scf5.spthy` (needs Maude) | formal/results/tamarin-summary.txt |
| Regenerate vectors | run `com.securecrypt.core.VectorGen docs/test-vectors/scf5-v1.txt` | — |

Covered cases: RFC 5869 / 7748 / 8032 / PBKDF2 vectors; sizes 0, 1, chunk±1, multiples; all recipient types; multi-recipient; wrong key/password/type; **every single-bit flip** (exhaustive on a small file, sampled on multi-chunk), **every truncation**, trailing data, chunk delete/swap/duplicate/replay, cross-file chunk transplant, recipient-list manipulation, invalid/oversized headers, KDF-parameter inflation, signatures (valid, wrong sender, required, replayed), cancellation, progress, IO failure, transactional file cleanup, path-traversal extension, 6000 random mutations (only `Scf5Exception` allowed).
Not covered: Android instrumentation, Keystore, UI, device memory/battery benchmarks, interrupted-process (kill -9) recovery beyond `cleanupTemp`.
