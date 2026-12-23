# SecureCrypt 3.0 (core) — security status

## What was done and how it was checked
| Claim | Evidence | Strength |
|---|---|---|
| SCF5 stream: confidentiality, tamper/reorder/truncate/splice detection | PROOFS.md §3, TLC model, 31 JVM tests incl. every single-bit flip and every truncation | pen-and-paper reduction + model-checked + tested |
| Header/recipient-list binding, key commitment | PROOFS.md §4, tests | reduction + tested |
| Key wrapping (X25519 / password / symmetric) | PROOFS.md §5, Tamarin secrecy lemmas | reduction + symbolic proof |
| Optional sender signature | PROOFS.md §6, Tamarin agreement lemmas | reduction + symbolic proof |
| Format implemented as specified | independent Python decryptor accepts all vectors | cross-implementation |
| Parser robustness | limits in the spec, header-fuzzing tests (6000 mutations) | tested only |

## NOT verified in the delivered build
* **No APK was built and no Android code was compiled or run** (no Android SDK/Gradle/Maven access in the build environment). The `:app` adapters (`Scf5Bridge.kt`) and the Gradle wiring are unverified source.
* The Argon2id/X25519/Ed25519 **BouncyCastle adapters were not executed**; the JVM tests use JDK implementations and PBKDF2.
* The app layers now route new encryption through SCF5 (ENC2/3/4 stay readable); this wiring has not been independently verified on devices.
* No independent cryptographic audit, no device penetration test, no side-channel analysis, no external review of the proofs.

## Known limitations (carried over and still true)
STG3 steganography is not steganographically secure (custom permutation, fixed salt, PNG/LSB); no multi-device key backup protocol; no post-quantum KEM; file length and the number/type of recipients are visible; without the signature flag there is no sender authentication; plaintext written before the final check must be treated as untrusted (use `Scf5Files`).

## Reporting
Report vulnerabilities privately to the project maintainer before public disclosure.
