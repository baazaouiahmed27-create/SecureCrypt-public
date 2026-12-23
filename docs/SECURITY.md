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
* The Argon2id/X25519/Ed25519 **BouncyCastle adapters were not executed**; the JVM tests use JDK implementations and PBKDF2.
* No independent cryptographic audit, no device penetration test, no side-channel analysis, no external review of the proofs.

## Device verification
The Android and iOS applications have been built and tested on physical devices. File exchange between Android and iOS was tested successfully with no known interoperability issues. This is an integration test result, not an independent security audit.

The built artifacts are published in the [GitHub Releases](https://github.com/baazaouiahmed27-create/SecureCrypt-public/releases) section, including an Android APK, an unsigned iOS IPA, and SHA-256 checksums.

## Known limitations (carried over and still true)
STG3 steganography is not steganographically secure (custom permutation, fixed salt, PNG/LSB); no multi-device key backup protocol; no post-quantum KEM; file length and the number/type of recipients are visible; without the signature flag there is no sender authentication; plaintext written before the final check must be treated as untrusted (use `Scf5Files`).

## Reporting
Report vulnerabilities privately to the project maintainer before public disclosure.
