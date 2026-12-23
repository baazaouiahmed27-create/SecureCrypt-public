# SecureCrypt 2.3.2 — Security review and engineering status

## Changes in 2.3.2

1. **AES-GCM nonce counter safety**
   - Chunk counters are represented as `Long` internally.
   - The 32-bit nonce suffix is range-checked before conversion.
   - Encryption refuses to exceed the available per-file chunk-index space; decryption rejects impossible overlong sequences.
2. **Temporary key material cleanup**
   - Per-file AES keys are zeroed in `finally` after encryption/decryption.
   - X25519 shared-secret byte arrays are zeroed immediately after HKDF.
   - Password UTF-8 buffers and HKDF PRK cleanup from 2.3.1 remain in place.
3. **InputStream robustness**
   - A zero-byte bulk read falls back to a single-byte read, avoiding a possible infinite loop with unusual stream wrappers.
4. **Key-ring record validation**
   - Malformed preference records are ignored rather than allowing one invalid Base64/value record to break the entire key list.
   - Key kinds, versions, public-key sizes and wrapped-secret blob sizes are checked before constructing entries.
5. **Regression coverage**
   - Added a stream round-trip test whose source returns zero on its first bulk read.

## Important limitations — not claimed as solved

- STG3 still uses a custom pixel permutation and fixed salt; it is not steganographically secure. In public-key mode, placement is publicly derivable from the recipient public key.
- ENC4 still uses a 64-bit random prefix plus a 32-bit chunk index. The implementation now prevents index-space exhaustion, but a future protocol revision should formally define key separation, per-file key derivation, and test vectors before changing the wire format.
- `decryptStream` writes authenticated chunks to its supplied output stream as it proceeds. The Android file workflow writes to a private temporary file and exposes it only after complete verification; callers of the low-level API must provide equivalent transactional handling.
- There is no multi-recipient envelope format or authenticated sender identity/signature workflow yet.
- No post-quantum hybrid KEM is implemented. It must not be bolted onto the existing HKDF input without a reviewed protocol.
- LSB matching and PNG-only handling do not establish resistance to modern steganalysis.
- No independent cryptographic audit or Android device penetration test has been performed.

## Verification status

Source-level edits and regression test additions are included. This environment does not provide the Gradle wrapper, a configured Gradle installation, Android SDK, or release keystore. Therefore Android compilation, JVM test execution, APK/AAB generation, and device behavior are **not verified** here. Verify in Android Studio with `./gradlew test` and `./gradlew assembleDebug`; configure a private release keystore before release packaging.

## Next engineering phase for SecureCrypt 3.0

The next major version should be designed as a protocol project, not as a superficial algorithm swap:

- Specify a versioned authenticated container with random content-encryption keys and recipient key-wrapping records.
- Design sender authentication with explicit identity/fingerprint trust and Ed25519 signatures.
- Design a new steganographic envelope with fresh per-image randomness and recipient-private derivation; retain legacy extraction only if compatibility is still desired.
- Evaluate a maintained ML-KEM implementation and define a downgrade-resistant hybrid protocol with independent test vectors.
- Move long-running file operations to bounded streaming pipelines and transactional output APIs.
- Add dependency review, Android lifecycle/backup/clipboard testing, fuzzing, and independent external review.
