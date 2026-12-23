# SecureCrypt 2.3.1 — Security hardening notes

## Changes applied in this revision

1. **KDF resource limits for untrusted ENC4 headers**
   - Argon2id is capped at 128 MiB, 4 iterations, 4 lanes, and a memory×iteration budget of 512 MiB-KiB units.
   - scrypt parameters are checked against explicit memory (256 MiB) and work (`N*r*p`) budgets before key derivation.
   - Added a regression test for an abusive scrypt header.
2. **Password-byte cleanup**
   - UTF-8 password byte arrays are zeroed in `finally` after scrypt/Argon2id derivation.
   - HKDF's intermediate PRK is zeroed after use.
3. **Release-signing fail-closed behavior**
   - A release build no longer falls back to the debug signing key.
   - Release packaging tasks fail unless a private release keystore is configured in `app/keystore.properties`.
4. **Version and documentation**
   - App version is now 2.3.1; documentation records the applied hardening and remaining limitations.

## Important remaining work (not implemented in this revision)

These require format/API redesign and independent test vectors; they should not be added as superficial patches:

- **STG4 redesign:** STG3 uses a custom Feistel-based permutation and a fixed salt for its stego-key derivation. Password/symmetric-key placement is therefore deterministic for a given secret. In public-key mode, the placement key is derived from the recipient's public key and is publicly computable. The payload confidentiality still comes from the encrypted payload, not STG3. A future STG4 should carry a fresh random per-image salt and, for public-key mode, derive placement from an ephemeral X25519 shared secret. Keep STG1/STG2/STG3 extraction for backwards compatibility.
- **Nonce lifecycle:** the current per-file random 64-bit prefix plus 32-bit chunk counter is bounded by a per-file key, but a future format should derive a distinct subkey per file and formally specify maximum chunk counts and nonce uniqueness.
- **Atomic decryption API:** the file UI already decrypts into a temporary cache file and only exposes it after all GCM tags validate. The lower-level `decryptStream` still writes authenticated chunks to the caller's output as it proceeds; a safer public API should own a temporary file and commit only after full-file verification.
- **Envelope encryption / multiple recipients:** requires a versioned container format with a random content-encryption key and authenticated recipient key-wrapping records.
- **Digital signatures:** Ed25519 signing and identity verification require explicit key ownership, trust/fingerprint UX, signature metadata, and verification-before-release behavior.
- **Post-quantum hybrid KEM:** ML-KEM integration should follow a reviewed hybrid protocol and a maintained provider implementation, with downgrade protection and test vectors. It is not safe to simply concatenate a second shared secret into the existing HKDF call.
- **Steganographic resistance:** LSB matching and a custom permutation do not establish resistance to modern steganalysis. PNG-only handling prevents lossy corruption but does not make the embedding undetectable.
- **External audit:** no source-only review can certify the Android app. Review Keystore usage, backups, clipboard/lifecycle behavior, dependencies, exported components, and release artifacts on devices.

## Compatibility

The applied changes do not change ENC2/ENC3/ENC4 or STG1/STG2/STG3 wire formats. Existing files remain readable, subject to the new resource caps for malformed or unusually expensive ENC4 KDF headers. Normal files produced by this app's existing defaults remain within the caps.

## Verification status

The archive was inspected and source edits were applied. This environment does not include the project's Gradle wrapper, Android SDK setup, or configured release keystore, so Android compilation, unit-test execution, and APK/AAB generation have **not** been verified here. Run `./gradlew test` and `./gradlew assembleDebug` in Android Studio/Gradle before relying on the build; configure a private release keystore before `assembleRelease` or `bundleRelease`.
