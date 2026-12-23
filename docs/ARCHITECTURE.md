# Architecture

```
SecureCrypt/
├── core/                       pure Kotlin/JVM, no Android, no third-party dependencies  ← the verified part
│   └── src/main/kotlin/com/securecrypt/core/
│        ├── Primitives.kt      interfaces Curve25519, PasswordKdf; HKDF, SHA-256, PBKDF2 reference
│        ├── Scf5.kt            SCF5 engine: header, records, key schedule, chunk stream, signature, hooks
│        └── Scf5Files.kt       transactional file API (temp + fsync + atomic rename, extension allow-list)
│   └── src/test/kotlin/…       JDK Curve25519 impl, 31 tests, vector generator, benchmark
├── app/                        Android UI + legacy ENC2/3/4, STG3  (unchanged except Scf5Bridge.kt)
│   └── Scf5Bridge.kt           BouncyCastle implementations of Curve25519 and Argon2id + Scf5 factory
├── formal/                     Tamarin model, TLA+ model, recorded results
├── docs/                       specification, proofs, threat model, test vectors
└── tools/scf5_ref.py           independent reference decryptor
```
Rule: UI → application code → `Scf5` → primitive interfaces. The core never imports Android or BouncyCastle; algorithms are injected (`Scf5Config`). Not yet done: the planned `features/` split, Room/data layer, Key Vault (Keystore/StrongBox wrapping, rotation, recovery), Material 3 redesign — see CHANGELOG "Not done".
