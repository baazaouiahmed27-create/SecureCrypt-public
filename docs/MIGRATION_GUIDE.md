# Migration

* **Legacy decryption stays.** `Crypto.kt` (ENC2/ENC3/ENC4), `KeyRing.kt` and STG3 were not modified. Do not delete them before a decrypt test with real files of each legacy version on a device.
* **Dispatch by magic bytes:** `"SCF5"` → `Scf5`; `"ENC2"/"ENC3"/"ENC4"` → legacy. (`Scf5.inspect` returns NOT_SCF5 for legacy files.)
* **Keys:** X25519 private keys (32 B) and symmetric keys (32 B) from KeyRing V1/V2 are directly usable as SCF5 identities/recipients. Ed25519 signing seeds are new and must be generated and stored separately from encryption keys.
* **Switching new encryption to SCF5** is a one-line change in the app layer, but must wait for: Android build + `./gradlew :core:test`, on-device round trips for all recipient types, and the Keystore-backed Key Vault.
* **Password files:** SCF5 password records use the KDF id in the header (Argon2id id 2 on Android via `Scf5Bridge`, PBKDF2 id 1 on JVM). A file made with id 2 cannot be opened by a build that lacks id 2 (it returns NO_MATCHING_RECIPIENT).
