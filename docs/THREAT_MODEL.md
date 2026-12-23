# Threat model (SCF5 core)

**Assets:** file contents, file metadata (extension), recipient/sender secrets, integrity and completeness of decrypted files.
**Adversary (in scope):** controls storage/network, can read, modify, truncate, reorder, replay, splice and forge files; can encrypt to any public key; can submit malformed or oversized headers (DoS); can compromise a recipient or signer key at a later time (limits listed in PROOFS.md §7); can offline-guess passwords.
**Out of scope:** malware/root on the device, screen/clipboard capture, keyloggers, side channels, RNG failure, coercion, quantum attacks, traffic analysis (sizes), Android backup of app data.
| Threat | Mitigation | Residual |
|---|---|---|
| Ciphertext tampering | per-chunk GCM, header as AAD, commit | none within A1–A3 |
| Truncation / extension | final flag in nonce, one-chunk lookahead | none within A1 |
| Reorder / replay / cross-file splice | index in nonce, per-file keys, header binding | none within A1–A3 |
| Header parameter abuse (KDF/memory bombs) | length, count and KDF-bound checks before work | CPU cost of ≤ 4 password records |
| Path traversal via metadata | extension allow-list `[A-Za-z0-9]{1,16}` | — |
| Partial plaintext of a failed file | temp file + atomic rename, cleanup of `.scf5.*.scf5tmp` (age + ownership checks) | plaintext chunks existed transiently in the temp file |
| Nonce reuse | counter + per-file keys, hard limit | RNG failure |
| Weak password | KDF cost, min length (app) | guessing offline |
| Sender spoofing | optional Ed25519 signature, trusted-sender policy | requires user-verified sender fingerprints |
