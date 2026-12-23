# SCF5 v1 — normative format specification

Status: **draft-1, implemented in `core/` and cross-checked by an independent Python decryptor (`tools/scf5_ref.py`).**
Words MUST/MUST NOT are used as in RFC 2119. All integers are big-endian. `‖` is concatenation.

## 1. Primitives (suite 0x01)
| Role | Algorithm |
|---|---|
| AEAD | AES-256-GCM, 96-bit nonce, 128-bit tag |
| KDF | HKDF-SHA-256 (RFC 5869); every output here is 32 bytes |
| Hash | SHA-256 |
| Key agreement | X25519 (RFC 7748); an all-zero shared secret MUST be rejected |
| Signature (optional) | Ed25519 (RFC 8032), seed-based keys |
| Password KDF | id 1 = PBKDF2-HMAC-SHA256 (p1 = iterations, p2 = p3 = 0), id 2 = Argon2id v1.3 (p1 = memory KiB, p2 = iterations, p3 = lanes). Password = NFKC-normalised UTF-8. |

## 2. File layout
```
header = pre ‖ commit
pre    = "SCF5"(4) ‖ version(1)=1 ‖ suite(1)=1 ‖ flags(1) ‖ chunkLog2(1) ‖ fileSalt(32) ‖ nRec(2) ‖ record*nRec
record = type(1) ‖ bodyLen(2) ‖ body(bodyLen)
commit = 32 bytes (§4)
file   = header ‖ chunk_0 ‖ … ‖ chunk_{n-1}          (n ≥ 1, no trailer)
chunk_i = AES-GCM(K_chunk, nonce(i, f_i), AAD = header, P_i)    (ciphertext ‖ 16-byte tag)
```
* `flags`: bit0 = signed. All other bits MUST be 0 (reject otherwise).
* `chunkLog2` ∈ [12, 24]; chunk plaintext size C = 2^chunkLog2. Default 20 (1 MiB).
* `nRec` ∈ [1, 32]; `bodyLen` ≤ 512; at most 4 password records. Unknown record types are skipped (but still covered by the header hash).
* `nonce(i, f) = u64(i) ‖ u32(f)`, f = 1 for the last chunk, else 0. `i` ∈ [0, 2^32−1]; an encryptor MUST refuse to exceed it.
* All chunks except the last carry exactly C plaintext bytes; the last carries 0…C bytes. Chunk ciphertext length is therefore C+16 for all but the last. A decryptor determines "last" by reading one chunk ahead (end of file).
* Header total length is bounded (≤ 42 + 32·515 + 32 bytes); parsers MUST check each length before allocating.

## 3. Records (all wrap the 32-byte file key FK; `A0 = "SCF5-v1 wrap" ‖ 01 ‖ 01 ‖ fileSalt`)
| type | body | wrap key | wrap AAD |
|---|---|---|---|
| 1 X25519 (80 B) | `E(32) ‖ wrapped(48)` | `HKDF(ikm = X25519(e, R), salt = E‖R, info = "SCF5-v1 x25519-wrap"‖fileSalt)` with fresh ephemeral `e` per record | `A0 ‖ 01 ‖ E ‖ R` |
| 2 password (93 B) | `kdfId(1) ‖ p1(4) ‖ p2(4) ‖ p3(4) ‖ rsalt(32) ‖ wrapped(48)` | `HKDF(ikm = KDF(pw, rsalt, p1,p2,p3), salt = rsalt, info = "SCF5-v1 pw-wrap"‖fileSalt)` | `A0 ‖ 02 ‖ body[0..45)` |
| 3 symmetric (80 B) | `rsalt(32) ‖ wrapped(48)` | `HKDF(ikm = key(32), salt = rsalt, info = "SCF5-v1 sym-wrap"‖fileSalt)` | `A0 ‖ 03 ‖ rsalt` |

`wrapped = AES-GCM(wrapKey, nonce = 0^12, AAD, FK)` (32 + 16 bytes). The zero nonce is safe because every wrap key is used for exactly one encryption (fresh `e` / fresh `rsalt`). There are no key identifiers: a recipient trial-unwraps the records of its own type (recipient anonymity at the format level). Untrusted KDF parameters MUST be bounds-checked **before** running the KDF.

## 4. Key schedule
```
hdrHash  = SHA-256(pre)
PRK      = HKDF-Extract(salt = fileSalt, ikm = FK)
K_chunk  = HKDF-Expand(PRK, "SCF5-v1 chunk key" ‖ hdrHash, 32)
commit   = HKDF-Expand(PRK, "SCF5-v1 key commit" ‖ hdrHash, 32)
```
A decryptor MUST verify `commit` in constant time before decrypting any chunk, and MUST fail with a single generic error class on any failure.

## 5. Plaintext layering
`P = u16(metaLen) ‖ meta(≤255, UTF-8 extension) ‖ content ‖ [sigBlock]` split into chunks.
If `flags.signed`: `sigBlock = senderPub(32) ‖ Ed25519(seed, "SCF5-v1 signature" ‖ hdrHash ‖ SHA-256(u16(metaLen) ‖ meta ‖ content))`. The signature is inside the AEAD, so the sender identity is hidden from outsiders and bound to the header (hence to the recipient list).
`meta` is attacker-influenced data: an implementation MUST NOT use it as a path (reference: only `[A-Za-z0-9]{1,16}` is accepted as an extension).

## 6. Decryption algorithm (normative order)
1. Magic → `NOT_SCF5`. Version/suite → `UNSUPPORTED_VERSION`. Reserved flags/chunk size → `MALFORMED_HEADER`. Counts/lengths over limits → `LIMIT_EXCEEDED`. Short read → `TRUNCATED`.
2. Try records of the identity's type; first authenticated unwrap gives FK, otherwise `NO_MATCHING_RECIPIENT`.
3. Derive keys, check `commit` → `KEY_COMMITMENT_FAILED`.
4. For each chunk in order (one-chunk lookahead): GCM-decrypt with `nonce(i, isLast)` and AAD = header → `AUTHENTICATION_FAILED` / `TRUNCATED`.
5. Parse metadata, verify signature if flagged (`SIGNATURE_INVALID`, `SENDER_NOT_TRUSTED`, `SIGNATURE_REQUIRED`).
Output released before step 5 completes is **unauthenticated as a whole file** (each chunk is authentic, completeness/signature are not yet known). Applications MUST write to a temporary file and publish it only after success (`Scf5Files`).

## 7. Test vectors
`docs/test-vectors/scf5-v1.txt` (4 vectors: symmetric/empty, X25519/multi-chunk, password, signed). Generated with a deterministic RNG by `core/src/test/.../VectorGen.kt`; **verified by the independent Python implementation `tools/scf5_ref.py`**, which shares no code with the Kotlin core.
