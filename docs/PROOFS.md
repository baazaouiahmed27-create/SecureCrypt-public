# SCF5 v1 — security argument

**What "proven" means here, precisely.** Four layers, from strongest to weakest:
1. **Pen-and-paper reductions** (§3–§6): game-based proofs that reduce SCF5's security to standard assumptions. *Not* machine-checked, *not* externally reviewed.
2. **Machine-checked symbolic model** (§7): Tamarin proved 6 lemmas (secrecy, ordering/mixing, truncation, executability) in the Dolev-Yao model.
3. **Machine-checked state-machine model** (§7): TLC exhaustively checked the chunk state machine (184,338 states) and found the expected attacks in two negative controls.
4. **Testing** (docs/TESTING.md): the Kotlin implementation is tested (31 tests, exhaustive single-bit-flip and truncation tests, 6000-case fuzzing, RFC vectors, independent Python decryptor). **The implementation itself is not formally verified.**

Nothing here says SCF5 is "absolutely secure"; §8 lists what is outside the proofs.

## 1. Assumptions
* **A1** AES-256 is a PRP; AES-GCM is a nonce-based AEAD (IND-CPA + INT-CTXT) with the standard bounds.
* **A2** HMAC-SHA-256 is a PRF; HKDF-Extract/Expand are therefore PRFs keyed by their salt/PRK resp.
* **A3** SHA-256 is collision resistant (and its compression function is).
* **A4** PRF-ODH holds for X25519 with HKDF-Extract (implied by gap-DH in the ROM).
* **A5** Ed25519 is EUF-CMA.
* **A6** The password KDF behaves as a work-factor-bounded random oracle (only offline-guessing bounds are claimed).

## 2. Lemma 1 (nonce uniqueness) — elementary, also model-checked
(i, f) ↦ u64(i)‖u32(f) is injective on [0,2³²−1]×{0,1}. The encryptor emits each index once, in increasing order, and f = 1 only on the final chunk, so within one file no (key, nonce) pair repeats; it refuses i > 2³²−1 (`LIMIT_EXCEEDED`). Across files, K_chunk = Expand(Extract(salt, FK), L‖H(pre)) with fresh uniform (salt, FK) ∈ {0,1}⁵¹²; two files share a chunk key only with probability ≤ q²·2⁻²⁵⁶ + q·Adv^{PRF}_{HMAC} for q files. TLC checks the in-file part (`NonceUnique`, `CounterBounded`, `FinalOnlyLast`, `RefusalSound`).

## 3. Theorem 1 (stream encryption, STREAM-style)
Let K be uniform (replace K_chunk by random using A2). For an adversary making at most q chunk queries (≤ 2¹⁶ AES blocks each, total σ blocks) and q_v verification attempts:

 Adv^{priv}_{SCF5-stream}(A) ≤ Adv^{ind-cpa}_{GCM}(A′), Adv^{auth}_{SCF5-stream}(A) ≤ Adv^{int-ctxt}_{GCM}(A″)

*Proof sketch.* (Privacy) every chunk uses a distinct nonce (Lemma 1) under one key, so replace GCM by an ideal AEAD chunk by chunk (hybrid over ≤ q chunks). (Integrity) Suppose the decryptor accepts a stream S ≠ the honest ciphertext stream. Consider the first position j where S_j ≠ honest chunk j, or where S is longer/shorter. The decryptor checks S_j with nonce (j, isLast(S, j)) and AAD = header. Cases: (a) S_j ≠ honest_j and isLast flag consistent: S_j is a fresh valid ciphertext under nonce (j,f) — a GCM forgery. (b) S is shorter than honest, so S_j is the last chunk decrypted with f = 1 although the honest encryptor used f = 0 at that index (or S_j was honest_j with f = 0): the tag was produced under a different nonce — a forgery under nonce (j,1) unless the honest file also has f = 1 at j, i.e. j is the honest last index, contradicting "shorter". (c) S longer: the honest last chunk (f = 1) is decrypted with f = 0 — forgery under (j,0). (d) Reordered/duplicated/spliced chunks: chunk at position j is honest_{j′} with j′ ≠ j, nonce mismatch ⇒ forgery; chunks from another file fail because K_chunk and AAD differ (Lemma 1, A3). Hence acceptance implies S = honest stream except with Adv^{int-ctxt}_{GCM}. ∎ 
*Concrete size (standard GCM bounds, small constants omitted).* privacy ≲ σ²/2¹²⁸; each forgery attempt ≲ (2¹⁶+1)/2¹²⁸ ≈ 2⁻¹¹², so q_v ≤ 2⁶⁴ attempts leave ≤ 2⁻⁴⁸. TLC machine-checks the combinatorial core of (a)–(d) with idealised AEAD.

## 4. Theorem 2 (header binding, key commitment, recipient consistency)
(a) *Binding.* K_chunk and commit are Expand outputs on input L‖SHA-256(pre). If pre′ ≠ pre then H(pre′) ≠ H(pre) (A3) and, by A2, both values are independent of the originals ⇒ a modified header passes the commit check with probability ≤ 2⁻²⁵⁶ + Adv^{PRF} + Adv^{CR}.
(b) *Commitment.* (FK, pre) ≠ (FK′, pre′) with equal commit imply an HMAC collision on distinct (key, message) pairs. Keys are 32 B < the 64 B block, so distinct keys give distinct padded blocks and the collision is a collision of the SHA-256 compression function (A3). No partitioning/"invisible salamander" attack exists on the content key.
(c) *Recipient consistency.* A malicious sender wrapping different FKs for different recipients cannot make two recipients accept different files: at most one FK matches `commit`; the other recipient gets `KEY_COMMITMENT_FAILED`.

## 5. Theorem 3 (key wrapping)
Honest recipient with key x: Adv(distinguish FK from random given the record) ≤ Adv^{PRF-ODH}(A4) + Adv^{ind-cpa/int-ctxt}_{GCM} (one query per wrap key, nonce 0 is therefore safe). Symmetric mode: ≤ Adv^{PRF}_{HMAC}. Password mode: the adversary's advantage is bounded by its offline guessing success against the KDF-stretched password (A6); SCF5 gives **no better than the password's entropy plus the KDF work factor**. The wrap AAD binds the file salt and the record context, so a record cannot be moved to another file. *Recipient anonymity is not claimed as a theorem.*

## 6. Theorem 4 (sender authentication, optional)
If a recipient accepts a signed file under trusted key S, then S signed (hdrHash, H(meta‖content)) unless EUF-CMA (A5) or collision resistance (A3) is broken. Because hdrHash covers the recipient list and file salt, a recipient cannot forward the plaintext under a new header and reuse the signature (tested: `signatureCannotBeReplayedOntoAnotherEncryption`). The signature covers the *content*, not the chunking.
Without the signature flag SCF5 offers **no sender authentication in public-key/symmetric mode** (anyone holding the recipient public key can encrypt to it); this is by design and stated in SECURITY.md.

## 7. Machine-checked results (see formal/results/)
**Tamarin 1.10.0** (`formal/scf5.spthy`): `executable1/2`, `secrecy_chunk0/1`, `agreement_two_chunk`, `agreement_one_chunk` all **verified**. Tamarin initially **falsified** `agreement_one_chunk` when the recipient-key-compromise case was not excluded: with the recipient's long-term key the adversary learns FK, can re-chunk the same plaintext, and the whole-content signature still verifies. That is a faithful property of the design (content authenticity survives, chunk-boundary authenticity does not) and is now stated in the lemma and here.
**TLC** (`formal/SCF5Stream.tla`): `DecryptorSafe` and the four encoder invariants hold on 184,338 states (files of ≤ 3 chunks, adversary delivering any sequence of ≤ 4 honest chunks of two files). Negative controls — removing the final-flag check, or the index check — make TLC produce a truncation and a reordering attack respectively, so the model is sensitive to the properties it claims.
**Independent implementation:** `tools/scf5_ref.py` decrypts all vectors.

## 8. Not covered
Implementation correctness (tested, not verified); the platform AES-GCM/HKDF/X25519/Ed25519/Argon2 implementations; side channels and fault attacks; RNG quality; Android Keystore and key storage; UI and clipboard/backups; weak passwords; compromised devices; traffic analysis (file length is visible); denial of service beyond the stated parser limits; quantum adversaries (no PQ KEM yet); the symbolic model's abstractions (no lengths, one recipient, no password KDF). The pen-and-paper proofs have had **no independent review** — that review, and a third-party implementation audit, remain required before anyone relies on SCF5 for high-stakes secrets.
