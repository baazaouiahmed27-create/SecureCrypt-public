#!/usr/bin/env python3
"""Independent reference decryptor for SCF5 v1 (written from docs/CRYPTO_FORMAT.md, shares no code with the Kotlin core).
Usage: python3 tools/scf5_ref.py docs/test-vectors/scf5-v1.txt"""
import hashlib, hmac, struct, sys, unicodedata
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization as ser

def hk_ext(salt, ikm): return hmac.new(salt, ikm, hashlib.sha256).digest()
def hk_exp(prk, info): return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()   # 32-byte outputs only
def hkdf(ikm, salt, info): return hk_exp(hk_ext(salt, ikm), info)

def decrypt(ct: bytes, kind: str, identity: str, iters: int = 0):
    assert ct[:4] == b"SCF5" and ct[4] == 1 and ct[5] == 1
    flags, log2 = ct[6], ct[7]; salt = ct[8:40]; n = struct.unpack(">H", ct[40:42])[0]
    pos = 42; recs = []
    for _ in range(n):
        t = ct[pos]; ln = struct.unpack(">H", ct[pos+1:pos+3])[0]; recs.append((t, ct[pos+3:pos+3+ln])); pos += 3 + ln
    pre = ct[:pos]; commit = ct[pos:pos+32]; hdr = ct[:pos+32]; body = ct[pos+32:]
    base = b"SCF5-v1 wrap" + bytes([1, 1]) + salt
    fk = None
    for t, b in recs:
        try:
            if kind == "sym" and t == 3:
                rs, w = b[:32], b[32:]; wk = hkdf(bytes.fromhex(identity), rs, b"SCF5-v1 sym-wrap" + salt)
                fk = AESGCM(wk).decrypt(b"\0"*12, w, base + b"\x03" + rs)
            elif kind == "x25519" and t == 1:
                priv = X25519PrivateKey.from_private_bytes(bytes.fromhex(identity))
                my = priv.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
                e, w = b[:32], b[32:]; sh = priv.exchange(X25519PublicKey.from_public_bytes(e))
                wk = hkdf(sh, e + my, b"SCF5-v1 x25519-wrap" + salt)
                fk = AESGCM(wk).decrypt(b"\0"*12, w, base + b"\x01" + e + my)
            elif kind == "password" and t == 2:
                kid, p1, p2, p3 = struct.unpack(">BIII", b[:13]); rs, w = b[13:45], b[45:]
                assert kid == 1 and p1 == iters
                out = hashlib.pbkdf2_hmac("sha256", unicodedata.normalize("NFKC", identity).encode(), rs, p1, 32)
                wk = hkdf(out, rs, b"SCF5-v1 pw-wrap" + salt)
                fk = AESGCM(wk).decrypt(b"\0"*12, w, base + b"\x02" + b[:45])
        except Exception:
            fk = None
        if fk: break
    assert fk, "no recipient matched"
    prk = hk_ext(salt, fk); h = hashlib.sha256(pre).digest()
    ck = hk_exp(prk, b"SCF5-v1 chunk key" + h); kc = hk_exp(prk, b"SCF5-v1 key commit" + h)
    assert hmac.compare_digest(kc, commit), "key commitment mismatch"
    cs = (1 << log2) + 16; chunks = [body[i:i+cs] for i in range(0, len(body), cs)] or [b""]
    pt = b""
    for i, c in enumerate(chunks):
        pt += AESGCM(ck).decrypt(struct.pack(">QI", i, 1 if i == len(chunks)-1 else 0), c, hdr)
    sender = None
    if flags & 1:
        pub, sig, pt = pt[-96:-64], pt[-64:], pt[:-96]
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, b"SCF5-v1 signature" + h + hashlib.sha256(pt).digest()); sender = pub
    ml = struct.unpack(">H", pt[:2])[0]; ext = pt[2:2+ml].decode(); return pt[2+ml:], ext, sender

if __name__ == "__main__":
    ok = 0
    for blk in open(sys.argv[1]).read().strip().split("\n\n"):
        v = dict(l.split("=", 1) for l in blk.splitlines())
        p, ext, snd = decrypt(bytes.fromhex(v["ciphertext"]), v["kind"], v["identity"], int(v.get("pbkdf2Iterations", 0)))
        assert p.hex() == v["plaintext"] and ext == v["ext"], v["name"]
        print("OK ", v["name"], "(signed by %s…)" % snd.hex()[:8] if snd else ""); ok += 1
    print(f"{ok} vectors verified by independent Python implementation")
