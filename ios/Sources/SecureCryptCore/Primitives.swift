import Foundation
import Crypto
import CArgon2
import CScrypt

public enum CryptoError: Error, Equatable { case badKeyLength, badSharedSecret, kdfFailed, authFailed, badArgument }

/// Thin wrappers over swift-crypto (no hand-written ciphers) plus the two C reference KDFs.
public enum Prim {
    public static func random(_ n: Int) -> [UInt8] { var g = SystemRandomNumberGenerator(); return (0..<n).map { _ in UInt8.random(in: 0...255, using: &g) } }

    public static func sha256(_ parts: [UInt8]...) -> [UInt8] {
        var h = SHA256(); for p in parts { h.update(data: p) }; return Array(h.finalize())
    }

    /// HMAC-SHA-256. An empty key is treated as 32 zero bytes (matches Android `Hkdf.hmac`).
    public static func hmac(key: [UInt8], _ data: [UInt8]) -> [UInt8] {
        let k = key.isEmpty ? [UInt8](repeating: 0, count: 32) : key
        return Array(HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: k)))
    }
    static func hmacRaw(key: [UInt8], _ data: [UInt8]) -> [UInt8] {   // key used as given (PBKDF2)
        Array(HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key)))
    }

    // HKDF-SHA-256 (RFC 5869)
    public static func hkdfExtract(salt: [UInt8], ikm: [UInt8]) -> [UInt8] { hmac(key: salt, ikm) }
    public static func hkdfExpand(prk: [UInt8], info: [UInt8], length: Int) -> [UInt8] {
        precondition(length >= 1 && length <= 255 * 32)
        var out = [UInt8](); var t = [UInt8](); var c: UInt8 = 1
        while out.count < length {
            t = hmac(key: prk, t + info + [c]); out.append(contentsOf: t); c &+= 1
        }
        return Array(out.prefix(length))
    }
    public static func hkdf(ikm: [UInt8], salt: [UInt8], info: [UInt8], length: Int = 32) -> [UInt8] {
        hkdfExpand(prk: hkdfExtract(salt: salt, ikm: ikm), info: info, length: length)
    }

    // AES-256-GCM: returns ciphertext || tag(16)
    public static func gcmSeal(key: [UInt8], nonce: [UInt8], aad: [UInt8], _ plain: [UInt8]) throws -> [UInt8] {
        guard key.count == 32, nonce.count == 12 else { throw CryptoError.badArgument }
        let box = try AES.GCM.seal(plain, using: SymmetricKey(data: key), nonce: AES.GCM.Nonce(data: nonce), authenticating: aad)
        return Array(box.ciphertext) + Array(box.tag)
    }
    /// Throws `authFailed` on any failure (never says why).
    public static func gcmOpen(key: [UInt8], nonce: [UInt8], aad: [UInt8], _ ctTag: [UInt8]) throws -> [UInt8] {
        guard key.count == 32, nonce.count == 12, ctTag.count >= 16 else { throw CryptoError.authFailed }
        do {
            let n = ctTag.count - 16
            let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce), ciphertext: ctTag[0..<n], tag: ctTag[n...])
            return Array(try AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: aad))
        } catch { throw CryptoError.authFailed }
    }

    // X25519
    public static func x25519Public(_ priv: [UInt8]) throws -> [UInt8] {
        guard priv.count == 32 else { throw CryptoError.badKeyLength }
        return Array(try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: priv).publicKey.rawRepresentation)
    }
    /// Rejects the all-zero shared secret.
    public static func x25519(_ priv: [UInt8], _ pub: [UInt8]) throws -> [UInt8] {
        guard priv.count == 32, pub.count == 32 else { throw CryptoError.badKeyLength }
        do {
            let k = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: priv)
            let s = try k.sharedSecretFromKeyAgreement(with: Curve25519.KeyAgreement.PublicKey(rawRepresentation: pub))
            let out = s.withUnsafeBytes { Array($0) }
            if out.allSatisfy({ $0 == 0 }) { throw CryptoError.badSharedSecret }
            return out
        } catch { throw CryptoError.badSharedSecret }
    }

    // Ed25519 (seed based). Signatures from some backends are randomized: compare by verifying, not by bytes.
    public static func ed25519Public(seed: [UInt8]) throws -> [UInt8] {
        guard seed.count == 32 else { throw CryptoError.badKeyLength }
        return Array(try Curve25519.Signing.PrivateKey(rawRepresentation: seed).publicKey.rawRepresentation)
    }
    public static func ed25519Sign(seed: [UInt8], _ msg: [UInt8]) throws -> [UInt8] {
        guard seed.count == 32 else { throw CryptoError.badKeyLength }
        return Array(try Curve25519.Signing.PrivateKey(rawRepresentation: seed).signature(for: msg))
    }
    public static func ed25519Verify(pub: [UInt8], _ msg: [UInt8], sig: [UInt8]) -> Bool {
        guard pub.count == 32, sig.count == 64, let k = try? Curve25519.Signing.PublicKey(rawRepresentation: pub) else { return false }
        return k.isValidSignature(sig, for: msg)
    }

    // PBKDF2-HMAC-SHA256 (built on HMAC). Empty password -> one 0x00 byte key (matches Android Pbkdf2Kdf).
    public static func pbkdf2(password: [UInt8], salt: [UInt8], iterations: Int, length: Int = 32) -> [UInt8] {
        let key = password.isEmpty ? [0] : password
        var out = [UInt8](); var block: UInt32 = 1
        while out.count < length {
            var u = hmacRaw(key: key, salt + BE.u32(block)); var t = u
            if iterations > 1 { for _ in 2...iterations { u = hmacRaw(key: key, u); for j in 0..<t.count { t[j] ^= u[j] } } }
            out.append(contentsOf: t); block += 1
        }
        return Array(out.prefix(length))
    }

    // Argon2id v1.3 (reference C). p1 = memory KiB, t = iterations, lanes.
    public static func argon2id(password: [UInt8], salt: [UInt8], memoryKiB: Int, iterations: Int, lanes: Int, length: Int = 32) throws -> [UInt8] {
        var out = [UInt8](repeating: 0, count: length)
        let pw = password.isEmpty ? [UInt8(0)] : password   // never pass a NULL pointer; see note below
        let rc: Int32 = password.isEmpty
            ? argon2id_hash_raw(UInt32(iterations), UInt32(memoryKiB), UInt32(lanes), nil, 0, salt, salt.count, &out, length)
            : argon2id_hash_raw(UInt32(iterations), UInt32(memoryKiB), UInt32(lanes), pw, pw.count, salt, salt.count, &out, length)
        guard rc == 0 else { throw CryptoError.kdfFailed }
        return out
    }

    // scrypt (Tarsnap reference). N = 2^logN.
    public static func scrypt(password: [UInt8], salt: [UInt8], logN: Int, r: Int, p: Int, length: Int = 32) throws -> [UInt8] {
        var out = [UInt8](repeating: 0, count: length)
        let rc = crypto_scrypt(password, password.count, salt, salt.count, UInt64(1) << UInt64(logN), UInt32(r), UInt32(p), &out, length)
        guard rc == 0 else { throw CryptoError.kdfFailed }
        return out
    }

    /// NFKC then UTF-8 (SCF5 and legacy formats).
    public static func passwordBytes(_ s: String) -> [UInt8] { Array(s.precomposedStringWithCompatibilityMapping.utf8) }
}

/// Incremental SHA-256 (swift-crypto).
public struct SHA256Stream {
    private var h = SHA256()
    public init() {}
    public mutating func update(_ b: [UInt8]) { h.update(data: b) }
    public mutating func finish() -> [UInt8] { Array(h.finalize()) }
}
