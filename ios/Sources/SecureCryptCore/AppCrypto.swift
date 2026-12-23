import Foundation

public enum Scheme: Sendable { case password, symmetric, publicKey }
public enum EncSecret { case password(String, legacy: Bool = false), symKey([UInt8]), publicKey([UInt8]) }
public enum DecSecret { case password(String), symKey([UInt8]), privateKey([UInt8]) }
public struct EncInfo { public let scheme: Scheme; public let ext: String; public let extHidden: Bool }

/// Error classes of the app-level crypto layer (UI maps them to localised strings; messages never reveal WHY decryption failed).
public enum AppCryptoError: Error, Equatable {
    case notEncrypted            // enc_not_app_format
    case corrupt                 // enc_corrupt
    case badSecretOrCorrupt      // err_bad_secret_or_corrupt (auth failure, wrong key, commitment…)
    case wrongSecretType(Scheme) // wrong_secret_type
    case keyInvalidLength        // key_invalid_length
    case keyExchangeFailed       // key_exchange_failed
    case tooManyChunks           // enc_too_many_chunks
    case cancelled, io, generic
}

/// Port of app/Crypto.kt: SCF5 for new data, ENC2/ENC3/ENC4 read (ENC2 + ENC4 also written) for compatibility.
public enum AppCrypto {
    static let chunk = 1 << 20, tag = 16, keyLen = 32
    static let magic2 = Array("ENC2".utf8), magic3 = Array("ENC3".utf8), magic4 = Array("ENC4".utf8)
    static let saltLen = 16, prefixLen = 8, field3 = 32, fixed2 = 29, fixed3 = 46, fixed4 = 58
    static let modeSym: UInt8 = 1, modePub: UInt8 = 2, modePw: UInt8 = 3
    static let kdfNone: UInt8 = 0, kdfScrypt: UInt8 = 1, kdfArgon: UInt8 = 2
    public static let argonMemKiB = 64 * 1024, argonIter = 3, argonLanes = 1
    static let scryptN = 17, scryptR = 8, scryptP = 1
    static let maxScryptLogN = 18, maxScryptR = 8, maxScryptP = 2, maxScryptMemory = 256 << 20, maxScryptWork = 4_194_304
    static let infoSym = Array("SecureCrypt ENC3 sym".utf8), infoPub = Array("SecureCrypt ENC3 pub".utf8)
    static let infoSym4 = Array("SecureCrypt ENC4 sym".utf8), infoPub4 = Array("SecureCrypt ENC4 pub".utf8)
    static let maxChunkIndex: UInt64 = 0xFFFF_FFFF
    nonisolated(unsafe) static let argon = Argon2idKdf()
    nonisolated(unsafe) static var scf5 = Scf5()

    // MARK: keys
    public static func newSymKey() -> [UInt8] { Prim.random(keyLen) }
    public static func newPrivateKey() -> [UInt8] { Prim.random(32) }
    public static func publicOf(_ priv: [UInt8]) throws -> [UInt8] { try requireKey(priv); return try Prim.x25519Public(priv) }
    public static func generatePassword() -> String { B64.urlEncode(Prim.random(15), padding: false) }
    public static func randomFileStem() -> String { Hex.encode(Prim.random(6)) }
    static func requireKey(_ k: [UInt8]) throws { if k.count != keyLen { throw AppCryptoError.keyInvalidLength } }
    static func x25519(_ priv: [UInt8], _ pub: [UInt8]) throws -> [UInt8] {
        try requireKey(priv); try requireKey(pub)
        do { return try Prim.x25519(priv, pub) } catch { throw AppCryptoError.keyExchangeFailed }
    }
    /// Legacy single-block HKDF (identical to RFC 5869 for 32-byte output).
    static func hkdf(_ ikm: [UInt8], _ salt: [UInt8], _ info: [UInt8]) -> [UInt8] { Prim.hkdf(ikm: ikm, salt: salt, info: info, length: 32) }

    public static func deriveKey(password: String, salt: [UInt8]) throws -> [UInt8] {
        var pw = Prim.passwordBytes(password); defer { wipe(&pw) }
        return try Prim.scrypt(password: pw, salt: salt, logN: scryptN, r: scryptR, p: scryptP)
    }
    struct Kdf { let id: UInt8; let p1: Int, p2: Int, p3: Int }
    static func safeScrypt(_ k: Kdf) -> Bool {
        guard (10...maxScryptLogN).contains(k.p1), (1...maxScryptR).contains(k.p2), (1...maxScryptP).contains(k.p3) else { return false }
        let n = 1 << k.p1
        return 128 * n * k.p2 <= maxScryptMemory && n * k.p2 * k.p3 <= maxScryptWork
    }
    static func deriveKey4(_ password: String, _ k: Kdf, _ salt: [UInt8]) throws -> [UInt8] {
        var pw = Prim.passwordBytes(password); defer { wipe(&pw) }
        switch k.id {
        case kdfScrypt: return try Prim.scrypt(password: pw, salt: salt, logN: k.p1, r: k.p2, p: k.p3)
        case kdfArgon: return try Prim.argon2id(password: pw, salt: salt, memoryKiB: k.p1, iterations: k.p2, lanes: k.p3)
        default: throw AppCryptoError.corrupt
        }
    }

    // MARK: STG3 key
    static let stegoSalt = Prim.sha256(Array("SecureCrypt STG3 salt v1".utf8))
    static let stegoInfo = Array("SecureCrypt STG3 key".utf8)
    static func stegoPassword(_ pw: String) throws -> [UInt8] {
        try deriveKey4(pw, Kdf(id: kdfArgon, p1: argonMemKiB, p2: argonIter, p3: argonLanes), stegoSalt)
    }
    public static func stegoKey(_ s: EncSecret) throws -> [UInt8] {
        switch s {
        case .password(let p, _): return try stegoPassword(p)
        case .symKey(let k): try requireKey(k); return hkdf(k, stegoSalt, stegoInfo)
        case .publicKey(let p): try requireKey(p); return hkdf(p, stegoSalt, stegoInfo)
        }
    }
    public static func stegoKey(_ s: DecSecret) throws -> [UInt8] {
        switch s {
        case .password(let p): return try stegoPassword(p)
        case .symKey(let k): try requireKey(k); return hkdf(k, stegoSalt, stegoInfo)
        case .privateKey(let k): return hkdf(try publicOf(k), stegoSalt, stegoInfo)
        }
    }

    // MARK: chunk engine (ENC2/3/4)
    static func nonce(_ prefix: [UInt8], _ i: UInt64) throws -> [UInt8] {
        if i > maxChunkIndex { throw AppCryptoError.tooManyChunks }
        return prefix + BE.u32(UInt32(i))
    }
    static func encryptChunks(_ src: ByteSource, _ dst: ByteSink, key: [UInt8], prefix: [UInt8], header: [UInt8]) throws {
        try dst.write(header)
        var i: UInt64 = 0; var cur = try readUpTo(src, chunk)
        while true {
            let nxt = try readUpTo(src, chunk); let last = nxt.isEmpty
            try dst.write(try Prim.gcmSeal(key: key, nonce: try nonce(prefix, i), aad: header + [last ? 1 : 0], cur))
            if last { break }
            if i == maxChunkIndex { throw AppCryptoError.tooManyChunks }
            cur = nxt; i += 1
        }
    }
    static func decryptChunks(_ src: ByteSource, _ dst: ByteSink, key: [UInt8], prefix: [UInt8], header: [UInt8]) throws {
        var i: UInt64 = 0; var cur = try readUpTo(src, chunk + tag)
        while true {
            if cur.count < tag { throw AppCryptoError.corrupt }
            let nxt = try readUpTo(src, chunk + tag); let last = nxt.isEmpty
            do { try dst.write(try Prim.gcmOpen(key: key, nonce: try nonce(prefix, i), aad: header + [last ? 1 : 0], cur)) }
            catch CryptoError.authFailed { throw AppCryptoError.badSecretOrCorrupt }
            if last { break }
            if i == maxChunkIndex { throw AppCryptoError.corrupt }
            cur = nxt; i += 1
        }
    }

    // MARK: headers
    struct LegacyHeader { let scheme: Scheme; let v4: Bool; let kdf: Kdf?; let field: [UInt8]; let prefix: [UInt8]; let ext: [UInt8]; let bytes: [UInt8] }
    static func need(_ s: ByteSource, _ n: Int, _ e: AppCryptoError) throws -> [UInt8] {
        let r = try readUpTo(s, n); if r.count < n { throw e }; return r
    }
    static func readHeader(_ src: ByteSource) throws -> LegacyHeader {
        let magic = try need(src, 4, .notEncrypted)
        if magic == magic2 {
            let rest = try need(src, fixed2 - 4, .notEncrypted)
            let n = Int(rest[rest.count - 1])
            let ext = try need(src, n, .corrupt)
            return LegacyHeader(scheme: .password, v4: false, kdf: nil, field: Array(rest[0..<16]), prefix: Array(rest[16..<24]), ext: ext, bytes: magic + rest + ext)
        }
        if magic == magic3 {
            let rest = try need(src, fixed3 - 4, .notEncrypted)
            let scheme: Scheme
            switch rest[0] { case modeSym: scheme = .symmetric; case modePub: scheme = .publicKey; default: throw AppCryptoError.notEncrypted }
            let n = Int(rest[rest.count - 1])
            let ext = try need(src, n, .corrupt)
            return LegacyHeader(scheme: scheme, v4: false, kdf: nil, field: Array(rest[1..<33]), prefix: Array(rest[33..<41]), ext: ext, bytes: magic + rest + ext)
        }
        if magic == magic4 {
            let rest = try need(src, fixed4 - 4, .notEncrypted)
            let scheme: Scheme
            switch rest[0] { case modeSym: scheme = .symmetric; case modePub: scheme = .publicKey; case modePw: scheme = .password; default: throw AppCryptoError.notEncrypted }
            let kid = rest[1]
            func si(_ o: Int) -> Int { Int(Int32(bitPattern: BE.readU32(rest, o))) }
            let k = Kdf(id: kid, p1: si(2), p2: si(6), p3: si(10))
            if scheme == .password {
                if kid == kdfScrypt { if !safeScrypt(k) { throw AppCryptoError.corrupt } }
                else if kid == kdfArgon { if !argon.acceptable(k.p1, k.p2, k.p3) { throw AppCryptoError.corrupt } }
                else { throw AppCryptoError.corrupt }
            } else if kid != kdfNone { throw AppCryptoError.corrupt }
            return LegacyHeader(scheme: scheme, v4: true, kdf: scheme == .password ? k : nil, field: Array(rest[14..<46]), prefix: Array(rest[46..<54]), ext: [], bytes: magic + rest)
        }
        throw AppCryptoError.notEncrypted
    }
    static func header4(mode: UInt8, kdf: Kdf?, field: [UInt8], prefix: [UInt8]) -> [UInt8] {
        magic4 + [mode, kdf?.id ?? kdfNone] + BE.u32(UInt32(truncatingIfNeeded: kdf?.p1 ?? 0)) + BE.u32(UInt32(truncatingIfNeeded: kdf?.p2 ?? 0))
            + BE.u32(UInt32(truncatingIfNeeded: kdf?.p3 ?? 0)) + field + prefix
    }

    /// Passes data through after stripping `extLen(1) | ext` from the start (ENC4).
    final class ExtStripper: ByteSink {
        let dst: ByteSink; var need = 1; var gotLen = false; var buf = [UInt8](); var ext = ""
        init(_ d: ByteSink) { dst = d }
        func write(_ b: [UInt8]) throws {
            var o = 0
            while need > 0 && o < b.count {
                let t = min(need, b.count - o); buf += b[o..<o + t]; o += t; need -= t
                if need == 0 && !gotLen { gotLen = true; need = Int(buf[0]); buf = []; if need == 0 { ext = "" } }
                else if need == 0 { ext = String(decoding: buf, as: UTF8.self); buf = [] }
            }
            if o < b.count { try dst.write(Array(b[o...])) }
        }
        func flush() throws { try dst.flush() }
        func complete() throws { if need != 0 { throw AppCryptoError.corrupt } }
    }

    // MARK: ENC2 / ENC4 encryption (SCF5 is the default for new data)
    public static func encryptLegacy(src: ByteSource, dst: ByteSink, secret: EncSecret, ext: String = "") throws {
        var e = Array(ext.utf8); if e.count > 255 { e = Array(e[0..<255]) }
        let extPart = [UInt8(e.count)] + e
        let prefix = Prim.random(prefixLen)
        if case .password(let pw, let legacy) = secret, legacy {
            let salt = Prim.random(saltLen)
            var key = try deriveKey(password: pw, salt: salt); defer { wipe(&key) }
            try encryptChunks(src, dst, key: key, prefix: prefix, header: magic2 + salt + prefix + extPart)
            return
        }
        var header: [UInt8]; var key: [UInt8]
        switch secret {
        case .password(let pw, _):
            let salt = Prim.random(field3)
            let k = Kdf(id: kdfArgon, p1: argonMemKiB, p2: argonIter, p3: argonLanes)
            header = header4(mode: modePw, kdf: k, field: salt, prefix: prefix); key = try deriveKey4(pw, k, salt)
        case .symKey(let sk):
            try requireKey(sk); let salt = Prim.random(field3)
            header = header4(mode: modeSym, kdf: nil, field: salt, prefix: prefix); key = hkdf(sk, salt, infoSym4)
        case .publicKey(let pub):
            try requireKey(pub)
            let eph = Prim.random(32); let ephPub = try Prim.x25519Public(eph)
            var shared = try x25519(eph, pub); defer { wipe(&shared) }
            header = header4(mode: modePub, kdf: nil, field: ephPub, prefix: prefix); key = hkdf(shared, ephPub + pub, infoPub4)
        }
        defer { wipe(&key) }
        try encryptChunks(ConcatSource(MemorySource(extPart), src), dst, key: key, prefix: prefix, header: header)
    }

    final class ConcatSource: ByteSource {
        let a: ByteSource, b: ByteSource; var aDone = false
        init(_ a: ByteSource, _ b: ByteSource) { self.a = a; self.b = b }
        func read(max: Int) throws -> [UInt8] {
            if !aDone { let r = try a.read(max: max); if !r.isEmpty { return r }; aDone = true }
            return try b.read(max: max)
        }
    }

    /// Returns the original extension (without dot) for ENC2/3 from the header and for ENC4 from inside the encrypted data.
    static func decryptLegacy(src: ByteSource, dst: ByteSink, secret: DecSecret) throws -> String {
        let h = try readHeader(src)
        var key: [UInt8]
        switch h.scheme {
        case .password:
            guard case .password(let pw) = secret else { throw AppCryptoError.wrongSecretType(h.scheme) }
            key = h.v4 ? try deriveKey4(pw, h.kdf!, h.field) : try deriveKey(password: pw, salt: h.field)
        case .symmetric:
            guard case .symKey(let k) = secret else { throw AppCryptoError.wrongSecretType(h.scheme) }
            try requireKey(k); key = hkdf(k, h.field, h.v4 ? infoSym4 : infoSym)
        case .publicKey:
            guard case .privateKey(let priv) = secret else { throw AppCryptoError.wrongSecretType(h.scheme) }
            let myPub = try publicOf(priv); var shared = try x25519(priv, h.field); defer { wipe(&shared) }
            key = hkdf(shared, h.field + myPub, h.v4 ? infoPub4 : infoPub)
        }
        defer { wipe(&key) }
        if h.v4 {
            let st = ExtStripper(dst)
            try decryptChunks(src, st, key: key, prefix: h.prefix, header: h.bytes)
            try st.complete(); return st.ext
        }
        try decryptChunks(src, dst, key: key, prefix: h.prefix, header: h.bytes)
        return String(decoding: h.ext, as: UTF8.self)
    }

    // MARK: SCF5-first facade
    static func isScf5(_ b: [UInt8]) -> Bool { b.count >= 4 && Array(b[0..<4]) == Scf5.magic }
    static func mapScf5(_ e: Scf5Error) -> AppCryptoError {
        switch e {
        case .notScf5: return .notEncrypted
        case .authenticationFailed, .noMatchingRecipient, .keyCommitmentFailed: return .badSecretOrCorrupt
        case .cancelled: return .cancelled
        case .io: return .io
        default: return .corrupt
        }
    }

    /// New encryption: SCF5. Password with legacy=true stays ENC2 (compat with the old desktop tool).
    public static func encryptStream(src: ByteSource, dst: ByteSink, secret: EncSecret, ext: String = "", hooks: Hooks = Hooks()) throws {
        if case .password(_, let legacy) = secret, legacy { try encryptLegacy(src: src, dst: dst, secret: secret, ext: ext); return }
        let rec: Scf5Recipient
        switch secret {
        case .password(let p, _): rec = .password(p)
        case .symKey(let k): try requireKey(k); rec = .symmetric(key: k)
        case .publicKey(let p): try requireKey(p); rec = .x25519(publicKey: p)
        }
        let e = ext.hasPrefix(".") ? String(ext.dropFirst()) : ext
        do { try scf5.encrypt(src: src, dst: dst, recipients: [rec], options: Scf5Options(ext: Scf5Files.safeExtension(e)), hooks: hooks) }
        catch let e as Scf5Error { throw mapScf5(e) }
    }

    /// Detects the format (SCF5 or ENC2/3/4). Returns the extension WITH leading dot, or "".
    /// NOTE: plaintext reaches `dst` before the end is verified — use `decryptFile` for files.
    public static func decryptStream(src: ByteSource, dst: ByteSink, secret: DecSecret, hooks: Hooks = Hooks()) throws -> String {
        let head = try readUpTo(src, 4)
        let s = PrefixedSource(head, src)
        if !isScf5(head) { let e = try decryptLegacy(src: s, dst: dst, secret: secret); return e.isEmpty || e.hasPrefix(".") ? e : "." + e }
        let id: Scf5Identity
        switch secret {
        case .password(let p): id = .password(p)
        case .symKey(let k): try requireKey(k); id = .symmetric(key: k)
        case .privateKey(let k): try requireKey(k); id = .x25519(privateKey: k)
        }
        do {
            let r = try scf5.decrypt(src: s, dst: dst, identity: id, hooks: hooks)
            let e = Scf5Files.safeExtension(r.ext); return e.isEmpty ? "" : "." + e
        } catch let e as Scf5Error { throw mapScf5(e) }
    }

    final class PrefixedSource: ByteSource {
        var head: [UInt8]; let rest: ByteSource
        init(_ h: [UInt8], _ r: ByteSource) { head = h; rest = r }
        func read(max: Int) throws -> [UInt8] {
            if !head.isEmpty { let n = min(max, head.count); let o = Array(head[0..<n]); head.removeFirst(n); return o }
            return try rest.read(max: max)
        }
    }

    public static func peek(_ src: ByteSource) throws -> EncInfo {
        let head = try readUpTo(src, 4); let s = PrefixedSource(head, src)
        if isScf5(head) {
            let i: Scf5Info
            do { i = try scf5.inspect(s) } catch let e as Scf5Error { throw mapScf5(e) }
            let sc: Scheme
            if i.passwordRecipients > 0 { sc = .password } else if i.x25519Recipients > 0 { sc = .publicKey }
            else if i.symmetricRecipients > 0 { sc = .symmetric } else { throw AppCryptoError.corrupt }
            return EncInfo(scheme: sc, ext: "", extHidden: true)
        }
        let h = try readHeader(s)
        return EncInfo(scheme: h.scheme, ext: String(decoding: h.ext, as: UTF8.self), extHidden: h.v4)
    }

    // MARK: bytes / text helpers
    /// ENC4 on purpose: key backups, key files and hiding use it and their formats are pinned for compatibility.
    public static func encryptBytes(_ data: [UInt8], _ secret: EncSecret) throws -> [UInt8] {
        let o = MemorySink(); try encryptLegacy(src: MemorySource(data), dst: o, secret: secret); return o.bytes
    }
    public static func encryptBytesScf5(_ data: [UInt8], _ secret: EncSecret) throws -> [UInt8] {
        let o = MemorySink(); try encryptStream(src: MemorySource(data), dst: o, secret: secret); return o.bytes
    }
    public static func decryptBytes(_ data: [UInt8], _ secret: DecSecret) throws -> [UInt8] {
        let o = MemorySink(); _ = try decryptStream(src: MemorySource(data), dst: o, secret: secret); return o.bytes
    }
    public static func schemeOf(_ blob: [UInt8]) throws -> Scheme { try peek(MemorySource(blob)).scheme }
    /// Cheap check of the first 4096 base64 characters; nil if not app-encrypted text.
    public static func schemeOfText(_ b64: String) -> Scheme? {
        let clean = String(b64.unicodeScalars.filter { !CharacterSet.whitespacesAndNewlines.contains($0) }.prefix(4096))
        guard let d = B64.lenientDecode(clean) else { return nil }
        return try? schemeOf(d)
    }
    public static func encryptText(_ text: String, _ secret: EncSecret) throws -> String {
        B64.urlEncode(try encryptBytesScf5(Array(text.utf8), secret))
    }
    public static func decryptText(_ b64: String, _ secret: DecSecret) throws -> String {
        guard let d = B64.lenientDecode(b64) else { throw AppCryptoError.corrupt }
        return String(decoding: try decryptBytes(d, secret), as: UTF8.self)
    }

    // MARK: files (transactional)
    public static func encryptFile(input: URL, outDir: URL, outName: String, secret: EncSecret, ext: String = "", hooks: Hooks = Hooks()) throws -> URL {
        var tmp: URL?; defer { Scf5Files.release(tmp) }
        do {
            let inH = try FileHandle(forReadingFrom: input); defer { try? inH.close() }
            let (t, h) = try Scf5Files.createTemp(dir: outDir, name: outName); tmp = t; defer { try? h.close() }
            let sink = BufferedSink(FileSink(h))
            try encryptStream(src: FileSource(inH), dst: sink, secret: secret, ext: ext, hooks: hooks)
            try sink.flush(); try h.synchronize()
            let dest = outDir.appendingPathComponent(outName); try Scf5Files.commitNoReplace(t, dest); return dest
        } catch let e as Scf5Error { throw mapScf5(e) } catch { throw mapError(error) }
    }
    static func mapError(_ e: Error) -> Error { (e as? Scf5Error).map(mapScf5) ?? e }

    /// Decrypts into a temp file and publishes `baseName + ext` only after everything verified; never replaces an existing file.
    public static func decryptFile(input: URL, outDir: URL, baseName: String, secret: DecSecret, hooks: Hooks = Hooks()) throws -> URL {
        precondition(!baseName.contains("/") && !baseName.contains("\\") && baseName != ".." && baseName != ".")
        var tmp: URL?; defer { Scf5Files.release(tmp) }
        do {
            let inH = try FileHandle(forReadingFrom: input); defer { try? inH.close() }
            let (t, h) = try Scf5Files.createTemp(dir: outDir, name: baseName); tmp = t; defer { try? h.close() }
            let sink = BufferedSink(FileSink(h))
            let ext = try decryptStream(src: FileSource(inH), dst: sink, secret: secret, hooks: hooks)
            try sink.flush(); try h.synchronize()
            let safe = Scf5Files.safeExtension(ext.hasPrefix(".") ? String(ext.dropFirst()) : ext)
            let dest = outDir.appendingPathComponent(safe.isEmpty ? baseName : "\(baseName).\(safe)")
            try Scf5Files.commitNoReplace(t, dest); return dest
        } catch let e as Scf5Error { throw e.rawValue == "destExists" ? AppCryptoError.generic : mapScf5(e) }
    }
}
