import Foundation

public enum Scf5Error: String, Error, Equatable {
    case notScf5, unsupportedVersion, malformedHeader, malformedPayload, limitExceeded, noMatchingRecipient
    case keyCommitmentFailed, authenticationFailed, truncated, signatureInvalid, signatureRequired
    case senderNotTrusted, cancelled, io, badArgument, destExists
}

public enum Scf5Recipient {
    case x25519(publicKey: [UInt8])
    case password(String)
    case symmetric(key: [UInt8])
}
public enum Scf5Identity {
    case x25519(privateKey: [UInt8])
    case password(String)
    case symmetric(key: [UInt8])
}
public struct Scf5Options {
    public var chunkLog2: Int; public var ext: String; public var signerSeed: [UInt8]?
    public init(chunkLog2: Int = 20, ext: String = "", signerSeed: [UInt8]? = nil) { self.chunkLog2 = chunkLog2; self.ext = ext; self.signerSeed = signerSeed }
}
public struct DecryptPolicy {
    public var requireSignature: Bool; public var trustedSenders: [[UInt8]]?
    public init(requireSignature: Bool = false, trustedSenders: [[UInt8]]? = nil) { self.requireSignature = requireSignature; self.trustedSenders = trustedSenders }
}
public struct DecryptResult { public let ext: String; public let senderPublicKey: [UInt8]?; public let plaintextBytes: Int64 }
public struct Scf5Info {
    public let version: Int, suite: Int, chunkLog2: Int; public let signed: Bool
    public let x25519Recipients: Int, passwordRecipients: Int, symmetricRecipients: Int, unknownRecipients: Int, headerLength: Int
}
public struct Hooks {
    public var onProgress: ((Int64) -> Void)?; public var isCancelled: () -> Bool
    public init(onProgress: ((Int64) -> Void)? = nil, isCancelled: @escaping () -> Bool = { false }) { self.onProgress = onProgress; self.isCancelled = isCancelled }
}

/// Password KDFs allowed inside SCF5 password records. Bounds are checked BEFORE deriving.
public protocol PasswordKdf {
    var id: Int { get }
    var defaults: (Int, Int, Int) { get }
    func acceptable(_ p1: Int, _ p2: Int, _ p3: Int) -> Bool
    func derive(_ pw: [UInt8], salt: [UInt8], _ p1: Int, _ p2: Int, _ p3: Int) throws -> [UInt8]
}
public struct Pbkdf2Kdf: PasswordKdf {
    public let id = 1; public var defaults: (Int, Int, Int)
    public init(defaults: (Int, Int, Int) = (600_000, 0, 0)) { self.defaults = defaults }
    public func acceptable(_ p1: Int, _ p2: Int, _ p3: Int) -> Bool { (1...5_000_000).contains(p1) && p2 == 0 && p3 == 0 }
    public func derive(_ pw: [UInt8], salt: [UInt8], _ p1: Int, _ p2: Int, _ p3: Int) throws -> [UInt8] {
        Prim.pbkdf2(password: pw, salt: salt, iterations: p1)
    }
}
public struct Argon2idKdf: PasswordKdf {
    public let id = 2; public var defaults: (Int, Int, Int)
    public init(defaults: (Int, Int, Int) = (64 * 1024, 3, 1)) { self.defaults = defaults }
    public func acceptable(_ p1: Int, _ p2: Int, _ p3: Int) -> Bool {
        (8...(128 * 1024)).contains(p1) && (1...4).contains(p2) && (1...4).contains(p3) && p1 >= 8 * p3 && p1 * p2 <= 512 * 1024
    }
    public func derive(_ pw: [UInt8], salt: [UInt8], _ p1: Int, _ p2: Int, _ p3: Int) throws -> [UInt8] {
        try Prim.argon2id(password: pw, salt: salt, memoryKiB: p1, iterations: p2, lanes: p3)
    }
}

public struct Scf5Config {
    public var kdfs: [PasswordKdf]; public var defaultKdfId: Int
    /// Matches Android `Scf5Factory.create()`: Argon2id only. Tests may pass PBKDF2.
    public init(kdfs: [PasswordKdf] = [Argon2idKdf(), Pbkdf2Kdf()], defaultKdfId: Int = 2) { self.kdfs = kdfs; self.defaultKdfId = defaultKdfId }
}

/// SCF5 v1 — docs/CRYPTO_FORMAT.md is normative.
public final class Scf5 {
    static let magic = Array("SCF5".utf8)
    static let version = 1, suite = 1, flagSigned = 1
    static let rX25519 = 1, rPassword = 2, rSymmetric = 3
    static let minLog2 = 12, maxLog2 = 24, maxRecipients = 32, maxPasswordRecords = 4, maxRecordBody = 512
    static let tag = 16, sigBlock = 96, maxChunks: UInt64 = 0xFFFF_FFFF, fixed = 42
    static let lWrap = Array("SCF5-v1 wrap".utf8), lXW = Array("SCF5-v1 x25519-wrap".utf8)
    static let lPW = Array("SCF5-v1 pw-wrap".utf8), lSW = Array("SCF5-v1 sym-wrap".utf8)
    static let lCK = Array("SCF5-v1 chunk key".utf8), lKC = Array("SCF5-v1 key commit".utf8), lSig = Array("SCF5-v1 signature".utf8)
    static let zeroNonce = [UInt8](repeating: 0, count: 12)

    let cfg: Scf5Config
    public init(config: Scf5Config = Scf5Config()) { cfg = config }

    static func nonce(_ i: UInt64, last: Bool) throws -> [UInt8] {
        if i > maxChunks { throw Scf5Error.limitExceeded }
        return BE.u64(i) + BE.u32(last ? 1 : 0)
    }
    func kdf(_ id: Int) -> PasswordKdf? { cfg.kdfs.first { $0.id == id } }
    static func wrapAad(_ salt: [UInt8]) -> [UInt8] { lWrap + [UInt8(version), UInt8(suite)] + salt }

    // MARK: records
    func buildRecord(_ r: Scf5Recipient, salt: [UInt8], fk: [UInt8]) throws -> (Int, [UInt8]) {
        let base = Scf5.wrapAad(salt)
        switch r {
        case .x25519(let pub):
            guard pub.count == 32 else { throw Scf5Error.badArgument }
            let e = Prim.random(32)
            do {
                let ePub = try Prim.x25519Public(e); let shared = try Prim.x25519(e, pub)
                let wk = Prim.hkdf(ikm: shared, salt: ePub + pub, info: Scf5.lXW + salt)
                let w = try Prim.gcmSeal(key: wk, nonce: Scf5.zeroNonce, aad: base + [UInt8(Scf5.rX25519)] + ePub + pub, fk)
                return (Scf5.rX25519, ePub + w)
            } catch { throw Scf5Error.badArgument }
        case .password(let pwStr):
            guard let k = kdf(cfg.defaultKdfId) else { throw Scf5Error.badArgument }
            let (p1, p2, p3) = k.defaults; let rs = Prim.random(32)
            do {
                let out = try k.derive(Prim.passwordBytes(pwStr), salt: rs, p1, p2, p3)
                let params = [UInt8(k.id)] + BE.u32(UInt32(p1)) + BE.u32(UInt32(p2)) + BE.u32(UInt32(p3)) + rs
                let wk = Prim.hkdf(ikm: out, salt: rs, info: Scf5.lPW + salt)
                let w = try Prim.gcmSeal(key: wk, nonce: Scf5.zeroNonce, aad: base + [UInt8(Scf5.rPassword)] + params, fk)
                return (Scf5.rPassword, params + w)
            } catch { throw Scf5Error.badArgument }
        case .symmetric(let key):
            guard key.count == 32 else { throw Scf5Error.badArgument }
            let rs = Prim.random(32)
            let wk = Prim.hkdf(ikm: key, salt: rs, info: Scf5.lSW + salt)
            guard let w = try? Prim.gcmSeal(key: wk, nonce: Scf5.zeroNonce, aad: base + [UInt8(Scf5.rSymmetric)] + rs, fk) else { throw Scf5Error.badArgument }
            return (Scf5.rSymmetric, rs + w)
        }
    }

    struct Rec { let type: Int; let body: [UInt8] }

    /// FK if the record belongs to the identity, else nil (never reveals why).
    func tryUnwrap(_ rec: Rec, _ id: Scf5Identity, salt: [UInt8]) -> [UInt8]? {
        let base = Scf5.wrapAad(salt)
        switch id {
        case .x25519(let priv) where rec.type == Scf5.rX25519:
            guard rec.body.count == 80, let myPub = try? Prim.x25519Public(priv) else { return nil }
            let ePub = Array(rec.body[0..<32]), w = Array(rec.body[32..<80])
            guard let shared = try? Prim.x25519(priv, ePub) else { return nil }
            let wk = Prim.hkdf(ikm: shared, salt: ePub + myPub, info: Scf5.lXW + salt)
            return try? Prim.gcmOpen(key: wk, nonce: Scf5.zeroNonce, aad: base + [UInt8(Scf5.rX25519)] + ePub + myPub, w)
        case .password(let pw) where rec.type == Scf5.rPassword:
            guard rec.body.count == 93 else { return nil }
            let b = rec.body
            let kid = Int(b[0]); let p1 = Int(BE.readU32(b, 1)), p2 = Int(BE.readU32(b, 5)), p3 = Int(BE.readU32(b, 9))
            let rs = Array(b[13..<45]), w = Array(b[45..<93])
            guard let k = kdf(kid), k.acceptable(p1, p2, p3) else { return nil }   // bounds BEFORE deriving
            guard let out = try? k.derive(Prim.passwordBytes(pw), salt: rs, p1, p2, p3) else { return nil }
            let wk = Prim.hkdf(ikm: out, salt: rs, info: Scf5.lPW + salt)
            return try? Prim.gcmOpen(key: wk, nonce: Scf5.zeroNonce, aad: base + [UInt8(Scf5.rPassword)] + Array(b[0..<45]), w)
        case .symmetric(let key) where rec.type == Scf5.rSymmetric:
            guard rec.body.count == 80, key.count == 32 else { return nil }
            let rs = Array(rec.body[0..<32]), w = Array(rec.body[32..<80])
            let wk = Prim.hkdf(ikm: key, salt: rs, info: Scf5.lSW + salt)
            return try? Prim.gcmOpen(key: wk, nonce: Scf5.zeroNonce, aad: base + [UInt8(Scf5.rSymmetric)] + rs, w)
        default: return nil
        }
    }

    // MARK: header
    struct Header { let pre: [UInt8]; let commit: [UInt8]; let flags: Int; let log2: Int; let salt: [UInt8]; let records: [Rec]
        var bytes: [UInt8] { pre + commit } }

    func need(_ s: ByteSource, _ n: Int, _ e: Scf5Error) throws -> [UInt8] {
        let r = try readUpTo(s, n); if r.count < n { throw e }; return r
    }
    func readHeader(_ src: ByteSource) throws -> Header {
        let m = try readUpTo(src, 4)
        if m != Scf5.magic { throw Scf5Error.notScf5 }
        let f = try need(src, Scf5.fixed - 4, .truncated)
        if Int(f[0]) != Scf5.version || Int(f[1]) != Scf5.suite { throw Scf5Error.unsupportedVersion }
        let flags = Int(f[2]), log2 = Int(f[3])
        if flags & ~Scf5.flagSigned != 0 || !(Scf5.minLog2...Scf5.maxLog2).contains(log2) { throw Scf5Error.malformedHeader }
        let salt = Array(f[4..<36]); let n = BE.readU16(f, 36)
        if n < 1 || n > Scf5.maxRecipients { throw Scf5Error.limitExceeded }
        var out = m + f; var recs = [Rec](); var pw = 0
        for _ in 0..<n {
            let th = try need(src, 3, .truncated)
            let type = Int(th[0]); let len = BE.readU16(th, 1)
            if len > Scf5.maxRecordBody { throw Scf5Error.limitExceeded }
            let body = try need(src, len, .truncated)
            if type == Scf5.rPassword { pw += 1; if pw > Scf5.maxPasswordRecords { throw Scf5Error.limitExceeded } }
            out += th + body; recs.append(Rec(type: type, body: body))
        }
        let commit = try need(src, 32, .truncated)
        return Header(pre: out, commit: commit, flags: flags, log2: log2, salt: salt, records: recs)
    }

    struct Keys { var chunkKey: [UInt8]; var commit: [UInt8] }
    func schedule(fk: [UInt8], salt: [UInt8], pre: [UInt8]) -> Keys {
        let h = Prim.sha256(pre); let prk = Prim.hkdfExtract(salt: salt, ikm: fk)
        return Keys(chunkKey: Prim.hkdfExpand(prk: prk, info: Scf5.lCK + h, length: 32),
                    commit: Prim.hkdfExpand(prk: prk, info: Scf5.lKC + h, length: 32))
    }

    public func inspect(_ src: ByteSource) throws -> Scf5Info {
        let h = try readHeader(src)
        return Scf5Info(version: Scf5.version, suite: Scf5.suite, chunkLog2: h.log2, signed: h.flags & Scf5.flagSigned != 0,
            x25519Recipients: h.records.filter { $0.type == 1 }.count, passwordRecipients: h.records.filter { $0.type == 2 }.count,
            symmetricRecipients: h.records.filter { $0.type == 3 }.count, unknownRecipients: h.records.filter { !(1...3).contains($0.type) }.count,
            headerLength: h.bytes.count)
    }

    // MARK: plaintext layering  meta | content | [pub32 sig64]
    final class InnerPlain: ByteSource {
        let meta: [UInt8]; let src: ByteSource; let signer: (([UInt8]) throws -> [UInt8])?
        var md = [UInt8]()   // content+meta accumulated hash input is streamed below
        var hasher = SHA256Stream()
        var stage = 0; var cur: [UInt8]; var pos = 0
        init(meta: [UInt8], src: ByteSource, signer: (([UInt8]) throws -> [UInt8])?) { self.meta = meta; self.src = src; self.signer = signer; cur = meta }
        func read(max: Int) throws -> [UInt8] {
            while true {
                if stage == 0 || stage == 2 {
                    if pos < cur.count { let n = min(max, cur.count - pos); defer { pos += n }; return Array(cur[pos..<pos + n]) }
                    if stage == 0 { hasher.update(meta); stage = 1; continue }
                    stage = 3; return []
                }
                if stage == 1 {
                    let r = try src.read(max: max)
                    if !r.isEmpty { hasher.update(r); return r }
                    guard let s = signer else { stage = 3; return [] }
                    cur = try s(hasher.finish()); pos = 0; stage = 2; continue
                }
                return []
            }
        }
    }

    // MARK: encrypt
    public func encrypt(src: ByteSource, dst: ByteSink, recipients: [Scf5Recipient], options: Scf5Options = Scf5Options(), hooks: Hooks = Hooks()) throws {
        let pwCount = recipients.filter { if case .password = $0 { return true }; return false }.count
        guard !recipients.isEmpty, recipients.count <= Scf5.maxRecipients, (Scf5.minLog2...Scf5.maxLog2).contains(options.chunkLog2), pwCount <= Scf5.maxPasswordRecords
        else { throw Scf5Error.badArgument }
        let extB = Array(options.ext.utf8); guard extB.count <= 255 else { throw Scf5Error.badArgument }
        if let s = options.signerSeed, s.count != 32 { throw Scf5Error.badArgument }
        let salt = Prim.random(32); var fk = Prim.random(32)
        defer { wipe(&fk) }
        var recBytes = [UInt8]()
        for r in recipients { let (t, body) = try buildRecord(r, salt: salt, fk: fk); recBytes += [UInt8(t)] + BE.u16(body.count) + body }
        let flags = options.signerSeed != nil ? Scf5.flagSigned : 0
        let pre = Scf5.magic + [UInt8(Scf5.version), UInt8(Scf5.suite), UInt8(flags), UInt8(options.chunkLog2)] + salt + BE.u16(recipients.count) + recBytes
        let k = schedule(fk: fk, salt: salt, pre: pre)
        let header = pre + k.commit; let hdrHash = Prim.sha256(pre)
        var signer: (([UInt8]) throws -> [UInt8])? = nil
        if let seed = options.signerSeed {
            signer = { ch in try Prim.ed25519Public(seed: seed) + Prim.ed25519Sign(seed: seed, Scf5.lSig + hdrHash + ch) }
        }
        let inner = InnerPlain(meta: BE.u16(extB.count) + extB, src: src, signer: signer)
        do { try dst.write(header) } catch { throw Scf5Error.io }
        let cs = 1 << options.chunkLog2
        var cur = try readUpTo(inner, cs); var i: UInt64 = 0; var total: Int64 = 0
        while true {
            if hooks.isCancelled() { throw Scf5Error.cancelled }
            let nxt = try readUpTo(inner, cs); let last = nxt.isEmpty
            let ct: [UInt8]
            do { ct = try Prim.gcmSeal(key: k.chunkKey, nonce: try Scf5.nonce(i, last: last), aad: header, cur) }
            catch let e as Scf5Error { throw e } catch { throw Scf5Error.authenticationFailed }
            do { try dst.write(ct) } catch { throw Scf5Error.io }
            total += Int64(cur.count); hooks.onProgress?(total)
            if last { break }
            cur = nxt; i += 1
        }
        do { try dst.flush() } catch { throw Scf5Error.io }
    }

    // MARK: decrypt
    final class Unlayer {
        let dst: ByteSink; let signed: Bool; let hdrHash: [UInt8]
        var hasher = SHA256Stream(); var hold = [UInt8](); var metaNeed = 2; var metaLen = -1; var metaBuf = [UInt8]()
        var extBytes = [UInt8](); var total: Int64 = 0
        init(dst: ByteSink, signed: Bool, hdrHash: [UInt8]) { self.dst = dst; self.signed = signed; self.hdrHash = hdrHash }
        func write(_ b: [UInt8]) throws {
            if !signed { try content(b[...]); return }
            hold += b
            if hold.count > Scf5.sigBlock {
                let n = hold.count - Scf5.sigBlock
                try content(hold[0..<n]); hold = Array(hold[n...])
            }
        }
        func content(_ b: ArraySlice<UInt8>) throws {
            hasher.update(Array(b))
            var rest = b
            while metaNeed > 0 && !rest.isEmpty {
                let t = min(metaNeed, rest.count); metaBuf += rest.prefix(t); rest = rest.dropFirst(t); metaNeed -= t
                if metaNeed == 0 && metaLen < 0 {
                    metaLen = BE.readU16(metaBuf, 0)
                    if metaLen > 255 { throw Scf5Error.malformedPayload }
                    metaBuf = []; metaNeed = metaLen
                    if metaLen == 0 { break }
                } else if metaNeed == 0 { extBytes = metaBuf }
            }
            if !rest.isEmpty { do { try dst.write(Array(rest)) } catch { throw Scf5Error.io }; total += Int64(rest.count) }
        }
        func finish(_ policy: DecryptPolicy) throws -> [UInt8]? {
            if metaLen < 0 || metaNeed != 0 { throw Scf5Error.malformedPayload }
            if !signed { if policy.requireSignature { throw Scf5Error.signatureRequired }; return nil }
            guard hold.count == Scf5.sigBlock else { throw Scf5Error.malformedPayload }
            let pub = Array(hold[0..<32]), sig = Array(hold[32..<96])
            guard Prim.ed25519Verify(pub: pub, Scf5.lSig + hdrHash + hasher.finish(), sig: sig) else { throw Scf5Error.signatureInvalid }
            if let t = policy.trustedSenders, !t.contains(where: { constantTimeEqual($0, pub) }) { throw Scf5Error.senderNotTrusted }
            return pub
        }
        var ext: String { String(decoding: extBytes, as: UTF8.self) }
    }

    /// WARNING: plaintext reaches `dst` chunk by chunk; treat `dst` as untrusted until this returns normally.
    /// Use `Scf5Files.decryptFile` for the transactional workflow.
    public func decrypt(src: ByteSource, dst: ByteSink, identity: Scf5Identity, policy: DecryptPolicy = DecryptPolicy(), hooks: Hooks = Hooks()) throws -> DecryptResult {
        let h = try readHeader(src)
        var fk: [UInt8]? = nil
        for r in h.records { if let f = tryUnwrap(r, identity, salt: h.salt) { fk = f; break } }
        guard var fkey = fk else { throw Scf5Error.noMatchingRecipient }
        defer { wipe(&fkey) }
        let k = schedule(fk: fkey, salt: h.salt, pre: h.pre)
        if !constantTimeEqual(k.commit, h.commit) { throw Scf5Error.keyCommitmentFailed }
        let header = h.bytes
        let un = Unlayer(dst: dst, signed: h.flags & Scf5.flagSigned != 0, hdrHash: Prim.sha256(h.pre))
        let csz = (1 << h.log2) + Scf5.tag
        var cur = try readUpTo(src, csz); var i: UInt64 = 0; var total: Int64 = 0
        while true {
            if hooks.isCancelled() { throw Scf5Error.cancelled }
            if cur.count < Scf5.tag { throw Scf5Error.truncated }
            let nxt = try readUpTo(src, csz); let last = nxt.isEmpty
            let pt: [UInt8]
            do { pt = try Prim.gcmOpen(key: k.chunkKey, nonce: try Scf5.nonce(i, last: last), aad: header, cur) }
            catch let e as Scf5Error { throw e } catch { throw Scf5Error.authenticationFailed }
            try un.write(pt)
            total += Int64(pt.count); hooks.onProgress?(total)
            if last { break }
            cur = nxt; i += 1
        }
        let sender = try un.finish(policy)
        do { try dst.flush() } catch { throw Scf5Error.io }
        return DecryptResult(ext: un.ext, senderPublicKey: sender, plaintextBytes: un.total)
    }

    // MARK: key helpers
    public func newPrivateKey() -> [UInt8] { Prim.random(32) }
    public func publicOf(_ priv: [UInt8]) throws -> [UInt8] { try Prim.x25519Public(priv) }
    public func newSymmetricKey() -> [UInt8] { Prim.random(32) }
    public func newSigningSeed() -> [UInt8] { Prim.random(32) }
    public func signingPublic(_ seed: [UInt8]) throws -> [UInt8] { try Prim.ed25519Public(seed: seed) }
}
