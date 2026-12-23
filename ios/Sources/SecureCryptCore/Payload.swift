import Foundation
import CGzip

public enum PayloadKind: Sendable { case text, file }
public struct PayloadInfo { public let kind: PayloadKind; public let scheme: Scheme? }
public struct HiddenFile { public let name: String; public let data: [UInt8] }
/// `code` is the Android error-message key.
public struct StegoError: Error {
    public let code: String; public let args: [Int]
    public init(_ code: String, _ args: [Int] = []) { self.code = code; self.args = args }
}

/// Port of app/Payload.kt: flag(1) | body. File package: flags(1: bit0=gzip) | nameLen(2) | name | sha256(32) | body
public enum Payload {
    static let textPlain: UInt8 = 0, textEnc: UInt8 = 1, filePlain: UInt8 = 2, fileEnc: UInt8 = 3
    static let maxUnpacked = 256 * 1024 * 1024, maxName = 120

    public static func packText(_ text: String, _ enc: EncSecret?) throws -> [UInt8] {
        let raw = Array(text.utf8)
        guard let e = enc else { return [textPlain] + raw }
        return [textEnc] + (try AppCrypto.encryptBytesScf5(raw, e))
    }
    public static func packFile(_ name: String, _ data: [UInt8], _ enc: EncSecret?) throws -> [UInt8] {
        let pkg = try filePackage(name, data)
        guard let e = enc else { return [filePlain] + pkg }
        return [fileEnc] + (try AppCrypto.encryptBytesScf5(pkg, e))
    }
    public static func inspect(_ data: [UInt8]) throws -> PayloadInfo {
        guard let flag = data.first else { throw StegoError("payload_no_hidden_data") }
        switch flag {
        case textPlain: return PayloadInfo(kind: .text, scheme: nil)
        case filePlain: return PayloadInfo(kind: .file, scheme: nil)
        case textEnc: return PayloadInfo(kind: .text, scheme: try schemeOfBody(data))
        case fileEnc: return PayloadInfo(kind: .file, scheme: try schemeOfBody(data))
        default: throw StegoError("payload_invalid")
        }
    }
    private static func schemeOfBody(_ data: [UInt8]) throws -> Scheme {
        do { return try AppCrypto.schemeOf(Array(data.dropFirst())) } catch { throw StegoError("payload_invalid") }
    }
    private static func body(_ data: [UInt8], _ dec: DecSecret?, _ encrypted: Bool) throws -> [UInt8] {
        let b = Array(data.dropFirst())
        if !encrypted { return b }
        guard let d = dec else { throw StegoError("payload_protected_need_secret") }
        return try AppCrypto.decryptBytes(b, d)
    }
    public static func unpackText(_ data: [UInt8], _ dec: DecSecret?) throws -> String {
        let info = try inspect(data)
        if info.kind != .text { throw StegoError("payload_is_file_not_text") }
        return String(decoding: try body(data, dec, info.scheme != nil), as: UTF8.self)
    }
    public static func unpackFile(_ data: [UInt8], _ dec: DecSecret?) throws -> HiddenFile {
        let info = try inspect(data)
        if info.kind != .file { throw StegoError("payload_is_text_not_file") }
        return try parseFilePackage(try body(data, dec, info.scheme != nil))
    }

    /// Same filtering as Kotlin safeName; length is counted in UTF-16 units like Java.
    public static func safeName(_ name: String) -> String {
        let last = name.unicodeScalars.split(omittingEmptySubsequences: false) { $0 == "/" || $0 == "\\" }.last.map { String($0) } ?? ""
        let banned = Set("<>:\"|?*".unicodeScalars)
        let filtered = String(String.UnicodeScalarView(last.unicodeScalars.filter { $0.value >= 32 && !banned.contains($0) }))
            .trimmingCharacters(in: .whitespacesAndNewlines)
        var out = String.UnicodeScalarView(); var units = 0
        for s in filtered.unicodeScalars {
            units += s.value > 0xFFFF ? 2 : 1
            if units > maxName { break }
            out.append(s)
        }
        let n = String(out)
        return n.isEmpty || n == "." || n == ".." ? "file" : n
    }

    private static func filePackage(_ name: String, _ data: [UInt8]) throws -> [UInt8] {
        let nameB = Array(safeName(name).utf8)
        let hash = Prim.sha256(data)
        let zipped = try gzip(data)
        let useZip = zipped.count < data.count
        var out: [UInt8] = [useZip ? 1 : 0]
        out += BE.u16(nameB.count); out += nameB; out += hash; out += useZip ? zipped : data
        return out
    }
    private static func parseFilePackage(_ p: [UInt8]) throws -> HiddenFile {
        let bad = StegoError("payload_file_package_corrupt")
        if p.count < 1 + 2 + 32 { throw bad }
        let flags = p[0], nameLen = BE.readU16(p, 1)
        if nameLen > p.count - 35 { throw bad }
        let nameB = Array(p[3..<3 + nameLen])
        let hash = Array(p[3 + nameLen..<35 + nameLen])
        let bodyB = Array(p[(35 + nameLen)...])
        var data = bodyB
        if flags & 1 == 1 { data = try gunzip(bodyB) }
        if Prim.sha256(data) != hash { throw StegoError("payload_integrity_failed") }
        return HiddenFile(name: safeName(String(decoding: nameB, as: UTF8.self)), data: data)
    }

    private static func gzip(_ b: [UInt8]) throws -> [UInt8] {
        var out: UnsafeMutablePointer<UInt8>?; var n = 0
        let r = b.withUnsafeBufferPointer { sc_gzip($0.baseAddress, $0.count, &out, &n) }
        guard r == 0, let o = out else { throw StegoError("err_out_of_memory") }
        defer { sc_free(o) }
        return Array(UnsafeBufferPointer(start: o, count: n))
    }
    private static func gunzip(_ b: [UInt8]) throws -> [UInt8] {
        var out: UnsafeMutablePointer<UInt8>?; var n = 0
        let r = b.withUnsafeBufferPointer { sc_gunzip($0.baseAddress, $0.count, maxUnpacked, &out, &n) }
        if r == -2 { throw StegoError("payload_too_large") }
        guard r == 0, let o = out else { throw StegoError("payload_file_package_corrupt") }
        defer { sc_free(o) }
        return Array(UnsafeBufferPointer(start: o, count: n))
    }
}

/// Port of app/TextStego.kt: bits as U+200B (0) / U+2060 (1), inserted in the middle of the cover (by code points).
public enum TextStego {
    static let z0: Unicode.Scalar = "\u{200B}", z1: Unicode.Scalar = "\u{2060}"
    public static func hide(_ cover: String, _ secret: String, _ enc: EncSecret?) throws -> String {
        let payload = try Payload.packText(secret, enc)
        let cps = Array(cover.unicodeScalars)
        var out = String.UnicodeScalarView()
        out.append(contentsOf: cps[0..<cps.count / 2])
        for b in payload { for k in stride(from: 7, through: 0, by: -1) { out.append((b >> UInt8(k)) & 1 == 1 ? z1 : z0) } }
        out.append(contentsOf: cps[(cps.count / 2)...])
        return String(out)
    }
    private static func bytes(of text: String) throws -> [UInt8] {
        let bits = text.unicodeScalars.filter { $0 == z0 || $0 == z1 }.map { $0 == z1 ? UInt8(1) : 0 }
        if bits.isEmpty { throw StegoError("textstego_no_hidden") }
        if bits.count % 8 != 0 { throw StegoError("textstego_corrupt") }
        return stride(from: 0, to: bits.count, by: 8).map { i in bits[i..<i + 8].reduce(UInt8(0)) { ($0 << 1) | $1 } }
    }
    public static func inspect(_ text: String) throws -> PayloadInfo { try Payload.inspect(try bytes(of: text)) }
    public static func reveal(_ text: String, _ dec: DecSecret?) throws -> String { try Payload.unpackText(try bytes(of: text), dec) }
}
