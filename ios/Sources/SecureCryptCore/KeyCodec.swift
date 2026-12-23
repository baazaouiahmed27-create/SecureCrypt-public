import Foundation

/// Port of app/KeyCodec.kt. `code` matches the Android string-resource key.
public struct KeyError: Error, Equatable { public let code: String; public init(_ c: String) { code = c } }

/// Strict decoder like java.util.Base64 (one alphabet, padding optional).
func javaBase64(_ s: String, urlSafe: Bool) -> [UInt8]? {
    var t = Array(s.utf8)
    let pads = t.reversed().prefix { $0 == UInt8(ascii: "=") }.count
    if pads > 0 { if pads > 2 || t.count % 4 != 0 { return nil }; t.removeLast(pads) }
    let extra: [UInt8] = Array((urlSafe ? "-_" : "+/").utf8)
    guard t.count % 4 != 1, t.allSatisfy({ ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 90) || ($0 >= 97 && $0 <= 122) || extra.contains($0) }) else { return nil }
    var u = String(decoding: t, as: UTF8.self)
    if urlSafe { u = u.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/") }
    u += String(repeating: "=", count: (4 - t.count % 4) % 4)
    return Data(base64Encoded: u).map { Array($0) }
}

public enum KeyCodec {
    public static let publicType = "scpub1", privateType = "scprv1", privateLocked = "scprve1", symmetric = "sckey1"
    static let types: Set<String> = [publicType, privateType, privateLocked, symmetric]
    public struct Parsed { public let type: String; public let bytes: [UInt8] }

    static func check(_ type: String, _ body: [UInt8]) -> [UInt8] { Array(Prim.sha256(Array(type.utf8) + body).prefix(4)) }
    public static func encode(_ type: String, _ bytes: [UInt8]) -> String {
        type + ":" + B64.urlEncode(bytes + check(type, bytes), padding: false)
    }
    public static func decode(_ text: String) throws -> Parsed {
        let lines = text.unicodeScalars.split { $0 == "\n" || $0 == "\r" }
            .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }
        guard let line = lines.first(where: { !$0.isEmpty && !$0.hasPrefix("#") }) else { throw KeyError("keycodec_no_key_in_text") }
        guard let i = line.firstIndex(of: ":"), i != line.startIndex else { throw KeyError("keycodec_bad_format") }
        let type = line[..<i].lowercased()
        if !types.contains(type) { throw KeyError("keycodec_unknown_type") }
        let b64 = String(line[line.index(after: i)...].unicodeScalars.filter { !CharacterSet.whitespacesAndNewlines.contains($0) })
        guard let raw = javaBase64(b64, urlSafe: true) else { throw KeyError("keycodec_corrupt_chars") }
        if raw.count < 5 { throw KeyError("keycodec_too_short") }
        let body = Array(raw.dropLast(4))
        if check(type, body) != Array(raw.suffix(4)) { throw KeyError("keycodec_corrupt_or_truncated") }
        if type != privateLocked && body.count != 32 { throw KeyError("keycodec_bad_length") }
        return Parsed(type: type, bytes: body)
    }
    public static func fingerprint(_ pub: [UInt8]) -> String {
        let h = Array(Hex.encode(Array(Prim.sha256(pub).prefix(10))).uppercased())
        return stride(from: 0, to: h.count, by: 4).map { String(h[$0..<$0 + 4]) }.joined(separator: "-")
    }
    public static func publicText(_ pub: [UInt8]) -> String { encode(publicType, pub) }
    public static func symText(_ key: [UInt8]) -> String { encode(symmetric, key) }
    public static func privateText(_ priv: [UInt8], password: String?) throws -> String {
        guard let p = password, !p.isEmpty else { return encode(privateType, priv) }
        return encode(privateLocked, try AppCrypto.encryptBytesScf5(priv, .password(p)))
    }
    public static func fileText(label: String, keyText: String) -> String { "# SecureCrypt \(label)\n\(keyText)\n" }
    public static func toEncrypt(_ text: String) throws -> EncSecret {
        let p = try decode(text)
        switch p.type {
        case publicType: return .publicKey(p.bytes)
        case symmetric: return .symKey(p.bytes)
        default: throw KeyError("keycodec_is_private_for_encrypt")
        }
    }
    public static func toDecrypt(_ text: String, keyPassword: String?) throws -> DecSecret {
        let p = try decode(text)
        switch p.type {
        case privateType: return .privateKey(p.bytes)
        case privateLocked:
            guard let pw = keyPassword, !pw.isEmpty else { throw KeyError("keycodec_private_locked_need_pw") }
            return .privateKey(try AppCrypto.decryptBytes(p.bytes, .password(pw)))
        case symmetric: return .symKey(p.bytes)
        default: throw KeyError("keycodec_is_public_for_decrypt")
        }
    }
    public static func parsePublic(_ text: String) throws -> [UInt8] {
        let p = try decode(text)
        if p.type != publicType { throw KeyError("keycodec_need_public") }
        return p.bytes
    }
}
