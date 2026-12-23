import Foundation

/// Port of app/KeyBackup.kt (SCKEYRING1). Writes SCF5, reads SCF5 and legacy.
public enum KeyBackup {
    public struct Item: Equatable {
        public let name: String, kind: String; public let pub: [UInt8]?, secret: [UInt8]?
        public init(name: String, kind: String, pub: [UInt8]?, secret: [UInt8]?) { self.name = name; self.kind = kind; self.pub = pub; self.secret = secret }
    }
    static let magic = "SCKEYRING1"
    public static let minPassword = 10
    static func b64(_ b: [UInt8]?) -> String { b.map { Data($0).base64EncodedString() } ?? "" }

    public static func pack(_ items: [Item], password: String) throws -> [UInt8] {
        // Kotlin's String.length counts UTF-16 units.
        if password.utf16.count < minPassword { throw KeyError("backup_password_too_short") }
        var s = magic + "\n"
        for i in items { s += "\(b64(Array(i.name.utf8)))|\(i.kind)|\(b64(i.pub))|\(b64(i.secret))\n" }
        return try AppCrypto.encryptBytesScf5(Array(s.utf8), .password(password))
    }
    public static func unpack(_ data: [UInt8], password: String) throws -> [Item] {
        let text = String(decoding: try AppCrypto.decryptBytes(data, .password(password)), as: UTF8.self)
        let bad = KeyError("backup_corrupt_or_foreign")
        let lines = text.unicodeScalars.split(separator: "\n").map { String($0) }
        if lines.first != magic { throw bad }
        return try lines.dropFirst().map { l in
            let p = l.split(separator: "|", omittingEmptySubsequences: false).map { String($0) }
            if p.count != 4 { throw bad }
            func un(_ s: String) throws -> [UInt8]? {
                if s.isEmpty { return nil }
                guard let d = javaBase64(s, urlSafe: false) else { throw bad }
                return d
            }
            let pub = try un(p[2]), sec = try un(p[3]), name = try un(p[0]) ?? []
            let ok: Bool
            switch p[1] {
            case "PAIR": ok = pub?.count == 32 && sec?.count == 32
            case "SYMMETRIC": ok = pub == nil && sec?.count == 32
            case "CONTACT": ok = pub?.count == 32 && sec == nil
            default: ok = false
            }
            if !ok { throw bad }
            return Item(name: String(decoding: name, as: UTF8.self), kind: p[1], pub: pub, secret: sec)
        }
    }
}
