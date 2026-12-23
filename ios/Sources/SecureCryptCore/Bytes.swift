import Foundation

/// Big-endian helpers and small byte utilities (all multi-byte integers in SCF5 / ENC* are big-endian).
enum BE {
    static func u16(_ v: Int) -> [UInt8] { [UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)] }
    static func u32(_ v: UInt32) -> [UInt8] { [UInt8(v >> 24), UInt8((v >> 16) & 0xFF), UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)] }
    static func u64(_ v: UInt64) -> [UInt8] { (0..<8).map { UInt8((v >> UInt64(56 - 8 * $0)) & 0xFF) } }
    static func readU16(_ b: [UInt8], _ o: Int) -> Int { Int(b[o]) << 8 | Int(b[o + 1]) }
    static func readU32(_ b: [UInt8], _ o: Int) -> UInt32 {
        UInt32(b[o]) << 24 | UInt32(b[o + 1]) << 16 | UInt32(b[o + 2]) << 8 | UInt32(b[o + 3])
    }
}

/// Constant-time equality (length is not secret).
func constantTimeEqual(_ a: [UInt8], _ b: [UInt8]) -> Bool {
    if a.count != b.count { return false }
    var d: UInt8 = 0
    for i in 0..<a.count { d |= a[i] ^ b[i] }
    return d == 0
}

func wipe(_ a: inout [UInt8]) { for i in 0..<a.count { a[i] = 0 } }

/// Hex helpers (tests, vectors, logs of non-secret data only).
public enum Hex {
    public static func encode(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined() }
    public static func decode(_ s: String) -> [UInt8]? {
        let c = Array(s.utf8)
        if c.count % 2 != 0 { return nil }
        func v(_ x: UInt8) -> UInt8? {
            switch x { case 48...57: return x - 48; case 97...102: return x - 87; case 65...70: return x - 55; default: return nil }
        }
        var out = [UInt8](); out.reserveCapacity(c.count / 2)
        var i = 0
        while i < c.count { guard let h = v(c[i]), let l = v(c[i + 1]) else { return nil }; out.append(h << 4 | l); i += 2 }
        return out
    }
}

/// Base64 helpers matching java.util.Base64 URL-safe (with padding) and the app's lenient decoder.
public enum B64 {
    public static func urlEncode(_ b: [UInt8], padding: Bool = true) -> String {
        var s = Data(b).base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
        if !padding { s = s.replacingOccurrences(of: "=", with: "") }
        return s
    }
    /// Strips whitespace, accepts both alphabets, padded or not (like Crypto.decodeB64 + Java's URL decoder). nil on invalid input.
    public static func lenientDecode(_ s: String) -> [UInt8]? {
        var t = String(s.unicodeScalars.filter { !CharacterSet.whitespacesAndNewlines.contains($0) })
        t = t.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while t.hasSuffix("=") { t.removeLast() }
        if t.count % 4 == 1 { return nil }
        guard t.utf8.allSatisfy({ ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 90) || ($0 >= 97 && $0 <= 122) || $0 == 43 || $0 == 47 }) else { return nil }
        t += String(repeating: "=", count: (4 - t.count % 4) % 4)
        return Data(base64Encoded: t).map { Array($0) }
    }
}
