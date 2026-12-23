import Foundation
import Crypto

/// Port of app/Tools.kt.
public enum Hashing {
    public static let algos = ["SHA-256", "SHA-512", "SHA-1"]
    public static func hex(file: URL, algo: String) throws -> String {
        let h = try FileHandle(forReadingFrom: file); defer { try? h.close() }
        switch algo {
        case "SHA-512": return try run(SHA512(), h)
        case "SHA-1": return try run(Insecure.SHA1(), h)
        default: return try run(SHA256(), h)
        }
    }
    private static func run<H: HashFunction>(_ hasher: H, _ f: FileHandle) throws -> String {
        var h = hasher
        while let d = try f.read(upToCount: 1 << 16), !d.isEmpty { h.update(data: d) }
        return Hex.encode(Array(h.finalize()))
    }
    public static func same(_ a: String, _ b: String) -> Bool {
        func norm(_ s: String) -> String { String(s.filter { $0.isLetter || $0.isNumber }).lowercased() }
        let x = norm(a)
        return !x.isEmpty && x == norm(b)
    }
}

public enum PasswordTools {
    static let lower = "abcdefghijklmnopqrstuvwxyz", upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    static let digits = "0123456789", symbols = "!@#$%^&*()-_=+[]{};:,.?/"

    public static func strength(_ pw: String) -> (bits: Int, level: Int) {
        if pw.isEmpty { return (0, 0) }
        var pool = 0
        if pw.contains(where: { lower.contains($0) }) { pool += 26 }
        if pw.contains(where: { upper.contains($0) }) { pool += 26 }
        if pw.contains(where: { digits.contains($0) }) { pool += 10 }
        if pw.unicodeScalars.contains(where: { u in symbols.unicodeScalars.contains(u) || (u.value < 128 && !(u.properties.isAlphabetic || (u.value >= 48 && u.value <= 57))) }) { pool += 33 }
        if pw.unicodeScalars.contains(where: { $0.value >= 128 }) { pool += 100 }
        if pool == 0 { pool = 10 }
        let units = Array(pw.utf16), distinct = Set(units).count
        let bits = Int((Double(distinct) + Double(units.count - distinct) * 0.3) * log2(Double(pool)))
        return (bits, bits < 28 ? 0 : bits < 40 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4)
    }

    public static func generate(length: Int, lower l: Bool, upper u: Bool, digits d: Bool, symbols s: Bool) throws -> String {
        var sets = [[Character]]()
        if l { sets.append(Array(lower)) }; if u { sets.append(Array(upper)) }
        if d { sets.append(Array(digits)) }; if s { sets.append(Array(symbols)) }
        if sets.isEmpty { throw StegoError("pwgen_choose_one_type") }
        if length < sets.count { throw StegoError("pwgen_length_too_short") }
        var g = SystemRandomNumberGenerator()
        let all = sets.flatMap { $0 }
        var out = sets.map { $0.randomElement(using: &g)! }
        while out.count < length { out.append(all.randomElement(using: &g)!) }
        out.shuffle(using: &g)
        return String(out)
    }
}
