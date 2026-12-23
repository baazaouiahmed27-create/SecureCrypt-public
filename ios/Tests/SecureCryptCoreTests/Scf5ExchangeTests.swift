import XCTest
import Foundation
@testable import SecureCryptCore

/// Writes Swift-produced ciphertexts in the scf5-v1.txt format when SCF5_EXPORT is set, so the independent
/// Python reference (tools/scf5_ref.py) can decrypt them: `python3 tools/scf5_ref.py $SCF5_EXPORT`.
final class Scf5ExchangeTests: XCTestCase {
    func testExportForPythonReference() throws {
        guard let path = ProcessInfo.processInfo.environment["SCF5_EXPORT"] else { throw XCTSkip("SCF5_EXPORT not set") }
        let scf = Scf5(config: Scf5Config(kdfs: [Pbkdf2Kdf(defaults: (1000, 0, 0))], defaultKdfId: 1))
        let key = Prim.random(32); let priv = Prim.random(32); let pub = try Prim.x25519Public(priv); let seed = Prim.random(32)
        let big = (0..<(3 * 4096 + 123)).map { UInt8(truncatingIfNeeded: $0 &* 13) }
        var blocks = [String]()
        func add(_ name: String, _ kind: String, _ identity: String, _ rec: Scf5Recipient, _ p: [UInt8], _ ext: String, _ seed: [UInt8]? = nil) throws {
            let s = MemorySink()
            try scf.encrypt(src: MemorySource(p), dst: s, recipients: [rec], options: Scf5Options(chunkLog2: 12, ext: ext, signerSeed: seed))
            var b = "name=\(name)\nkind=\(kind)\nidentity=\(identity)\nplaintext=\(Hex.encode(p))\next=\(ext)\nchunkLog2=12\nciphertext=\(Hex.encode(s.bytes))"
            if kind == "password" { b += "\npbkdf2Iterations=1000" }
            if let sd = seed { b += "\nsignerSeed=\(Hex.encode(sd))" }
            blocks.append(b)
        }
        try add("swift-sym-empty", "sym", Hex.encode(key), .symmetric(key: key), [], "")
        try add("swift-sym-multi", "sym", Hex.encode(key), .symmetric(key: key), big, "bin")
        try add("swift-x25519", "x25519", Hex.encode(priv), .x25519(publicKey: pub), big, "png")
        try add("swift-pw-arabic", "password", "كلمة-سر-ü", .password("كلمة-سر-ü"), Array("hello".utf8), "txt")
        try add("swift-pw-decomposed", "password", "u\u{308}-x", .password("u\u{308}-x"), [1, 2, 3], "")
        try add("swift-signed", "sym", Hex.encode(key), .symmetric(key: key), big, "", seed)
        try blocks.joined(separator: "\n\n").write(toFile: path, atomically: true, encoding: .utf8)
    }
}
