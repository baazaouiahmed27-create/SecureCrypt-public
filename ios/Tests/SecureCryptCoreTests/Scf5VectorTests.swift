import XCTest
import Foundation
@testable import SecureCryptCore

struct Vector { var f: [String: String] }

func loadVectors() throws -> [Vector] {
    let url = Bundle.module.url(forResource: "scf5-v1", withExtension: "txt", subdirectory: "Resources")
        ?? Bundle.module.url(forResource: "scf5-v1", withExtension: "txt")!
    let text = try String(contentsOf: url, encoding: .utf8)
    var out = [Vector](); var cur = [String: String]()
    for line in text.split(separator: "\n", omittingEmptySubsequences: false) {
        if line.isEmpty { if !cur.isEmpty { out.append(Vector(f: cur)); cur = [:] }; continue }
        if line.hasPrefix("#") { continue }
        if let i = line.firstIndex(of: "=") { cur[String(line[..<i])] = String(line[line.index(after: i)...]) }
    }
    if !cur.isEmpty { out.append(Vector(f: cur)) }
    return out
}

final class Scf5VectorTests: XCTestCase {
    func identity(_ v: Vector) -> Scf5Identity {
        let id = v.f["identity"]!
        switch v.f["kind"]! {
        case "sym": return .symmetric(key: Hex.decode(id)!)
        case "x25519": return .x25519(privateKey: Hex.decode(id)!)
        default: return .password(id)
        }
    }
    func testAllVectorsDecrypt() throws {
        let vs = try loadVectors(); XCTAssertEqual(vs.count, 4)
        let scf = Scf5(config: Scf5Config(kdfs: [Pbkdf2Kdf(), Argon2idKdf()], defaultKdfId: 1))
        for v in vs {
            let sink = MemorySink()
            let r = try scf.decrypt(src: MemorySource(Hex.decode(v.f["ciphertext"]!)!), dst: sink, identity: identity(v))
            XCTAssertEqual(Hex.encode(sink.bytes), v.f["plaintext"]!, v.f["name"]!)
            XCTAssertEqual(r.ext, v.f["ext"]!, v.f["name"]!)
            if let seed = v.f["signerSeed"] {
                XCTAssertEqual(r.senderPublicKey.map(Hex.encode), Hex.encode(try Prim.ed25519Public(seed: Hex.decode(seed)!)))
            } else { XCTAssertNil(r.senderPublicKey) }
        }
    }
}
