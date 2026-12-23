import XCTest
import Foundation
@testable import SecureCryptCore

final class FilesTests: XCTestCase {
    var dir: URL!
    override func setUp() { dir = FileManager.default.temporaryDirectory.appendingPathComponent("scf5-\(UUID().uuidString)"); try! FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true) }
    override func tearDown() { try? FileManager.default.removeItem(at: dir) }
    let scf = Scf5(config: Scf5Config(kdfs: [Pbkdf2Kdf(defaults: (1000, 0, 0))], defaultKdfId: 1))
    let key = [UInt8](repeating: 9, count: 32)
    func names() -> [String] { (try? FileManager.default.contentsOfDirectory(atPath: dir.path))?.sorted() ?? [] }

    func testFileRoundtripAndNoReplace() throws {
        let data = (0..<(2_500_000)).map { UInt8(truncatingIfNeeded: $0 &* 7) }
        let inp = dir.appendingPathComponent("in.bin"); try Data(data).write(to: inp)
        let enc = dir.appendingPathComponent("in.scf5")
        try Scf5Files.encryptFile(scf, input: inp, output: enc, recipients: [.symmetric(key: key)], options: Scf5Options(ext: "bin"))
        XCTAssertThrowsError(try Scf5Files.encryptFile(scf, input: inp, output: enc, recipients: [.symmetric(key: key)])) { XCTAssertEqual($0 as? Scf5Error, .destExists) }
        let out = dir.appendingPathComponent("out"); try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        let (f, r) = try Scf5Files.decryptFile(scf, input: enc, outDir: out, baseName: "restored", identity: .symmetric(key: key))
        XCTAssertEqual(f.lastPathComponent, "restored.bin"); XCTAssertEqual(r.plaintextBytes, Int64(data.count))
        XCTAssertEqual(try Data(contentsOf: f), Data(data))
        XCTAssertEqual((try FileManager.default.contentsOfDirectory(atPath: out.path)), ["restored.bin"])   // no temp left
    }
    func testFailedDecryptPublishesNothing() throws {
        let inp = dir.appendingPathComponent("a"); try Data(repeating: 1, count: 20000).write(to: inp)
        let enc = dir.appendingPathComponent("a.scf5")
        try Scf5Files.encryptFile(scf, input: inp, output: enc, recipients: [.symmetric(key: key)], options: Scf5Options(chunkLog2: 12))
        var d = try Data(contentsOf: enc); d[d.count - 5] ^= 1; let bad = dir.appendingPathComponent("bad.scf5"); try d.write(to: bad)
        let out = dir.appendingPathComponent("o"); try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        XCTAssertThrowsError(try Scf5Files.decryptFile(scf, input: bad, outDir: out, baseName: "x", identity: .symmetric(key: key)))
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: out.path), [])
    }
    func testExistingDestNotReplaced() throws {
        let inp = dir.appendingPathComponent("a"); try Data([1, 2, 3]).write(to: inp)
        let enc = dir.appendingPathComponent("a.scf5")
        try Scf5Files.encryptFile(scf, input: inp, output: enc, recipients: [.symmetric(key: key)])
        let out = dir.appendingPathComponent("o"); try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        try Data("mine".utf8).write(to: out.appendingPathComponent("x"))
        XCTAssertThrowsError(try Scf5Files.decryptFile(scf, input: enc, outDir: out, baseName: "x", identity: .symmetric(key: key))) { XCTAssertEqual($0 as? Scf5Error, .destExists) }
        XCTAssertEqual(try String(contentsOf: out.appendingPathComponent("x")), "mine")
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: out.path), ["x"])
    }
    func testSafeExtensionNeverPath() {
        for bad in ["../x", "a/b", "", "a.b", "é", String(repeating: "a", count: 17), "a b", ".."] { XCTAssertEqual(Scf5Files.safeExtension(bad), "", bad) }
        XCTAssertEqual(Scf5Files.safeExtension("PNG"), "png".uppercased()); XCTAssertEqual(Scf5Files.safeExtension("tar7"), "tar7")
    }
    func testMaliciousExtDoesNotEscape() throws {
        let enc = dir.appendingPathComponent("m.scf5"), inp = dir.appendingPathComponent("m"); try Data([5]).write(to: inp)
        try Scf5Files.encryptFile(scf, input: inp, output: enc, recipients: [.symmetric(key: key)], options: Scf5Options(ext: "../../evil"))
        let out = dir.appendingPathComponent("o"); try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        let (f, _) = try Scf5Files.decryptFile(scf, input: enc, outDir: out, baseName: "n", identity: .symmetric(key: key))
        XCTAssertEqual(f.deletingLastPathComponent().path, out.path); XCTAssertEqual(f.lastPathComponent, "n")
    }
    func testCleanupTemp() throws {
        let t = dir.appendingPathComponent(".scf5.old.abc.scf5tmp"); try Data([1]).write(to: t)
        let keep = dir.appendingPathComponent("keep.txt"); try Data([1]).write(to: keep)
        XCTAssertEqual(Scf5Files.cleanupTemp(dir: dir, minAge: 3600), 0)
        XCTAssertEqual(Scf5Files.cleanupTemp(dir: dir, minAge: 3600, now: Date().addingTimeInterval(7200)), 1)
        XCTAssertEqual(names(), ["a", "keep.txt"].filter { names().contains($0) })
        XCTAssertTrue(FileManager.default.fileExists(atPath: keep.path))
    }
    final class Mem: KeyStorage { var m = [String: String](); var fail = false
        func read(_ n: String) -> String? { m[n] }
        func commit(puts: [String: String], removes: Set<String>) -> Bool { if fail { return false }; for (k, v) in puts { m[k] = v }; for r in removes { m.removeValue(forKey: r) }; return true } }
    func testKeyRotation() throws {
        let s = Mem(); s.m["k"] = "old1"
        XCTAssertEqual(try KeyRotation.rotate(s, name: "k", newRecord: "new1"), "k (old)")
        XCTAssertEqual(try KeyRotation.rotate(s, name: "k", newRecord: "new2"), "k (old) (2)")
        XCTAssertEqual(s.m, ["k": "new2", "k (old)": "old1", "k (old) (2)": "new1"])
        s.fail = true
        XCTAssertThrowsError(try KeyRotation.rotate(s, name: "k", newRecord: "x")) { XCTAssertEqual($0 as? KeyRotationError, .failed) }
        XCTAssertEqual(s.m["k"], "new2")
        XCTAssertThrowsError(try KeyRotation.rotate(s, name: "none", newRecord: "x")) { XCTAssertEqual($0 as? KeyRotationError, .noKey) }
    }
}
