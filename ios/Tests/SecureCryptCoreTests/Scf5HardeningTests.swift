import XCTest
@testable import SecureCryptCore

final class Scf5HardeningTests: XCTestCase {
    let scf = Scf5(config: Scf5Config(kdfs: [Pbkdf2Kdf(defaults: (1000, 0, 0)), Argon2idKdf()], defaultKdfId: 1))
    let key = [UInt8](repeating: 7, count: 32)

    func enc(_ pt: [UInt8], _ r: [Scf5Recipient], _ o: Scf5Options = Scf5Options(chunkLog2: 12)) throws -> [UInt8] {
        let s = MemorySink(); try scf.encrypt(src: MemorySource(pt), dst: s, recipients: r, options: o); return s.bytes
    }
    func dec(_ ct: [UInt8], _ id: Scf5Identity, _ p: DecryptPolicy = DecryptPolicy()) throws -> ([UInt8], DecryptResult) {
        let s = MemorySink(); let r = try scf.decrypt(src: MemorySource(ct), dst: s, identity: id, policy: p); return (s.bytes, r)
    }
    func code(_ f: () throws -> Any) -> Scf5Error? { do { _ = try f(); return nil } catch let e as Scf5Error { return e } catch { return nil } }
    func pt(_ n: Int) -> [UInt8] { (0..<n).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ 7) } }

    func testRoundtripAllKindsAndSizes() throws {
        let priv = Prim.random(32); let pub = try Prim.x25519Public(priv)
        for n in [0, 1, 4095, 4096, 4097, 8192, 20000] {
            let p = pt(n)
            let ct = try enc(p, [.symmetric(key: key), .x25519(publicKey: pub), .password("pässwörd-كلمة")], Scf5Options(chunkLog2: 12, ext: "bin"))
            for id in [Scf5Identity.symmetric(key: key), .x25519(privateKey: priv), .password("pässwörd-كلمة")] {
                let (o, r) = try dec(ct, id); XCTAssertEqual(o, p, "n=\(n)"); XCTAssertEqual(r.ext, "bin")
            }
        }
    }
    func testPasswordNormalisation() throws {
        let ct = try enc(pt(10), [.password("u\u{308}-pass")])
        XCTAssertEqual(try dec(ct, .password("\u{FC}-pass")).0, pt(10))
    }
    func testWrongKeyAndMismatch() throws {
        let ct = try enc(pt(10), [.symmetric(key: key)])
        XCTAssertEqual(code { try dec(ct, .symmetric(key: [UInt8](repeating: 8, count: 32))) }, .noMatchingRecipient)
        XCTAssertEqual(code { try dec(ct, .password("x")) }, .noMatchingRecipient)
    }
    func testTamperEveryByteRejected() throws {
        let ct = try enc(pt(5000), [.symmetric(key: key)])
        for i in stride(from: 0, to: ct.count, by: 7) {
            var t = ct; t[i] ^= 1
            XCTAssertNotNil(code { try dec(t, .symmetric(key: key)) }, "byte \(i) accepted")
        }
    }
    func testTruncationRejected() throws {
        let ct = try enc(pt(9000), [.symmetric(key: key)])
        for cut in [1, 5, 16, 17, 4096, 4112, ct.count - (4096 + 16)] {
            XCTAssertNotNil(code { try dec(Array(ct.prefix(ct.count - cut)), .symmetric(key: key)) }, "cut \(cut)")
        }
        XCTAssertNotNil(code { try dec(Array(ct.prefix(30)), .symmetric(key: key)) })
    }
    func testChunkReorderAndDuplicateRejected() throws {
        let ct = try enc(pt(3 * 4096 + 10), [.symmetric(key: key)])
        let hdr = ct.count - (3 * (4096 + 16) + 10 + 16)
        let c = (0..<4).map { i -> [UInt8] in
            let s = hdr + i * 4112; return Array(ct[s..<min(ct.count, s + 4112)]) }
        let h = Array(ct[0..<hdr])
        XCTAssertNotNil(code { try dec(h + c[1] + c[0] + c[2] + c[3], .symmetric(key: key)) })
        XCTAssertNotNil(code { try dec(h + c[0] + c[1] + c[1] + c[3], .symmetric(key: key)) })
        XCTAssertNotNil(code { try dec(h + c[0] + c[1] + c[2], .symmetric(key: key)) })      // drop last
        XCTAssertNil(code { try dec(h + c[0] + c[1] + c[2] + c[3], .symmetric(key: key)) })  // control
    }
    func testTrailingGarbageRejected() throws {
        let ct = try enc(pt(100), [.symmetric(key: key)])
        XCTAssertNotNil(code { try dec(ct + [0], .symmetric(key: key)) })
    }
    func testSignedPolicies() throws {
        let seed = Prim.random(32); let pub = try Prim.ed25519Public(seed: seed)
        let signed = try enc(pt(6000), [.symmetric(key: key)], Scf5Options(chunkLog2: 12, signerSeed: seed))
        let r = try dec(signed, .symmetric(key: key), DecryptPolicy(requireSignature: true, trustedSenders: [pub])).1
        XCTAssertEqual(r.senderPublicKey, pub)
        XCTAssertEqual(code { try dec(signed, .symmetric(key: key), DecryptPolicy(trustedSenders: [Prim.random(32)])) }, .senderNotTrusted)
        let unsigned = try enc(pt(10), [.symmetric(key: key)])
        XCTAssertEqual(code { try dec(unsigned, .symmetric(key: key), DecryptPolicy(requireSignature: true)) }, .signatureRequired)
    }
    func testHeaderLimits() throws {
        var ct = try enc(pt(10), [.symmetric(key: key)])
        var bad = ct; bad[6] = 2; XCTAssertEqual(code { try dec(bad, .symmetric(key: key)) }, .malformedHeader)
        bad = ct; bad[7] = 11; XCTAssertEqual(code { try dec(bad, .symmetric(key: key)) }, .malformedHeader)
        bad = ct; bad[7] = 25; XCTAssertEqual(code { try dec(bad, .symmetric(key: key)) }, .malformedHeader)
        bad = ct; bad[4] = 2; XCTAssertEqual(code { try dec(bad, .symmetric(key: key)) }, .unsupportedVersion)
        bad = ct; bad[0] = 0x58; XCTAssertEqual(code { try dec(bad, .symmetric(key: key)) }, .notScf5)
        bad = ct; bad[40] = 0; bad[41] = 0; XCTAssertEqual(code { try dec(bad, .symmetric(key: key)) }, .limitExceeded)
        bad = ct; bad[40] = 0; bad[41] = 33; XCTAssertEqual(code { try dec(bad, .symmetric(key: key)) }, .limitExceeded)
        bad = ct; bad[43] = 0x03; bad[44] = 0x00; XCTAssertEqual(code { try dec(bad, .symmetric(key: key)) }, .limitExceeded)
        ct = []
    }
    func testNoncePerChunkDistinctAndEncryptRandom() throws {
        let a = try enc(pt(10), [.symmetric(key: key)]), b = try enc(pt(10), [.symmetric(key: key)])
        XCTAssertNotEqual(a, b)
        XCTAssertEqual(try Scf5.nonce(1, last: true), [0,0,0,0,0,0,0,1,0,0,0,1])
        XCTAssertThrowsError(try Scf5.nonce(0x1_0000_0000, last: false))
    }
    func testHostileKdfParamsRejectedBeforeDerive() throws {
        // forge a password record with absurd Argon2 memory: must be skipped fast (no match), not allocate 4 GiB
        let ct = try enc(pt(10), [.password("pw")])
        var bad = ct   // record body starts at 45: kdfId(1) p1(4)...
        bad[45] = 2; bad[46] = 0xFF; bad[47] = 0xFF; bad[48] = 0xFF; bad[49] = 0xFF
        let t0 = Date()
        XCTAssertEqual(code { try dec(bad, .password("pw")) }, .noMatchingRecipient)
        XCTAssertLessThan(Date().timeIntervalSince(t0), 2)
        XCTAssertFalse(Argon2idKdf().acceptable(65536, 3, 8)); XCTAssertTrue(Argon2idKdf().acceptable(65536, 3, 4))
        XCTAssertFalse(Argon2idKdf().acceptable(32, 3, 5)); XCTAssertFalse(Pbkdf2Kdf().acceptable(5_000_001, 0, 0))
    }
    func testArgon2DefaultPasswordRoundtrip() throws {
        let s = Scf5(config: Scf5Config())
        let m = MemorySink()
        try s.encrypt(src: MemorySource(pt(50)), dst: m, recipients: [.password("طويلة-كلمة-السر")])
        let o = MemorySink(); _ = try s.decrypt(src: MemorySource(m.bytes), dst: o, identity: .password("طويلة-كلمة-السر"))
        XCTAssertEqual(o.bytes, pt(50))
    }
}
