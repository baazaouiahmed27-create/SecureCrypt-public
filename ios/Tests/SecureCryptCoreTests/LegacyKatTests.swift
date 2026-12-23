import XCTest
@testable import SecureCryptCore

/// Vectors copied verbatim from app/src/test/.../CoreTest.kt
final class LegacyKatTests: XCTestCase {
    let KAT_ENC2 = "454e4332101112131415161718191a1b1c1d1e1f30313233343536370374787464db62cb71dd94b7f5d35fe9552f554b738c3f646cce4e0c76d5256ea5cd4add878f65ad2d367a57ae5ce268b24c"
    let KAT_ENC3_SYM = "454e433301606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f303132333435363703747874a121e0109155dd0d03dc2d0146da739670d30a62770b81a9ec2a5648559cfd54ddec08e1a97c5ae17a81cf087000"
    let KAT_ENC3_PUB = "454e433302605a725d2a4adfeeb1a29e17edd621c1b7593ee8cdbc44ac6c4ab6e2f805d23c303132333435363703747874a94ecfaef436dbb224d9cbd2d85cfb177800e9ab03dfdfa777b10a86652f426036accd2ec5450790644dfb3ab89e"
    let KAT_ENC4_PW = "454e43340302000004000000000200000001101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30313233343536372fdf047b329106ed3ae05556d89365ab579107012524497fb2e0caed2f44a52a56abe1105d60aed7d9e2bd0dd81fefeada893d"
    let KAT_ENC4_SYM = "454e43340100000000000000000000000000101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637b3fd3fe6a9f5ea3353fc4996587e1c1c67e8d7039daa96337d5fdce30e8f724e381620ffcc827269fee1f8c3886927d686517b"
    let KAT_SYM_KEY = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"
    let KAT_RECV_PRIV = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
    let plain = Array("SecureCrypt KAT ✓ مرحبا".utf8)
    func hex(_ s: String) -> [UInt8] { let c = Array(s); return stride(from: 0, to: c.count, by: 2).map { UInt8(String(c[$0...$0+1]), radix: 16)! } }
    func testKats() throws {
        let pw = DecSecret.password("correct horse battery"), sym = DecSecret.symKey(hex(KAT_SYM_KEY))
        for (v, s) in [(KAT_ENC2, pw), (KAT_ENC3_SYM, sym), (KAT_ENC3_PUB, .privateKey(hex(KAT_RECV_PRIV))), (KAT_ENC4_PW, pw), (KAT_ENC4_SYM, sym)] {
            XCTAssertEqual(try AppCrypto.decryptBytes(hex(v), s), plain)
        }
        XCTAssertThrowsError(try AppCrypto.decryptBytes(hex(KAT_ENC2), .password("correct horse batterY")))
        XCTAssertThrowsError(try AppCrypto.decryptBytes(hex(KAT_ENC4_PW), .password("correct horse batterY")))
    }
    func testKeyCodecAndBackup() throws {
        let priv = AppCrypto.newPrivateKey(), pub = try AppCrypto.publicOf(priv)
        let t = KeyCodec.publicText(pub)
        XCTAssertEqual(try KeyCodec.parsePublic("# تعليق\r\n  \(t)  \n"), pub)
        XCTAssertEqual(KeyCodec.fingerprint(pub).count, 24)
        XCTAssertThrowsError(try KeyCodec.toDecrypt(t, keyPassword: nil))
        XCTAssertThrowsError(try KeyCodec.decode(String(t.dropLast(3))))
        let locked = try KeyCodec.privateText(priv, password: "key-protect-pass")
        guard case .privateKey(let k) = try KeyCodec.toDecrypt(locked, keyPassword: "key-protect-pass") else { return XCTFail() }
        XCTAssertEqual(k, priv)
        XCTAssertThrowsError(try KeyCodec.toDecrypt(locked, keyPassword: "wrong-wrong-wrong"))
        let items = [KeyBackup.Item(name: "أنا", kind: "PAIR", pub: pub, secret: priv), KeyBackup.Item(name: "", kind: "CONTACT", pub: pub, secret: nil)]
        XCTAssertEqual(try KeyBackup.unpack(try KeyBackup.pack(items, password: "backup-password"), password: "backup-password"), items)
        XCTAssertThrowsError(try KeyBackup.pack(items, password: "short"))
    }
}
