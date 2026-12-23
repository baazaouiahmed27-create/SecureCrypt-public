import XCTest
@testable import SecureCryptCore

final class PrimitiveTests: XCTestCase {
    // Expected values computed with independent Python implementations (argon2-cffi, hashlib).
    func testArgon2idLanes4() throws {
        let o = try Prim.argon2id(password: Array("password".utf8), salt: Array("somesalt".utf8), memoryKiB: 65536, iterations: 2, lanes: 4)
        XCTAssertEqual(Hex.encode(o), "1a9677b0afe81fda7b548895e7a1bfeb8668ffc19a530e37e088a668fab1c02a")
    }
    func testArgon2id64MiBLane1Unicode() throws {
        let o = try Prim.argon2id(password: Prim.passwordBytes("pw-ü"), salt: Array("0123456789abcdef".utf8), memoryKiB: 65536, iterations: 3, lanes: 1)
        XCTAssertEqual(Hex.encode(o), "6d6d324c03161436877ab05ee0c55b427b8cbf8c42cd1358889ce0e5c4f91c06")
    }
    func testScryptEnc2Params() throws {
        let o = try Prim.scrypt(password: Array("password".utf8), salt: Array("NaCl".utf8), logN: 17, r: 8, p: 1)
        XCTAssertEqual(Hex.encode(o), "c2071233af7bbe61585462b1f1e38324299497e9114e275b595b925b38323267")
    }
    func testScryptP2() throws {
        let o = try Prim.scrypt(password: Array("pw".utf8), salt: Array("saltsaltsaltsalt".utf8), logN: 10, r: 8, p: 2)
        XCTAssertEqual(Hex.encode(o), "9affc93fbf884be8252f95eb52b72ded2a93ea3a54d0284739aed2d058ea3462")
    }
    func testPbkdf2() {
        XCTAssertEqual(Hex.encode(Prim.pbkdf2(password: Array("password".utf8), salt: Array("salt".utf8), iterations: 1000)),
                       "632c2812e46d4604102ba7618e9d6d7d2f8128f6266b4a03264d2a0460b7dcb3")
    }
    func testHkdfRFC5869Case1() {
        let ikm = [UInt8](repeating: 0x0b, count: 22)
        let salt = Hex.decode("000102030405060708090a0b0c")!, info = Hex.decode("f0f1f2f3f4f5f6f7f8f9")!
        XCTAssertEqual(Hex.encode(Prim.hkdf(ikm: ikm, salt: salt, info: info, length: 42)),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    }
    func testNFKCPassword() {
        // composed vs decomposed "ü", and fullwidth "Ａ" -> "A"
        XCTAssertEqual(Prim.passwordBytes("u\u{308}"), Prim.passwordBytes("\u{FC}"))
        XCTAssertEqual(Prim.passwordBytes("\u{FF21}"), [0x41])
        XCTAssertEqual(Prim.passwordBytes("كلمة"), Array("كلمة".utf8))
    }
    func testX25519RejectsZeroShared() {
        XCTAssertThrowsError(try Prim.x25519(Prim.random(32), [UInt8](repeating: 0, count: 32)))
    }
    func testEd25519VerifyNotBytes() throws {
        let seed = Prim.random(32); let pub = try Prim.ed25519Public(seed: seed)
        let sig = try Prim.ed25519Sign(seed: seed, [1, 2, 3])
        XCTAssertTrue(Prim.ed25519Verify(pub: pub, [1, 2, 3], sig: sig))
        XCTAssertFalse(Prim.ed25519Verify(pub: pub, [1, 2, 4], sig: sig))
    }
}
