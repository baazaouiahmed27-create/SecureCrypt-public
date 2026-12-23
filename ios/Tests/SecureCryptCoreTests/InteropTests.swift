import Foundation
import XCTest
@testable import SecureCryptCore

/// Driven by tools/interop/run.sh: reads Kotlin-made cases, writes Swift-made ones.
final class InteropTests: XCTestCase {
    func hex(_ s: Substring) -> [UInt8] { let c = Array(s.utf8); return stride(from: 0, to: c.count, by: 2).map { UInt8(String(decoding: c[$0...$0+1], as: UTF8.self), radix: 16)! } }
    func testKotlinInterop() throws {
        let env = ProcessInfo.processInfo.environment
        guard let inp = env["INTEROP_IN"], let out = env["INTEROP_OUT"] else { throw XCTSkip("run tools/interop/run.sh") }
        let pwText = "كلمة سرّ ﻻ e\u{0301} ① Ｐass"
        var res = [String](), n = 0
        for l in try String(contentsOfFile: inp, encoding: .utf8).split(separator: "\n") {
            let f = l.split(separator: "|", omittingEmptySubsequences: false)
            n += 1
            if f[0] == "codec" {
                guard case .privateKey(let k) = try KeyCodec.toDecrypt(String(f[1]), keyPassword: pwText) else { return XCTFail() }
                XCTAssertEqual(k, hex(f[2]))
                res.append("codec|\(try KeyCodec.privateText(k, password: pwText))|\(f[2])")
            } else if f[0] == "backup" {
                let items = try KeyBackup.unpack(hex(f[1]), password: pwText)
                XCTAssertEqual(items.map(\.name), ["أنا", "s"])
                res.append("backup|" + Hex.encode(try KeyBackup.pack(items, password: pwText)))
            } else {
                let s = hex(f[2]), plain = hex(f[4])
                let dec: DecSecret, enc: EncSecret
                switch f[1] {
                case "pw": let p = String(decoding: s, as: UTF8.self); dec = .password(p); enc = .password(p, legacy: f[0].hasSuffix("enc2"))
                case "sym": dec = .symKey(s); enc = .symKey(s)
                default: dec = .privateKey(s); enc = .publicKey(try AppCrypto.publicOf(s))
                }
                XCTAssertEqual(try AppCrypto.decryptBytes(hex(f[3]), dec), plain, String(f[0]))
                let blob = f[0].hasSuffix("scf5pw") ? try AppCrypto.encryptBytesScf5(plain, enc) : try AppCrypto.encryptBytes(plain, enc)
                res.append("\(f[0])|\(f[1])|\(f[2])|\(Hex.encode(blob))|\(f[4])")
            }
        }
        XCTAssertEqual(n, 12)
        try res.joined(separator: "\n").write(toFile: out, atomically: true, encoding: .utf8)
    }
}
