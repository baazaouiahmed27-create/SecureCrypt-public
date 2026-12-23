import Foundation
import Crypto

/// Port of app/PixelStego.kt. Pixels are 0xAARRGGBB; only R,G,B carry data.
/// STG1 (read), STG2 (visible header), STG3 (keyed Feistel permutation).
public enum PixelStego {
    static let magic1 = Array("STG1".utf8), magic2 = Array("STG2".utf8)
    public static let headerPixels = 24, maxBpc = 3
    static let headerBytes = 9, keyedHeaderChannels = 72

    public static func capacity(pixels: Int, bpc: Int = 1) -> Int {
        max(0, min(Int(Int32.max), (pixels - headerPixels) * 3 * bpc / 8))
    }
    private static func channel(_ px: [UInt32], _ c: Int) -> UInt32 { (px[c / 3] >> UInt32(16 - 8 * (c % 3))) & 0xFF }

    private static func writeBytes(_ px: inout [UInt32], _ start: Int, _ data: [UInt8], _ bpc: Int) {
        var bit = 0
        for b in data {
            for k in stride(from: 7, through: 0, by: -1) {
                let v = UInt32((b >> UInt8(k)) & 1)
                let ch = start + bit / bpc
                let sh = UInt32(16 - 8 * (ch % 3) + bpc - 1 - bit % bpc)
                px[ch / 3] = (px[ch / 3] & ~(1 << sh)) | (v << sh)
                bit += 1
            }
        }
    }
    private static func readBytes(_ px: [UInt32], _ start: Int, _ n: Int, _ bpc: Int) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: n); var bit = 0
        for i in 0..<n {
            var v: UInt32 = 0
            for _ in 0..<8 {
                v = (v << 1) | ((channel(px, start + bit / bpc) >> UInt32(bpc - 1 - bit % bpc)) & 1)
                bit += 1
            }
            out[i] = UInt8(v & 0xFF)
        }
        return out
    }
    private static func check(_ pixels: Int, _ payload: [UInt8], _ bpc: Int) throws {
        if bpc < 1 || bpc > maxBpc { throw StegoError("stego_invalid_depth") }
        if payload.isEmpty { throw StegoError("stego_nothing_to_hide") }
        let cap = capacity(pixels: pixels, bpc: bpc)
        if payload.count > cap { throw StegoError("stego_data_exceeds_capacity", [payload.count, cap]) }
    }
    public static func embed(_ px: inout [UInt32], _ payload: [UInt8], bpc: Int = 1) throws {
        try check(px.count, payload, bpc)
        writeBytes(&px, 0, magic2 + [UInt8(bpc)] + BE.u32(UInt32(payload.count)), 1)
        writeBytes(&px, headerBytes * 8, payload, bpc)
    }
    private static func int32(_ b: [UInt8], _ o: Int) -> Int { Int(Int32(bitPattern: BE.readU32(b, o))) }

    public static func extract(_ px: [UInt32]) throws -> [UInt8] {
        let noData = StegoError("stego_no_data")
        if px.count * 3 / 8 < headerBytes { throw noData }
        let magic = readBytes(px, 0, 4, 1)
        if magic == magic2 {
            let head = readBytes(px, 0, headerBytes, 1)
            let bpc = Int(head[4]), len = int32(head, 5)
            if bpc < 1 || bpc > maxBpc || len < 1 || len > capacity(pixels: px.count, bpc: bpc) { throw noData }
            return readBytes(px, headerBytes * 8, len, bpc)
        }
        if magic == magic1 {
            let len = int32(readBytes(px, 32, 4, 1), 0)
            if len < 1 || len > px.count * 3 / 8 - 8 { throw noData }
            return readBytes(px, 64, len, 1)
        }
        throw noData
    }

    // ---------------- STG3 ----------------
    private static func mac(_ key: [UInt8], _ label: String, _ extra: [UInt8] = []) -> [UInt8] {
        Array(HMAC<SHA256>.authenticationCode(for: Array(label.utf8) + extra, using: SymmetricKey(data: key)))
    }

    struct Perm {
        let n: UInt64, h: UInt64, mask: UInt64
        var rk = [UInt64]()
        init(key: [UInt8], n count: Int) {
            n = UInt64(count)
            var bits: UInt64 = 2
            while (UInt64(1) << bits) < n { bits += 2 }
            h = bits / 2; mask = (UInt64(1) << h) - 1
            let k = PixelStego.mac(key, "perm keys")
            for i in 0..<6 {
                var v: UInt64 = 0
                for j in 0..<5 { v = (v << 8) | UInt64(PixelStego.mac(k, "r\(i)", [UInt8(j)])[0]) }
                rk.append(v | (UInt64(1) << 41))
            }
        }
        private func f(_ r: UInt64, _ k: UInt64) -> UInt64 {
            var z = r &* (0 &- 0x61c8864680b583eb) &+ k
            z = (z ^ (z >> 30)) &* (0 &- 0x40a7b892e31b1a47)
            z = (z ^ (z >> 27)) &* (0 &- 0x6b2fb644ecceee15)
            return ((z ^ (z >> 31)) >> 20) & mask
        }
        private func enc(_ x: UInt64) -> UInt64 {
            var l = x >> h, r = x & mask
            for k in rk { let t = r; r = l ^ f(r, k); l = t }
            return (l << h) | r
        }
        func at(_ i: Int) -> Int {
            var x = UInt64(i)
            repeat { x = enc(x) } while x >= n
            return Int(x)
        }
    }

    private static func lsbMatch(_ px: inout [UInt32], _ ch: Int, _ bit: UInt32) {
        let sh = UInt32(16 - 8 * (ch % 3)), p = ch / 3
        let v = (px[p] >> sh) & 0xFF
        if v & 1 == bit { return }
        let nv: UInt32 = v == 0 ? 1 : v == 255 ? 254 : (Bool.random() ? v + 1 : v - 1)
        px[p] = (px[p] & ~(0xFF << sh)) | (nv << sh)
    }
    private static func setLow(_ px: inout [UInt32], _ ch: Int, _ bits: UInt32, _ b: Int) {
        let sh = UInt32(16 - 8 * (ch % 3)), p = ch / 3
        let m: UInt32 = (1 << UInt32(b)) - 1
        px[p] = (px[p] & ~(m << sh)) | (bits << sh)
    }

    public static func embedKeyed(_ px: inout [UInt32], _ payload: [UInt8], bpc: Int, stegoKey: [UInt8]) throws {
        try check(px.count, payload, bpc)
        let perm = Perm(key: stegoKey, n: px.count * 3)
        let plain = [UInt8(bpc)] + BE.u32(UInt32(payload.count))
        let m = mac(stegoKey, "header mask")
        let header = (0..<5).map { plain[$0] ^ m[$0] } + Array(mac(stegoKey, "header check", plain).prefix(4))
        var ch = 0
        for b in header { for k in stride(from: 7, through: 0, by: -1) { lsbMatch(&px, perm.at(ch), UInt32((b >> UInt8(k)) & 1)); ch += 1 } }
        if bpc == 1 {
            for b in payload { for k in stride(from: 7, through: 0, by: -1) { lsbMatch(&px, perm.at(ch), UInt32((b >> UInt8(k)) & 1)); ch += 1 } }
        } else {
            var acc: UInt32 = 0; var nb = 0
            for b in payload {
                for k in stride(from: 7, through: 0, by: -1) {
                    acc = (acc << 1) | UInt32((b >> UInt8(k)) & 1); nb += 1
                    if nb == bpc { setLow(&px, perm.at(ch), acc, bpc); ch += 1; acc = 0; nb = 0 }
                }
            }
            if nb > 0 { setLow(&px, perm.at(ch), acc << UInt32(bpc - nb), bpc) }
        }
    }

    public static func extractKeyed(_ px: [UInt32], stegoKey: [UInt8]) throws -> [UInt8] {
        let noData = StegoError("stego_no_data_keyed")
        if px.count < keyedHeaderChannels { throw noData }
        let perm = Perm(key: stegoKey, n: px.count * 3)
        var ch = 0
        var header = [UInt8]()
        for _ in 0..<headerBytes {
            var v: UInt32 = 0
            for _ in 0..<8 { v = (v << 1) | (channel(px, perm.at(ch)) & 1); ch += 1 }
            header.append(UInt8(v & 0xFF))
        }
        let m = mac(stegoKey, "header mask")
        let plain = (0..<5).map { header[$0] ^ m[$0] }
        let bpc = Int(plain[0]), len = int32(plain, 1)
        let chk = Array(mac(stegoKey, "header check", plain).prefix(4))
        if !constantTimeEqual(chk, Array(header[5..<9])) || bpc < 1 || bpc > maxBpc || len < 1 || len > capacity(pixels: px.count, bpc: bpc) { throw noData }
        var out = [UInt8](repeating: 0, count: len)
        var cur: UInt32 = 0; var have = 0
        for i in 0..<len {
            var v: UInt32 = 0
            for _ in 0..<8 {
                if have == 0 { cur = channel(px, perm.at(ch)) & ((1 << UInt32(bpc)) - 1); ch += 1; have = bpc }
                have -= 1
                v = (v << 1) | ((cur >> UInt32(have)) & 1)
            }
            out[i] = UInt8(v & 0xFF)
        }
        return out
    }
}
