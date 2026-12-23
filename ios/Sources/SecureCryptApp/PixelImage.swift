import SwiftUI
import UIKit
import PhotosUI
import ImageIO
import UniformTypeIdentifiers
import SecureCryptCore

/// Opaque sRGB pixels, 0xFFRRGGBB — the same layout Android's getPixels returns.
struct PixelImage {
    let width: Int, height: Int
    var px: [UInt32]
    static let maxPixels = 40_000_000
    static var space: CGColorSpace { CGColorSpace(name: CGColorSpace.sRGB)! }
    static var info: UInt32 { CGImageAlphaInfo.noneSkipFirst.rawValue | CGBitmapInfo.byteOrder32Little.rawValue }

    init(width: Int, height: Int, px: [UInt32]) { self.width = width; self.height = height; self.px = px }

    /// `orient` applies the EXIF orientation (cover photos). Reveal/scan use the stored pixels, like Android.
    init(data: Data, orient: Bool) throws {
        let fail = StegoError("err_image_read_failed")
        var cg: CGImage
        guard let src = CGImageSourceCreateWithData(data as CFData, nil), let raw = CGImageSourceCreateImageAtIndex(src, 0, nil) else { throw fail }
        if raw.width * raw.height > Self.maxPixels { throw StegoError("err_out_of_memory") }
        cg = raw
        if orient, let ui = UIImage(data: data), ui.imageOrientation != .up {
            let f = UIGraphicsImageRendererFormat(); f.scale = 1; f.opaque = true; f.preferredRange = .standard
            let size = CGSize(width: ui.size.width * ui.scale, height: ui.size.height * ui.scale)
            let out = UIGraphicsImageRenderer(size: size, format: f).image { _ in ui.draw(in: CGRect(origin: .zero, size: size)) }
            guard let c = out.cgImage else { throw fail }
            cg = c
        }
        let w = cg.width, h = cg.height
        var buf = [UInt32](repeating: 0, count: w * h)
        let ok = buf.withUnsafeMutableBytes { p -> Bool in
            guard let ctx = CGContext(data: p.baseAddress, width: w, height: h, bitsPerComponent: 8, bytesPerRow: w * 4,
                                      space: PixelImage.space, bitmapInfo: PixelImage.info) else { return false }
            ctx.setFillColor(CGColor(colorSpace: PixelImage.space, components: [1, 1, 1, 1])!)
            ctx.fill(CGRect(x: 0, y: 0, width: w, height: h))
            ctx.interpolationQuality = .none
            ctx.draw(cg, in: CGRect(x: 0, y: 0, width: w, height: h))
            return true
        }
        if !ok { throw fail }
        for i in buf.indices { buf[i] |= 0xFF00_0000 }
        width = w; height = h; px = buf
    }

    func cgImage() -> CGImage? {
        let d = px.withUnsafeBytes { Data($0) }
        guard let p = CGDataProvider(data: d as CFData) else { return nil }
        return CGImage(width: width, height: height, bitsPerComponent: 8, bitsPerPixel: 32, bytesPerRow: width * 4,
                       space: Self.space, bitmapInfo: CGBitmapInfo(rawValue: Self.info), provider: p,
                       decode: nil, shouldInterpolate: false, intent: .defaultIntent)
    }
    var uiImage: UIImage { cgImage().map { UIImage(cgImage: $0) } ?? UIImage() }

    /// PNG only: any lossy format destroys the hidden bits.
    func png() throws -> [UInt8] {
        let out = NSMutableData()
        guard let cg = cgImage(), let dst = CGImageDestinationCreateWithData(out, UTType.png.identifier as CFString, 1, nil) else {
            throw StegoError("err_generic")
        }
        CGImageDestinationAddImage(dst, cg, nil)
        if !CGImageDestinationFinalize(dst) { throw StegoError("err_generic") }
        return Array(out as Data)
    }
}

/// Picks an image from Files (exact bytes) or from Photos.
struct ImagePickButtons: View {
    let title: String
    let onData: (Data) -> Void
    let onError: (String) -> Void
    @ViewState var item: PhotosPickerItem?
    var body: some View {
        FileButton(title: title, icon: "photo", types: [.image], onPick: { u in
            do { onData(try Data(contentsOf: u)) } catch { onError(errMsg(error)) }
        }, onError: onError)
        PhotosPicker(selection: $item, matching: .images, preferredItemEncoding: .current) {
            HStack { Image(systemName: "photo.on.rectangle"); Text(t("ios_photos")) }.frame(maxWidth: .infinity).padding(.vertical, 6)
        }
        .buttonStyle(.bordered)
        .onChange(of: item) { it in
            guard let it = it else { return }
            Task { @MainActor in
                if let d = try? await it.loadTransferable(type: Data.self) { onData(d) } else { onError(t("err_image_read_failed")) }
                item = nil
            }
        }
    }
}

struct ImagePreview: View {
    let image: PixelImage
    var body: some View {
        Image(uiImage: image.uiImage).resizable().scaledToFit().frame(maxWidth: .infinity, maxHeight: 220)
    }
}
