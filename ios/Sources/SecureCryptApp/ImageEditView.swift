import SwiftUI
import SecureCryptCore

struct Adjust: Equatable { var brightness = 0.0, contrast = 1.0, saturation = 1.0; var gray = false }

extension PixelImage {
    private func remap(_ w: Int, _ h: Int, _ from: (Int, Int) -> (Int, Int)) -> PixelImage {
        var out = [UInt32](repeating: 0, count: w * h)
        for y in 0..<h { for x in 0..<w { let (sx, sy) = from(x, y); out[y * w + x] = px[sy * width + sx] } }
        return PixelImage(width: w, height: h, px: out)
    }
    func rotated() -> PixelImage { remap(height, width) { x, y in (y, height - 1 - x) } }
    func flipped() -> PixelImage { remap(width, height) { x, y in (width - 1 - x, y) } }
    func cropped(_ a: Int, _ b: Int) -> PixelImage {
        let target = Double(a) / Double(b)
        var w = width, h = height
        if Double(width) / Double(height) > target { w = max(1, Int(Double(height) * target)) } else { h = max(1, Int(Double(width) / target)) }
        let ox = (width - w) / 2, oy = (height - h) / 2
        return remap(w, h) { x, y in (x + ox, y + oy) }
    }
    func thumbnail(_ side: Int = 700) -> PixelImage {
        let k = max(1, max(width, height) / side)
        return remap(max(1, width / k), max(1, height / k)) { x, y in (x * k, y * k) }
    }
    /// Same colour matrix as Android ImageTools.matrix.
    func adjusted(_ a: Adjust) -> PixelImage {
        if a == Adjust() { return self }
        let s = a.gray ? 0 : a.saturation, c = a.contrast, off = (1 - c) * 128 + a.brightness
        let lr = 0.213, lg = 0.715, lb = 0.072
        let m: [Double] = [(lr + (1 - lr) * s) * c, lg * (1 - s) * c, lb * (1 - s) * c,
                           lr * (1 - s) * c, (lg + (1 - lg) * s) * c, lb * (1 - s) * c,
                           lr * (1 - s) * c, lg * (1 - s) * c, (lb + (1 - lb) * s) * c]
        func clamp(_ v: Double) -> UInt32 { UInt32(max(0, min(255, v.rounded()))) }
        var out = self
        for i in out.px.indices {
            let p = out.px[i]
            let r = Double((p >> 16) & 255), g = Double((p >> 8) & 255), b = Double(p & 255)
            let nr = clamp(m[0] * r + m[1] * g + m[2] * b + off)
            let ng = clamp(m[3] * r + m[4] * g + m[5] * b + off)
            let nb = clamp(m[6] * r + m[7] * g + m[8] * b + off)
            out.px[i] = 0xFF00_0000 | (nr << 16) | (ng << 8) | nb
        }
        return out
    }
}

struct ImageEditView: View {
    let onUse: (PixelImage) -> Void
    @StateObject var job = TaskJob()
    @ViewState var original: PixelImage?
    @ViewState var work: PixelImage?
    @ViewState var small: PixelImage?
    @ViewState var adj = Adjust()
    @ViewState var saved: URL?

    var body: some View {
        Page(title: t("image_intro_title"), intro: t("image_intro_body")) {
            ImagePickButtons(title: work == nil ? t("image_choose_to_edit") : t("change_image"), onData: { d in
                do { let i = try PixelImage(data: d, orient: true); original = i; set(i); adj = Adjust(); job.clear() }
                catch { job.fail(errMsg(error)) }
            }, onError: job.fail)
            if let w = work, let s = small {
                ImagePreview(image: s.adjusted(adj))
                Card(title: t("image_section_transform")) {
                    HStack {
                        Button(t("image_rotate")) { set(w.rotated()) }
                        Button(t("image_flip")) { set(w.flipped()) }
                        Button(t("image_reset")) { if let o = original { set(o) }; adj = Adjust() }
                    }.buttonStyle(.bordered)
                    Text(t("image_crop_center")).font(.caption)
                    HStack {
                        Button("1:1") { set(w.cropped(1, 1)) }
                        Button("4:3") { set(w.cropped(4, 3)) }
                        Button("16:9") { set(w.cropped(16, 9)) }
                    }.buttonStyle(.bordered)
                }
                Card(title: t("image_section_colors")) {
                    Text(t("image_brightness")); Slider(value: $adj.brightness, in: -100...100)
                    Text(t("image_contrast")); Slider(value: $adj.contrast, in: 0.5...1.5)
                    Text(t("image_saturation")); Slider(value: $adj.saturation, in: 0...2)
                    Toggle(t("image_grayscale"), isOn: $adj.gray)
                }
                HStack {
                    BigButton(title: t("image_save_png")) {
                        let a = adj
                        job.run({ _ in try Work.write(try w.adjusted(a).png(), name: "edited.png") }) { saved = $0; return t("ios_save_share") }
                    }
                    BigButton(title: t("image_to_hide"), prominent: false) { onUse(w.adjusted(adj)) }
                }
            }
            if let u = saved { ShareButton(url: u) }
            StatusView(job: job)
        }
        .onChange(of: adj) { _ in saved = nil }
    }
    private func set(_ i: PixelImage) { work = i; small = i.thumbnail(); saved = nil }
}
