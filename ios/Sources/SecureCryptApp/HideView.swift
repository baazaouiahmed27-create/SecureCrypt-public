import SwiftUI
import SecureCryptCore

private let maxHideFile = 48 * 1024 * 1024

struct HideView: View {
    @ObservedObject var ring: KeyRing
    @Binding var cover: PixelImage?
    @StateObject var job = TaskJob()
    @ViewState var hideSec = SecretState(method: .noProtection)
    @ViewState var revealSec = SecretState()
    @ViewState var kind = 0
    @ViewState var act = 0
    @ViewState var what = 0
    @ViewState var depth = 0
    @ViewState var visible = ""
    @ViewState var secret = ""
    @ViewState var pasted = ""
    @ViewState var result = ""
    @ViewState var hideFile: URL?
    @ViewState var stego: URL?
    @ViewState var revealImg: PixelImage?
    @ViewState var found: [UInt8]?
    @ViewState var foundInfo: PayloadInfo?
    @ViewState var extracted: (url: URL, name: String, size: Int)?

    private var bpc: Int { depth + 1 }
    private func capacity(_ i: PixelImage) -> Int { PixelStego.capacity(pixels: i.px.count, bpc: bpc) }

    var body: some View {
        Page(title: t("hide_intro_title"), intro: t("hide_intro_body")) {
            Card(title: t("hide_section_what"), icon: "eye.slash") {
                Chips(options: [t("hide_kind_image"), t("hide_kind_text")], selection: $kind)
                Chips(options: [t("hide_act_hide"), t("hide_act_reveal")], selection: $act)
            }
            switch (kind, act) {
            case (1, 0): textHide
            case (1, _): textReveal
            case (_, 0): imageHide
            default: imageReveal
            }
        }
        .onChange(of: kind) { _ in job.clear(); result = "" }
        .onChange(of: act) { _ in job.clear(); result = "" }
        .onChange(of: depth) { _ in stego = nil }
        .onChange(of: what) { _ in stego = nil }
        .onChange(of: secret) { _ in stego = nil }
        .onChange(of: pasted) { v in
            result = ""
            if let s = (try? TextStego.inspect(v))?.scheme { revealSec.applyHint(s, ring) }
        }
    }

    // ---------- text in text ----------
    @ViewBuilder private var textHide: some View {
        Card(title: t("hide_section_text_in_word")) {
            Field(label: t("hide_visible_text"), text: $visible)
            Field(label: t("hide_secret_text_example"), text: $secret, lines: 2)
        }
        Card(title: t("hide_section_protect_optional"), icon: "key") {
            SecretPicker(sec: $hideSec, ring: ring, encrypting: true, allowNone: true)
        }
        BigButton(title: t("hide_btn_hide"), icon: "eye.slash") {
            if visible.isEmpty || secret.isEmpty { job.fail(t("hide_err_fill_both")); return }
            do {
                let enc = try hideSec.toEnc(ring, confirm: true); let v = visible, s = secret
                job.run({ _ in try TextStego.hide(v, s, enc) }) { result = $0; return t("hide_text_done", v) }
            } catch { job.fail(errMsg(error)) }
        }.disabled(job.busy)
        StatusView(job: job)
        if !result.isEmpty {
            Card(title: t("hide_result_looks_like")) {
                Text(result)
                BigButton(title: t("copy"), icon: "doc.on.doc", prominent: false) { copyText(result) }
                Note(t("hide_note_invisible_stripped"))
            }
        }
    }

    @ViewBuilder private var textReveal: some View {
        let info = try? TextStego.inspect(pasted)
        Card(title: t("hide_section_reveal_text")) {
            Field(label: t("hide_paste_text_here"), text: $pasted, lines: 2)
            if let s = info?.scheme { Note(t("hide_hidden_text_protected", schemeLabel(s))) }
        }
        if let s = info?.scheme {
            Card(title: t("protection"), icon: "key") { SecretPicker(sec: $revealSec, ring: ring, encrypting: false, hint: s) }
        }
        BigButton(title: t("hide_btn_reveal"), icon: "eye") {
            do {
                var dec: DecSecret? = nil
                if info?.scheme != nil { dec = try revealSec.toDec(ring) }
                let p = pasted
                job.run({ _ in try TextStego.reveal(p, dec) }) { result = $0; return t("hide_hidden_text_found") }
            } catch { job.fail(errMsg(error)) }
        }.disabled(job.busy)
        StatusView(job: job)
        resultCard
    }

    @ViewBuilder private var resultCard: some View {
        if !result.isEmpty {
            Card(title: t("hidden_text_title")) {
                Text(result).font(.title3).textSelection(.enabled)
                BigButton(title: t("copy"), icon: "doc.on.doc", prominent: false) { copyText(result) }
            }
        }
    }

    // ---------- hide in image ----------
    @ViewBuilder private var imageHide: some View {
        Card(title: t("hide_section_cover"), icon: "photo") {
            ImagePickButtons(title: cover == nil ? t("choose_image") : t("change_image"), onData: { d in
                do { cover = try PixelImage(data: d, orient: true); stego = nil; job.clear() } catch { job.fail(errMsg(error)) }
            }, onError: job.fail)
            if let c = cover { ImagePreview(image: c); Note(t("hide_dimensions", c.width, c.height)) }
            Text(t("hide_depth")).font(.subheadline)
            Chips(options: [t("hide_depth_1"), t("hide_depth_2"), t("hide_depth_3")], selection: $depth)
            if let c = cover { Note(t("hide_capacity", humanSize(capacity(c))) + t(bpc > 1 ? "hide_capacity_deeper" : "hide_capacity_stealthiest")) }
        }
        Card(title: t("hide_section_what_hide"), icon: "doc") {
            Chips(options: [t("kind_text_cap"), t("kind_file_cap")], selection: $what)
            if what == 0 {
                Field(label: t("hidden_text_title"), text: $secret, lines: 3)
            } else {
                FileButton(title: hideFile?.lastPathComponent ?? t("choose_file"), onPick: { hideFile = $0; stego = nil; job.clear() }, onError: job.fail)
                if let f = hideFile {
                    let size = Work.size(f), cap = cover.map(capacity)
                    let over = cap.map { size > $0 } ?? false
                    Note(t("hide_file_size", humanSize(size)) + (cap.map { t("hide_file_size_of", humanSize($0)) } ?? "")
                         + (over ? t("hide_file_too_big") : ""), warn: over)
                }
            }
        }
        Card(title: t("hide_section_protection"), icon: "key") {
            SecretPicker(sec: $hideSec, ring: ring, encrypting: true, allowNone: true)
            if hideSec.method == .noProtection { Note(t("hide_note_no_protection"), warn: true) }
        }
        BigButton(title: t("hide_btn_hide_in_image"), icon: "eye.slash") { hideInImage() }.disabled(job.busy)
        StatusView(job: job)
        if let s = stego {
            Card(title: t("result"), icon: "photo") {
                ShareButton(url: s)
                Note(t("hide_note_send_as_file"), warn: true)
            }
        }
    }

    private func hideInImage() {
        guard let c = cover else { job.fail(t("hide_err_choose_cover")); return }
        if what == 0 && secret.isEmpty { job.fail(t("hide_err_write_secret")); return }
        if what == 1 && hideFile == nil { job.fail(t("hide_err_choose_file_to_hide")); return }
        do {
            let enc = try hideSec.toEnc(ring, confirm: true)
            let s = secret, f = hideFile, w = what, d = bpc
            stego = nil
            job.run({ _ -> (URL, Int) in
                let payload: [UInt8]
                if w == 0 { payload = try Payload.packText(s, enc) }
                else { payload = try Payload.packFile(f!.lastPathComponent, try Work.read(f!, max: maxHideFile), enc) }
                var img = c
                if let e = enc { try PixelStego.embedKeyed(&img.px, payload, bpc: d, stegoKey: try AppCrypto.stegoKey(e)) }
                else { try PixelStego.embed(&img.px, payload, bpc: d) }
                let url = try Work.write(try img.png(), name: "hidden_\(Int(Date().timeIntervalSince1970)).png")
                return (url, payload.count)
            }) { r in
                stego = r.0
                return t("hide_done", humanSize(r.1)) + (enc != nil ? t("hide_done_distributed") : "") + t("hide_done_save_hint")
            }
        } catch { job.fail(errMsg(error)) }
    }

    // ---------- reveal from image ----------
    @ViewBuilder private var imageReveal: some View {
        Card(title: t("hide_section_reveal_image"), icon: "photo") {
            ImagePickButtons(title: t("choose_the_image"), onData: loadReveal, onError: job.fail)
            if let i = revealImg { ImagePreview(image: i) }
        }
        if let info = foundInfo {
            if let s = info.scheme {
                Card(title: t("protection"), icon: "key") { SecretPicker(sec: $revealSec, ring: ring, encrypting: false, hint: s) }
            }
            BigButton(title: info.kind == .file ? t("hide_btn_extract_file") : t("hide_btn_reveal_text"), icon: "eye") {
                guard let bytes = found else { return }
                do {
                    var dec: DecSecret? = nil
                    if info.scheme != nil { dec = try revealSec.toDec(ring) }
                    job.run({ _ in try openPayload(bytes, info, dec) }, show)
                } catch { job.fail(errMsg(error)) }
            }.disabled(job.busy)
        } else if let img = revealImg {
            Card(title: t("hide_section_keyed_data"), icon: "key") {
                Note(t("hide_note_keyed_data"))
                SecretPicker(sec: $revealSec, ring: ring, encrypting: false)
            }
            BigButton(title: t("hide_btn_search_reveal"), icon: "magnifyingglass") {
                do {
                    guard let dec = try revealSec.toDec(ring) else { throw StegoError("hide_choose_protection") }
                    job.run({ _ -> Opened in
                        let bytes = try PixelStego.extractKeyed(img.px, stegoKey: try AppCrypto.stegoKey(dec))
                        return try openPayload(bytes, try Payload.inspect(bytes), dec)
                    }, show)
                } catch { job.fail(errMsg(error)) }
            }.disabled(job.busy)
        }
        StatusView(job: job)
        resultCard
        if let f = extracted {
            Card(title: t("hide_section_extracted_file"), icon: "doc") {
                Text(f.name).font(.headline)
                Note(humanSize(f.size))
                ShareButton(url: f.url)
            }
        }
    }

    private enum Opened { case text(String), file(URL, String, Int) }
    private func openPayload(_ bytes: [UInt8], _ info: PayloadInfo, _ dec: DecSecret?) throws -> Opened {
        if info.kind == .text { return .text(try Payload.unpackText(bytes, dec)) }
        let f = try Payload.unpackFile(bytes, dec)
        return .file(try Work.write(f.data, name: f.name), f.name, f.data.count)
    }
    private func show(_ o: Opened) -> String {
        switch o {
        case .text(let s): result = s; extracted = nil; return t("hide_text_revealed")
        case .file(let u, let n, let size): result = ""; extracted = (u, n, size); return t("hide_file_extracted", n, humanSize(size))
        }
    }
    private func loadReveal(_ d: Data) {
        do {
            let img = try PixelImage(data: d, orient: false)
            revealImg = img; found = nil; foundInfo = nil; extracted = nil; result = ""
            job.run({ _ -> ([UInt8], PayloadInfo) in
                let b = try PixelStego.extract(img.px)
                return (b, try Payload.inspect(b))
            }) { r in
                found = r.0; foundInfo = r.1
                if let s = r.1.scheme { revealSec.applyHint(s, ring) }
                let what = t(r.1.kind == .file ? "kind_file" : "kind_text")
                return r.1.scheme.map { t("hide_found_protected", what, schemeLabel($0)) } ?? t("hide_found_plain", what)
            }
        } catch { job.fail(errMsg(error)) }
    }
}
