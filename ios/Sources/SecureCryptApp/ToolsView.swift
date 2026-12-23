import SwiftUI
import SecureCryptCore

struct ToolsView: View {
    @StateObject var hashJob = TaskJob()
    @StateObject var genJob = TaskJob()
    @StateObject var scanJob = TaskJob()
    @ViewState var algo = 0
    @ViewState var hashFile: URL?
    @ViewState var hash = ""
    @ViewState var expected = ""
    @ViewState var generated = ""
    @ViewState var length = 20.0
    @ViewState var lower = true
    @ViewState var upper = true
    @ViewState var digits = true
    @ViewState var symbols = true
    @AppStorage("app_lock") var appLock = false
    @AppStorage("block_shots") var blockShots = true
    @AppStorage("app_language") var language = ""

    var body: some View {
        Page(title: t("tab_tools"), intro: t("tools_intro_body")) {
            Card(title: t("tools_section_hash"), icon: "shield") {
                Chips(options: Hashing.algos, selection: $algo)
                FileButton(title: hashFile?.lastPathComponent ?? t("choose_file"), onPick: { hashFile = $0; hash = ""; hashJob.clear() }, onError: hashJob.fail)
                BigButton(title: t("tools_compute_hash")) {
                    guard let f = hashFile else { hashJob.fail(t("err_choose_file")); return }
                    let a = Hashing.algos[algo]
                    hashJob.run({ _ in try Hashing.hex(file: f, algo: a) }) { hash = $0; return t("tools_computed") }
                }
                StatusView(job: hashJob)
                if !hash.isEmpty {
                    Text(hash).font(.system(.footnote, design: .monospaced)).textSelection(.enabled)
                    BigButton(title: t("tools_copy_hash"), prominent: false) { copyText(hash, sensitive: false) }
                    Field(label: t("tools_compare_hash"), text: $expected)
                    if !expected.isEmpty {
                        let ok = Hashing.same(expected, hash)
                        Text(t(ok ? "tools_hash_match" : "tools_hash_mismatch")).foregroundColor(ok ? .green : .red)
                    }
                }
            }
            Card(title: t("tools_section_pwgen"), icon: "key") {
                Text(t("tools_length", Int(length)))
                Slider(value: $length, in: 8...64, step: 1)
                Toggle(t("tools_lower"), isOn: $lower)
                Toggle(t("tools_upper"), isOn: $upper)
                Toggle(t("tools_digits"), isOn: $digits)
                Toggle(t("tools_symbols"), isOn: $symbols)
                BigButton(title: t("tools_generate")) {
                    do { generated = try PasswordTools.generate(length: Int(length), lower: lower, upper: upper, digits: digits, symbols: symbols); genJob.clear() }
                    catch { genJob.fail(errMsg(error)) }
                }
                StatusView(job: genJob)
                if !generated.isEmpty {
                    Text(generated).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                    StrengthMeter(pw: generated)
                    BigButton(title: t("copy"), prominent: false) { copyText(generated) }
                }
            }
            Card(title: t("tools_section_scan"), icon: "photo") {
                Note(t("tools_scan_note"))
                ImagePickButtons(title: t("choose_image"), onData: scan, onError: scanJob.fail)
                StatusView(job: scanJob)
            }
            Card(title: t("tools_section_privacy"), icon: "shield") {
                Toggle(t("tools_block_shots"), isOn: $blockShots)
                Toggle(t("tools_app_lock"), isOn: Binding(get: { appLock }, set: { want in
                    if want && !Auth.available { genJob.fail(t("applock_need_device_lock")); return }
                    Auth.require(t(want ? "applock_confirm_enable" : "applock_confirm_disable")) { appLock = want }
                }))
                Note(t("tools_note_export_auth"))
                Note(t("tools_note_clipboard"))
            }
            Card(title: t("tools_section_language"), icon: "globe") {
                Picker("", selection: $language) {
                    Text(t("tools_language_system")).tag("")
                    ForEach(L10n.supported, id: \.tag) { Text($0.name).tag($0.tag) }
                }.pickerStyle(.menu)
            }
        }
    }

    private func scan(_ d: Data) {
        scanJob.run({ _ -> String in
            let img = try PixelImage(data: d, orient: false)
            let caps = (1...3).map { "×\($0) = \(humanSize(PixelStego.capacity(pixels: img.px.count, bpc: $0)))" }.joined(separator: t("list_sep"))
            let head = t("tools_scan_head", img.width, img.height, caps) + "\n"
            do {
                let info = try Payload.inspect(try PixelStego.extract(img.px))
                let what = t(info.kind == .file ? "kind_file" : "kind_text")
                return head + (info.scheme.map { t("tools_scan_found_protected", what, schemeLabel($0)) } ?? t("tools_scan_found_plain", what))
            } catch is StegoError {
                return head + t("tools_scan_none")
            }
        }) { $0 }
    }
}
