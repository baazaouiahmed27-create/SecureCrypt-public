import SwiftUI
import SecureCryptCore

struct CryptoView: View {
    @ObservedObject var ring: KeyRing
    @StateObject var job = TaskJob()
    @ViewState var sec = SecretState()
    @ViewState var mode = 0
    @ViewState var input = ""
    @ViewState var output = ""
    @ViewState var file: URL?
    @ViewState var fileInfo: EncInfo?
    @ViewState var randomName = false
    @ViewState var result: URL?
    @ViewState var hint: Scheme?

    var body: some View {
        Page(title: t("crypto_intro_title"), intro: t("crypto_intro_body")) {
            Card(title: t("crypto_section_input"), icon: "lock") {
                Chips(options: [t("crypto_mode_text"), t("crypto_mode_file")], selection: $mode)
                if mode == 0 {
                    Field(label: t("crypto_input_label"), text: $input, lines: 4)
                } else {
                    FileButton(title: file?.lastPathComponent ?? t("choose_file"), onPick: pick, onError: job.fail)
                    if let i = fileInfo { Note(t("crypto_file_encrypted_note", schemeLabel(i.scheme))) }
                    Toggle(t("crypto_random_name"), isOn: $randomName)
                }
            }
            Card(title: t("protection"), icon: "key") {
                SecretPicker(sec: $sec, ring: ring, encrypting: true, dual: true, allowLegacy: true, hint: hint)
            }
            HStack {
                BigButton(title: t("action_encrypt"), icon: "lock.fill") { encrypt() }
                BigButton(title: t("action_decrypt"), icon: "lock.open", prominent: false) { decrypt() }
            }.disabled(job.busy)
            StatusView(job: job)
            if job.busy && mode != 0 { BigButton(title: t("cancel"), prominent: false) { job.cancel() } }
            if mode == 1, let r = result { ShareButton(url: r) }
            if mode == 0 && !output.isEmpty {
                Card(title: t("result"), icon: "checkmark.shield") {
                    Text(output).font(.system(.footnote, design: .monospaced)).textSelection(.enabled).lineLimit(20)
                    BigButton(title: t("copy"), icon: "doc.on.doc", prominent: false) {
                        copyText(output, sensitive: AppCrypto.schemeOfText(output) == nil)
                    }
                }
            }
        }
        .onChange(of: input) { v in if mode == 0 { apply(AppCrypto.schemeOfText(v)) } }
        .onChange(of: mode) { m in job.clear(); apply(m == 0 ? AppCrypto.schemeOfText(input) : fileInfo?.scheme) }
    }

    private func apply(_ s: Scheme?) {
        if s != hint, let h = s { sec.applyHint(h, ring) }
        hint = s
    }
    private func pick(_ u: URL) {
        file = u; result = nil; job.clear()
        if let h = try? FileHandle(forReadingFrom: u) {
            fileInfo = try? AppCrypto.peek(FileSource(h))
            try? h.close()
        }
        apply(fileInfo?.scheme)
    }
    private func encrypt() {
        do {
            guard let secret = try sec.toEnc(ring, confirm: true) else { return }
            if mode == 0 {
                if input.isEmpty { job.fail(t("crypto_err_write_text")); return }
                let s = input
                job.run({ _ in try AppCrypto.encryptText(s, secret) }) { output = $0; return t("crypto_text_encrypted") }
            } else {
                guard let src = file else { job.fail(t("err_choose_file")); return }
                result = nil
                let ext = src.pathExtension.isEmpty ? "" : "." + src.pathExtension
                let name = randomName ? "\(AppCrypto.randomFileStem()).enc" : src.lastPathComponent + ".enc"
                job.run({ h in try AppCrypto.encryptFile(input: src, outDir: try Work.newDir(), outName: name, secret: secret, ext: ext, hooks: h) }) {
                    result = $0; return t("ios_save_share")
                }
            }
        } catch { job.fail(errMsg(error)) }
    }
    private func decrypt() {
        do {
            guard let secret = try sec.toDec(ring) else { return }
            if mode == 0 {
                let s = input
                if s.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { job.fail(t("crypto_err_paste_cipher")); return }
                job.run({ _ in try AppCrypto.decryptText(s, secret) }) { output = $0; return t("crypto_decrypted") }
            } else {
                guard let src = file else { job.fail(t("err_choose_file")); return }
                if fileInfo == nil { job.fail(t("crypto_err_not_encrypted")); return }
                result = nil
                var name = src.lastPathComponent
                if name.hasSuffix(".enc") { name.removeLast(4) }
                if let dot = name.lastIndex(of: ".") { name = String(name[..<dot]) }
                let base = String(Payload.safeName(name).prefix(50)) + "_decrypted"
                // The file appears only after every chunk (and signature) verified.
                job.run({ h in try AppCrypto.decryptFile(input: src, outDir: try Work.newDir(), baseName: base, secret: secret, hooks: h) }) {
                    result = $0; return t("crypto_decrypted")
                }
            }
        } catch { job.fail(errMsg(error)) }
    }
}
