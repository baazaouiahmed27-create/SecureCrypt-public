import SwiftUI
import UIKit
import SecureCryptCore

enum Protect: Int, CaseIterable {
    case noProtection, password, saved, pasted
    var label: String { t(["method_none", "method_password", "method_saved", "method_pasted"][rawValue]) }
}

let minPassword = 10

struct SecretState {
    var method: Protect = .password
    var pw = "", pw2 = "", keyName = "", pasted = "", keyPw = ""
    var show = false, legacy = false

    func toEnc(_ ring: KeyRing, confirm: Bool) throws -> EncSecret? {
        switch method {
        case .noProtection: return nil
        case .password:
            if pw.utf16.count < minPassword { throw StegoError("secret_password_too_short", [minPassword]) }
            if confirm && pw != pw2 { throw StegoError("secret_passwords_mismatch") }
            return .password(pw, legacy: legacy)
        case .saved:
            guard let e = ring.get(keyName) else { throw StegoError("secret_choose_saved_key") }
            if e.kind == .symmetric { return .symKey(try e.secret()) }
            guard let p = e.pub else { throw StegoError("secret_choose_saved_key") }
            return .publicKey(p)
        case .pasted: return try KeyCodec.toEncrypt(pasted)
        }
    }
    func toDec(_ ring: KeyRing) throws -> DecSecret? {
        switch method {
        case .noProtection: return nil
        case .password:
            if pw.isEmpty { throw StegoError("secret_enter_password") }
            return .password(pw)
        case .saved:
            guard let e = ring.get(keyName) else { throw StegoError("secret_choose_saved_key") }
            switch e.kind {
            case .symmetric: return .symKey(try e.secret())
            case .pair: return .privateKey(try e.secret())
            case .contact: throw StegoError("secret_contact_cannot_decrypt")
            }
        case .pasted: return try KeyCodec.toDecrypt(pasted, keyPassword: keyPw)
        }
    }
    mutating func applyHint(_ s: Scheme, _ ring: KeyRing) {
        if s == .password { method = .password; return }
        let want: KeyKind = s == .symmetric ? .symmetric : .pair
        if let k = ring.entries.first(where: { $0.kind == want }) { method = .saved; keyName = k.name } else { method = .pasted }
    }
}

struct SecretPicker: View {
    @Binding var sec: SecretState
    @ObservedObject var ring: KeyRing
    let encrypting: Bool
    var allowNone = false, dual = false, allowLegacy = false
    var hint: Scheme? = nil

    var body: some View {
        let methods = Protect.allCases.filter { allowNone || $0 != .noProtection }
        Picker("", selection: $sec.method) { ForEach(methods, id: \.self) { Text($0.label).tag($0) } }.pickerStyle(.menu)
        if let h = hint { Note(t("secret_detected", schemeLabel(h))) }
        switch sec.method {
        case .noProtection: Note(t("secret_none_warning"), warn: true)
        case .password:
            PwField(label: t("password"), text: $sec.pw, show: sec.show)
            if encrypting {
                StrengthMeter(pw: sec.pw)
                PwField(label: dual ? t("secret_confirm_encrypt_only") : t("confirm_password"), text: $sec.pw2, show: sec.show)
            }
            Toggle(t("show"), isOn: $sec.show)
            HStack {
                if encrypting { Button(t("tools_generate")) { sec.pw = AppCrypto.generatePassword(); sec.pw2 = sec.pw; sec.show = true } }
                Spacer()
                Button(t("copy")) { copyText(sec.pw) }
            }
            if encrypting { Note(t("secret_min_chars", minPassword)) }
            if encrypting && allowLegacy {
                Toggle(t("secret_legacy_compat"), isOn: $sec.legacy)
                if sec.legacy { Note(t("secret_legacy_warning"), warn: true) }
            }
        case .saved:
            let keys = ring.entries.filter { encrypting || $0.kind != .contact }
            if keys.isEmpty { Note(t("secret_no_saved_keys")) }
            ForEach(keys) { k in
                Button { sec.keyName = k.name } label: {
                    HStack { Image(systemName: sec.keyName == k.name ? "largecircle.fill.circle" : "circle"); Text("\(k.name) · \(k.kind.label)") }
                }
            }
            if encrypting, let k = keys.first(where: { $0.name == sec.keyName }) {
                Note(t(k.kind == .pair ? "secret_will_pair" : k.kind == .contact ? "secret_will_contact" : "secret_will_symmetric"))
            }
        case .pasted:
            Field(label: t(dual ? "secret_paste_dual" : encrypting ? "secret_paste_enc" : "secret_paste_dec"), text: $sec.pasted, lines: 2)
            FileButton(title: t("from_file")) { u in
                if let b = try? Work.read(u, max: 64 * 1024) { sec.pasted = String(decoding: b, as: UTF8.self) }
            }
            Button(t("secret_paste_clipboard")) { sec.pasted = UIPasteboard.general.string ?? "" }
            if (!encrypting || dual) && sec.pasted.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix(KeyCodec.privateLocked) {
                PwField(label: t("private_key_password"), text: $sec.keyPw)
            }
        }
    }
}
