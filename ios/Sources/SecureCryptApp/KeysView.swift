import SwiftUI
import UIKit
import SecureCryptCore

enum KeySheet: Identifiable {
    case new(KeyKind), importKey, export(KeyEntry), backup, restore
    var id: String {
        switch self {
        case .new(let k): return "new" + k.rawValue
        case .importKey: return "import"
        case .export(let e): return "export" + e.name
        case .backup: return "backup"
        case .restore: return "restore"
        }
    }
}

struct KeysView: View {
    @ObservedObject var ring: KeyRing
    @StateObject var job = TaskJob()
    @ViewState var sheet: KeySheet?
    @ViewState var toDelete: KeyEntry?
    @ViewState var shared: URL?

    var body: some View {
        Page(title: t("keys_intro_title"), intro: t("keys_intro_body")) {
            Card(title: t("keys_section_add"), icon: "plus") {
                HStack {
                    BigButton(title: t("keykind_pair_ui"), icon: "key") { sheet = .new(.pair) }
                    BigButton(title: t("keykind_symmetric_ui"), icon: "lock", prominent: false) { sheet = .new(.symmetric) }
                }
                BigButton(title: t("keys_import_key"), icon: "square.and.arrow.down", prominent: false) { sheet = .importKey }
            }
            Card(title: t("keys_section_backup"), icon: "shield") {
                Note(t("keys_backup_note"))
                HStack {
                    BigButton(title: t("keys_export_all"), prominent: false) { Auth.require(t("keys_auth_backup")) { sheet = .backup } }
                        .disabled(ring.entries.isEmpty)
                    BigButton(title: t("keys_restore"), prominent: false) { sheet = .restore }
                }
            }
            StatusView(job: job)
            if let u = shared { ShareButton(url: u) }
            if ring.entries.isEmpty { Note(t("keys_empty")) }
            ForEach(ring.entries) { k in keyCard(k) }
            Note(t("ios_vault"))
        }
        .sheet(item: $sheet) { s in
            KeyForm(sheet: s, ring: ring, job: job, save: save, onBackup: { shared = $0 })
                .environment(\.layoutDirection, L10n.lang == "ar" ? .rightToLeft : .leftToRight)
        }
        .alert(t("keys_delete_title", toDelete?.name ?? ""), isPresented: Binding(get: { toDelete != nil }, set: { if !$0 { toDelete = nil } })) {
            Button(t("delete"), role: .destructive) { if let k = toDelete { ring.remove(k.name); job.ok(t("keys_deleted")) } }
            Button(t("cancel"), role: .cancel) {}
        } message: { Text(t("keys_delete_body")) }
    }

    @ViewBuilder private func keyCard(_ k: KeyEntry) -> some View {
        Card(title: k.name, icon: "key") {
            Text(k.kind.label).font(.caption).foregroundColor(.accentColor)
            if let f = k.fingerprint { Note(t("keys_fingerprint", f)) }
            if k.kind != .symmetric, let pub = k.pub {
                Button(t("keys_copy_public")) { copyText(KeyCodec.publicText(pub), sensitive: false); job.ok(t("keys_public_copied")) }
                Button(t("keys_save_public")) { save("\(k.name).pub.txt", KeyCodec.fileText(label: "public key: \(k.name)", keyText: KeyCodec.publicText(pub))) }
            }
            if k.kind == .pair {
                Button(t("keys_rotate")) {
                    Auth.require(t("keys_auth_export_private")) {
                        do { try ring.rotatePair(k.name); job.ok(t("keys_rotated")) } catch { job.fail(errMsg(error)) }
                    }
                }
                Button(t("keys_export_private")) { Auth.require(t("keys_auth_export_private")) { sheet = .export(k) } }
            }
            if k.kind == .symmetric {
                Button(t("copy")) {
                    Auth.require(t("keys_auth_copy_secret")) {
                        do { copyText(KeyCodec.symText(try k.secret())); job.ok(t("keys_secret_copied")) } catch { job.fail(errMsg(error)) }
                    }
                }
                Button(t("keys_save_as_file")) {
                    Auth.require(t("keys_auth_save_secret")) {
                        do { save("\(k.name).key.txt", KeyCodec.fileText(label: "secret key: \(k.name)", keyText: KeyCodec.symText(try k.secret()))) }
                        catch { job.fail(errMsg(error)) }
                    }
                }
            }
            Button(t("delete"), role: .destructive) { toDelete = k }
        }
    }

    private func save(_ name: String, _ text: String) {
        do { shared = try Work.write(Array(text.utf8), name: name); job.ok(t("keys_choose_location")) } catch { job.fail(errMsg(error)) }
    }
}

private struct KeyForm: View {
    let sheet: KeySheet
    @ObservedObject var ring: KeyRing
    let job: TaskJob
    let save: (String, String) -> Void
    let onBackup: (URL) -> Void
    @Environment(\.dismiss) var dismiss
    @ViewState var name = ""
    @ViewState var text = ""
    @ViewState var pw = ""
    @ViewState var pw2 = ""
    @ViewState var err = ""
    @ViewState var file: URL?

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    content
                    if !err.isEmpty { Text(err).font(.caption).foregroundColor(.red) }
                }.padding(16)
            }
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button(t("cancel")) { dismiss() } } }
        }
    }

    @ViewBuilder private var content: some View {
        switch sheet {
        case .new(let kind):
            Text(t(kind == .pair ? "keys_new_pair" : "keys_new_secret")).font(.headline)
            Field(label: t("keys_name_label"), text: $name)
            BigButton(title: t("keys_create")) {
                attempt {
                    if kind == .pair { try ring.addPair(name, AppCrypto.newPrivateKey()) } else { try ring.addSymmetric(name, AppCrypto.newSymKey()) }
                    job.ok(t("keys_created")); dismiss()
                }
            }
        case .importKey:
            Field(label: t("keys_name_label"), text: $name)
            Field(label: t("keys_paste_key_here"), text: $text, lines: 2)
            FileButton(title: t("from_file")) { u in
                attempt {
                    text = String(decoding: try Work.read(u, max: 64 * 1024), as: UTF8.self)
                    if name.isEmpty {
                        var n = u.deletingPathExtension().lastPathComponent
                        for s in [".pub", ".key"] where n.hasSuffix(s) { n.removeLast(s.count) }
                        name = n
                    }
                }
            }
            Button(t("from_clipboard")) { text = UIPasteboard.general.string ?? "" }
            if text.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix(KeyCodec.privateLocked) {
                PwField(label: t("private_key_password"), text: $pw)
            }
            BigButton(title: t("keys_import_btn")) {
                attempt {
                    let p = try KeyCodec.decode(text)
                    let label = name.isEmpty ? t("keys_imported_default_name") : name
                    if p.type == KeyCodec.publicType { try ring.addContact(label, p.bytes) }
                    else if p.type == KeyCodec.symmetric { try ring.addSymmetric(label, p.bytes) }
                    else if case .privateKey(let priv) = try KeyCodec.toDecrypt(text, keyPassword: pw) { try ring.addPair(label, priv) }
                    job.ok(t("keys_imported")); dismiss()
                }
            }
        case .export(let k):
            Text(t("keys_export_private_title")).font(.headline)
            Note(t("keys_export_private_warning"), warn: true)
            PwField(label: t("keys_export_pw_label"), text: $pw)
            BigButton(title: t("copy"), prominent: false) {
                attempt { copyText(try KeyCodec.privateText(try k.secret(), password: try checkedPw())); job.ok(t("keys_private_copied")); dismiss() }
            }
            BigButton(title: t("keys_save_as_file")) {
                attempt {
                    let key = try KeyCodec.privateText(try k.secret(), password: try checkedPw())
                    save("\(k.name).private.txt", KeyCodec.fileText(label: "PRIVATE key: \(k.name)", keyText: key)); dismiss()
                }
            }
        case .backup:
            Text(t("keys_auth_backup")).font(.headline)
            Note(t("keys_backup_warning"), warn: true)
            PwField(label: t("keys_backup_pw"), text: $pw)
            PwField(label: t("confirm_password"), text: $pw2)
            StrengthMeter(pw: pw)
            BigButton(title: t("keys_export_btn")) {
                if pw.utf16.count < minPassword { err = t("secret_password_too_short", minPassword); return }
                if pw != pw2 { err = t("secret_passwords_mismatch"); return }
                let p = pw, items = ring.backupItems()
                job.run({ _ in try Work.write(try KeyBackup.pack(items, password: p), name: "securecrypt_keys_\(Int(Date().timeIntervalSince1970)).sckr") }) {
                    onBackup($0); return t("keys_backup_saved", items.count)
                }
                dismiss()
            }
        case .restore:
            Text(t("keys_restore_title")).font(.headline)
            Note(t("keys_restore_note"))
            FileButton(title: file?.lastPathComponent ?? t("choose_file")) { file = $0 }
            PwField(label: t("keys_backup_pw"), text: $pw)
            BigButton(title: t("keys_restore")) {
                guard let f = file else { err = t("err_choose_file"); return }
                let p = pw, r = ring
                job.run({ _ in try KeyBackup.unpack(try Work.read(f, max: 4 * 1024 * 1024), password: p) }) { items in
                    do {
                        let c = try r.importItems(items)
                        return t("keys_restored", c.added) + (c.skipped > 0 ? t("keys_restored_skipped", c.skipped) : "")
                    } catch { return errMsg(error) }
                }
                dismiss()
            }
        }
    }

    private func checkedPw() throws -> String? {
        if pw.isEmpty { return nil }
        if pw.utf16.count < minPassword { throw StegoError("key_export_password_too_short", [minPassword]) }
        return pw
    }
    private func attempt(_ f: () throws -> Void) { do { try f() } catch { err = errMsg(error) } }
}
