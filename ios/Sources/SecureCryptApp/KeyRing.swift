import Foundation
import Security
import LocalAuthentication
import SwiftUI
import SecureCryptCore

enum KeyKind: String {
    case pair = "PAIR", symmetric = "SYMMETRIC", contact = "CONTACT"
    var label: String {
        switch self {
        case .pair: return t("keykind_pair")
        case .symmetric: return t("keykind_symmetric")
        case .contact: return t("keykind_contact")
        }
    }
}

struct KeyEntry: Identifiable {
    let name: String; let kind: KeyKind; let pub: [UInt8]?; let secretBytes: [UInt8]?
    var id: String { name }
    var fingerprint: String? { pub.map(KeyCodec.fingerprint) }
    func secret() throws -> [UInt8] { if let s = secretBytes { return s }; throw StegoError("keyentry_no_secret") }
}

/// The whole ring is ONE Keychain item (this device only), so every change is atomic.
final class KeyRing: ObservableObject, KeyStorage {
    @Published private(set) var entries: [KeyEntry] = []
    private var records: [String: String]?     // nil = Keychain unreadable: never overwrite it
    private let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: "SecureCrypt.keyring", kSecAttrAccount as String: "ring-v1"]

    init() { reload() }

    func reload() {
        var q = query; q[kSecReturnData as String] = true; q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let s = SecItemCopyMatching(q as CFDictionary, &out)
        if s == errSecSuccess, let d = out as? Data { records = try? JSONDecoder().decode([String: String].self, from: d) }
        else if s == errSecItemNotFound { records = [:] }
        else { records = nil }
        refresh()
    }
    private func refresh() {
        entries = (records ?? [:]).compactMap { parse($0.key, $0.value) }.sorted { $0.name.lowercased() < $1.name.lowercased() }
    }
    private func parse(_ name: String, _ v: String) -> KeyEntry? {
        let p = v.split(separator: "|", omittingEmptySubsequences: false).map(String.init)
        guard p.count == 3, let kind = KeyKind(rawValue: p[0]) else { return nil }
        func un(_ s: String) -> [UInt8]? { s.isEmpty ? nil : Data(base64Encoded: s).map { Array($0) } }
        return KeyEntry(name: name, kind: kind, pub: un(p[1]), secretBytes: un(p[2]))
    }
    private func record(_ kind: KeyKind, _ pub: [UInt8]?, _ secret: [UInt8]?) -> String {
        func b(_ x: [UInt8]?) -> String { x.map { Data($0).base64EncodedString() } ?? "" }
        return "\(kind.rawValue)|\(b(pub))|\(b(secret))"
    }

    func read(_ name: String) -> String? { records?[name] }
    func commit(puts: [String: String], removes: Set<String>) -> Bool {
        guard var next = records else { return false }
        for r in removes { next[r] = nil }
        for (k, v) in puts { next[k] = v }
        guard let data = try? JSONEncoder().encode(next) else { return false }
        var s = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if s == errSecItemNotFound {
            var add = query
            add[kSecValueData as String] = data
            add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            s = SecItemAdd(add as CFDictionary, nil)
        }
        if s != errSecSuccess { return false }
        records = next; refresh()
        return true
    }

    func get(_ name: String) -> KeyEntry? { records?[name].flatMap { parse(name, $0) } }

    private func put(_ name: String, _ value: String) throws {
        var base = String(name.trimmingCharacters(in: .whitespacesAndNewlines).prefix(40))
        if base.isEmpty { base = t("default_key_name") }
        var n = base; var i = 2
        while records?[n] != nil { n = "\(base) (\(i))"; i += 1 }
        if !commit(puts: [n: value], removes: []) { throw StegoError("vault_access_failed") }
    }
    func addPair(_ name: String, _ priv: [UInt8]) throws { try put(name, record(.pair, try AppCrypto.publicOf(priv), priv)) }
    func addSymmetric(_ name: String, _ key: [UInt8]) throws { try put(name, record(.symmetric, nil, key)) }
    func addContact(_ name: String, _ pub: [UInt8]) throws { try put(name, record(.contact, pub, nil)) }
    func remove(_ name: String) { _ = commit(puts: [:], removes: [name]) }

    func rotatePair(_ name: String) throws {
        guard let e = get(name), e.kind == .pair else { throw StegoError("keys_rotate_only_pair") }
        let priv = AppCrypto.newPrivateKey()
        _ = try KeyRotation.rotate(self, name: name, newRecord: record(.pair, try AppCrypto.publicOf(priv), priv))
    }

    func backupItems() -> [KeyBackup.Item] {
        entries.map { KeyBackup.Item(name: $0.name, kind: $0.kind.rawValue, pub: $0.pub, secret: $0.kind == .contact ? nil : $0.secretBytes) }
    }
    /// Keys already present (same public key / same secret) are skipped.
    func importItems(_ items: [KeyBackup.Item]) throws -> (added: Int, skipped: Int) {
        var pubs = Set(entries.compactMap { $0.fingerprint })
        var syms = Set(entries.filter { $0.kind == .symmetric }.compactMap { $0.secretBytes })
        var added = 0, skipped = 0
        for i in items {
            switch KeyKind(rawValue: i.kind) {
            case .pair?:
                let fp = KeyCodec.fingerprint(try AppCrypto.publicOf(i.secret!))
                if pubs.contains(fp) { skipped += 1 } else { try addPair(i.name, i.secret!); pubs.insert(fp); added += 1 }
            case .contact?:
                let fp = KeyCodec.fingerprint(i.pub!)
                if pubs.contains(fp) { skipped += 1 } else { try addContact(i.name, i.pub!); pubs.insert(fp); added += 1 }
            case .symmetric?:
                if syms.contains(i.secret!) { skipped += 1 } else { try addSymmetric(i.name, i.secret!); syms.insert(i.secret!); added += 1 }
            case nil: break
            }
        }
        return (added, skipped)
    }
}

enum Auth {
    static var available: Bool { LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) }
    static func ask(_ reason: String, _ done: @escaping (Bool) -> Void) {
        LAContext().evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, _ in
            DispatchQueue.main.async { done(ok) }
        }
    }
    /// With no device passcode there is nothing to verify against (same as Android).
    static func require(_ reason: String, _ onOk: @escaping () -> Void) {
        if !available { onOk(); return }
        ask(reason) { if $0 { onOk() } }
    }
}
