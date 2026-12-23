import Foundation
import SecureCryptCore

enum L10n {
    static let supported: [(tag: String, name: String)] = [("ar", "العربية"), ("en", "English"), ("fr", "Français"), ("es", "Español"),
        ("de", "Deutsch"), ("tr", "Türkçe"), ("ru", "Русский"), ("pt-BR", "Português (Brasil)"), ("id", "Bahasa Indonesia"), ("hi", "हिन्दी")]

    static var chosen: String { UserDefaults.standard.string(forKey: "app_language") ?? "" }
    static var lang: String {
        if !chosen.isEmpty { return chosen }
        let p = Locale.preferredLanguages.first ?? "en"
        if p.hasPrefix("pt") { return "pt-BR" }
        if p.hasPrefix("in") { return "id" }
        return supported.first { p.hasPrefix($0.tag) }?.tag ?? "en"
    }

    private static func bundle(_ l: String) -> Bundle? {
        // SwiftPM may lowercase the directory name (pt-br.lproj)
        let path = Bundle.module.path(forResource: l, ofType: "lproj") ?? Bundle.module.path(forResource: l.lowercased(), ofType: "lproj")
        return path.flatMap(Bundle.init(path:))
    }
    static func template(_ key: String) -> String {
        for l in [lang, "en"] {
            guard let b = bundle(l) else { continue }
            for table in ["Localizable", "Errors"] {
                let v = b.localizedString(forKey: key, value: "\u{1}", table: table)
                if v != "\u{1}" { return v }
            }
        }
        // iOS-only strings
        if let row = extra[key] { return row[lang] ?? row["en"]! }
        return key
    }

    private static let extra: [String: [String: String]] = [
        "ios_save_share": ["ar": "حفظ / مشاركة", "en": "Save / Share", "fr": "Enregistrer / Partager"],
        "ios_photos": ["ar": "من الصور", "en": "From Photos", "fr": "Depuis Photos"],
        "ios_vault": ["ar": "المفاتيح محفوظة في Keychain على هذا الجهاز فقط. لنقلها استخدم «تصدير الكل».", "en": "Keys are stored in this device's Keychain only. Use “Export all” to move them.", "fr": "Les clés restent dans le trousseau de cet appareil. Utilisez « Tout exporter » pour les déplacer."],
    ]
}

func t(_ key: String, _ args: CVarArg...) -> String {
    let s = L10n.template(key)
    return args.isEmpty ? s : String(format: s, locale: Locale(identifier: "en_US_POSIX"), arguments: args)
}

func schemeLabel(_ s: Scheme) -> String {
    switch s {
    case .password: return t("scheme_password")
    case .symmetric: return t("scheme_symmetric")
    case .publicKey: return t("scheme_public_key")
    }
}

/// Messages never reveal WHY a decryption failed.
func errMsg(_ e: Error) -> String {
    if let s = e as? StegoError {
        if s.code == "err_file_too_big", let m = s.args.first { return t(s.code, humanSize(m)) }
        if s.args.count == 2 { return t(s.code, String(s.args[0]), String(s.args[1])) }
        if let a = s.args.first { return t(s.code, a) }
        return t(s.code)
    }
    if let k = e as? KeyError {
        return k.code.hasSuffix("too_short") && k.code.contains("password") ? t(k.code, 10) : t(k.code)
    }
    if let r = e as? KeyRotationError { return t(r.rawValue) }
    if let c = e as? AppCryptoError {
        switch c {
        case .notEncrypted: return t("enc_not_app_format")
        case .corrupt: return t("enc_corrupt")
        case .badSecretOrCorrupt: return t("err_bad_secret_or_corrupt")
        case .wrongSecretType(let s): return t("wrong_secret_type", schemeLabel(s))
        case .keyInvalidLength: return t("key_invalid_length")
        case .keyExchangeFailed: return t("key_exchange_failed")
        case .tooManyChunks: return t("enc_too_many_chunks")
        case .cancelled: return t("job_cancelled")
        case .io: return t("err_file_not_found")
        case .generic: return t("err_generic")
        }
    }
    if e is CocoaError { return t("err_file_not_found") }
    return t("err_unknown")
}

func humanSize(_ n: Int) -> String {
    if n < 1024 { return t("unit_byte", n) }
    if n < 1024 * 1024 { return t("unit_kb", Double(n) / 1024) }
    return t("unit_mb", Double(n) / 1024 / 1024)
}
