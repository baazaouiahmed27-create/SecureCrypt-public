import SwiftUI
import UIKit
import UniformTypeIdentifiers
import SecureCryptCore

/// Scratch directory for imported copies and results; wiped on launch and on lock.
enum Work {
    static var root: URL { FileManager.default.temporaryDirectory.appendingPathComponent("sc-work", isDirectory: true) }
    static func newDir() throws -> URL {
        let d = root.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }
    static func wipe() { try? FileManager.default.removeItem(at: root) }
    static func write(_ bytes: [UInt8], name: String) throws -> URL {
        let u = try newDir().appendingPathComponent(Payload.safeName(name))
        try Data(bytes).write(to: u, options: [.atomic, .completeFileProtection])
        return u
    }
    static func importCopy(_ src: URL) throws -> URL {
        let scoped = src.startAccessingSecurityScopedResource()
        defer { if scoped { src.stopAccessingSecurityScopedResource() } }
        let dst = try newDir().appendingPathComponent(src.lastPathComponent)
        try FileManager.default.copyItem(at: src, to: dst)
        return dst
    }
    static func size(_ u: URL) -> Int { (try? u.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0 }
    static func read(_ u: URL, max: Int) throws -> [UInt8] {
        if size(u) > max { throw StegoError("err_file_too_big", [max]) }
        return Array(try Data(contentsOf: u))
    }
}

/// Secrets: local-only (no Universal Clipboard) and expire after 30 s.
func copyText(_ s: String, sensitive: Bool = true) {
    if sensitive {
        UIPasteboard.general.setItems([[UTType.plainText.identifier: s]],
            options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(30)])
    } else {
        UIPasteboard.general.string = s
    }
}

final class CancelFlag { var on = false }

/// Background task with a status line: "✓ …" or "✗ …".
final class TaskJob: ObservableObject {
    @Published var busy = false
    @Published var status = ""
    private var flag = CancelFlag()
    var hooks: Hooks { let f = flag; return Hooks(isCancelled: { f.on }) }
    func cancel() { flag.on = true }
    func clear() { status = "" }
    func fail(_ m: String) { status = "✗ " + m }
    func ok(_ m: String) { status = "✓ " + m }
    func run<T>(_ work: @escaping (Hooks) throws -> T, _ done: @escaping (T) -> String) {
        flag = CancelFlag(); busy = true; status = "⏳ " + t("job_processing")
        let h = hooks
        DispatchQueue.global(qos: .userInitiated).async {
            let r = Result { try work(h) }
            DispatchQueue.main.async {
                self.busy = false
                switch r {
                case .success(let v): self.ok(done(v))
                case .failure(let e): self.fail(errMsg(e))
                }
            }
        }
    }
}

struct Card<Content: View>: View {
    let title: String; var icon: String? = nil
    @ViewBuilder var content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack { if let i = icon { Image(systemName: i).foregroundColor(.accentColor) }; Text(title).font(.headline) }
            content
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 16))
    }
}

struct Page<Content: View>: View {
    let title: String; var intro: String = ""
    @ViewBuilder var content: Content
    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    if !intro.isEmpty { Text(intro).font(.subheadline).foregroundColor(.secondary) }
                    content
                }.padding(16)
            }
            .background(Color(.systemGroupedBackground))
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .scrollDismissesKeyboard(.interactively)
        }
    }
}

struct StatusView: View {
    @ObservedObject var job: TaskJob
    var body: some View {
        if job.busy { ProgressView().frame(maxWidth: .infinity) }
        if !job.status.isEmpty {
            Text(job.status).font(.subheadline)
                .frame(maxWidth: .infinity, alignment: .leading).padding(12)
                .background((job.status.hasPrefix("✗") ? Color.red : Color.green).opacity(0.14), in: RoundedRectangle(cornerRadius: 12))
        }
    }
}

struct Note: View {
    let text: String; var warn = false
    init(_ t: String, warn: Bool = false) { text = t; self.warn = warn }
    var body: some View { Text(text).font(.caption).foregroundColor(warn ? .orange : .secondary) }
}

struct BigButton: View {
    let title: String; var icon: String? = nil; var prominent = true
    let action: () -> Void
    var body: some View {
        if prominent { button.buttonStyle(.borderedProminent) } else { button.buttonStyle(.bordered) }
    }
    private var button: some View {
        Button(action: action) {
            HStack { if let i = icon { Image(systemName: i) }; Text(title) }.frame(maxWidth: .infinity).padding(.vertical, 6)
        }
    }
}

struct Chips: View {
    let options: [String]; @Binding var selection: Int
    var body: some View {
        if options.count <= 3 {
            Picker("", selection: $selection) { ForEach(options.indices, id: \.self) { Text(options[$0]).tag($0) } }
                .pickerStyle(.segmented)
        } else {
            Picker("", selection: $selection) { ForEach(options.indices, id: \.self) { Text(options[$0]).tag($0) } }
                .pickerStyle(.menu)
        }
    }
}

struct Field: View {
    let label: String; @Binding var text: String; var lines = 1
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label).font(.caption).foregroundColor(.secondary)
            TextField("", text: $text, axis: lines > 1 ? .vertical : .horizontal)
                .lineLimit(lines > 1 ? lines...max(lines, 8) : 1...1)
                .textFieldStyle(.roundedBorder)
                .autocorrectionDisabled().textInputAutocapitalization(.never)
        }
    }
}

struct PwField: View {
    let label: String; @Binding var text: String; var show = false
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label).font(.caption).foregroundColor(.secondary)
            Group { if show { TextField("", text: $text) } else { SecureField("", text: $text) } }
                .textFieldStyle(.roundedBorder).autocorrectionDisabled().textInputAutocapitalization(.never)
        }
    }
}

struct StrengthMeter: View {
    let pw: String
    var body: some View {
        if !pw.isEmpty {
            let s = PasswordTools.strength(pw)
            let c: Color = s.level <= 1 ? .red : s.level == 2 ? .orange : .green
            VStack(alignment: .leading, spacing: 4) {
                ProgressView(value: Double(s.level + 1) / 5).tint(c)
                Text(t("comp_strength", t("strength_\(s.level)"), s.bits)).font(.caption).foregroundColor(c)
            }
        }
    }
}

/// Each button owns its importer so several pickers can coexist on one screen. Delivers a private copy.
struct FileButton: View {
    let title: String; var icon = "doc"; var types: [UTType] = [.item]
    let onPick: (URL) -> Void
    var onError: (String) -> Void = { _ in }
    @ViewState var open = false
    var body: some View {
        BigButton(title: title, icon: icon, prominent: false) { open = true }
            .fileImporter(isPresented: $open, allowedContentTypes: types) { r in
                do { onPick(try Work.importCopy(try r.get())) } catch { onError(errMsg(error)) }
            }
    }
}

struct ShareButton: View {
    let url: URL
    var body: some View {
        ShareLink(item: url) {
            HStack { Image(systemName: "square.and.arrow.up"); Text(t("ios_save_share")) }.frame(maxWidth: .infinity).padding(.vertical, 6)
        }.buttonStyle(.borderedProminent)
    }
}

/// The iOS 27 SDK declares `State` as a macro whose plugin ships only with Xcode, so it fails under
/// xtool on Linux. No macro is named `ViewState`, so this always resolves to the property wrapper.
typealias ViewState = SwiftUI.State
