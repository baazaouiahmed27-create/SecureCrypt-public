import Foundation

/// Transactional file workflow: output goes to an exclusively created temp file in the destination directory, is fsynced,
/// then published WITHOUT ever replacing an existing file. Plaintext is never visible under its final name unless fully verified.
public enum Scf5Files {
    /// Extension from authenticated but sender-chosen metadata is never trusted as a path.
    public static func safeExtension(_ ext: String) -> String {
        let u = Array(ext.utf8)
        guard (1...16).contains(u.count), u.allSatisfy({ ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 90) || ($0 >= 97 && $0 <= 122) }) else { return "" }
        return ext
    }

    static let tmpPrefix = ".scf5.", tmpSuffix = ".scf5tmp"
    private static let lock = NSLock()
    nonisolated(unsafe) private static var active = Set<String>()

    /// Exclusive temp file (mkstemp: O_EXCL, mode 0600). Returns its URL and an open handle.
    public static func createTemp(dir: URL, name: String) throws -> (URL, FileHandle) {
        let safe = String(name.prefix(48)).replacingOccurrences(of: "/", with: "_")
        var tpl = Array((dir.path + "/" + tmpPrefix + safe + ".XXXXXX" + tmpSuffix).utf8CString)
        let fd = mkstemps(&tpl, Int32(tmpSuffix.utf8.count))
        if fd < 0 { throw Scf5Error.io }
        let path = String(cString: tpl)
        lock.lock(); active.insert(path); lock.unlock()
        return (URL(fileURLWithPath: path), FileHandle(fileDescriptor: fd, closeOnDealloc: true))
    }
    public static func release(_ tmp: URL?) {
        guard let t = tmp else { return }
        lock.lock(); active.remove(t.path); lock.unlock()
        unlink(t.path)
    }

    /// Hard link (atomic, fails if dest exists), otherwise a rename guarded by an existence check. Never replaces.
    public static func commitNoReplace(_ tmp: URL, _ dest: URL) throws {
        if link(tmp.path, dest.path) == 0 { unlink(tmp.path); return }
        if errno == EEXIST { throw Scf5Error.destExists }
        // links unsupported (e.g. some shared storage): rename without replacing (small check/rename window remains)
        if FileManager.default.fileExists(atPath: dest.path) { throw Scf5Error.destExists }
        if rename(tmp.path, dest.path) != 0 { throw Scf5Error.io }
    }

    /// Removes leftovers of interrupted operations: regular files only (symlinks never followed), own naming, not active, older than `minAge`.
    @discardableResult
    public static func cleanupTemp(dir: URL, minAge: TimeInterval = 3600, now: Date = Date()) -> Int {
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir.path) else { return 0 }
        var n = 0
        for f in names where f.hasPrefix(tmpPrefix) && f.hasSuffix(tmpSuffix) {
            let p = dir.appendingPathComponent(f).path
            lock.lock(); let isActive = active.contains(p); lock.unlock()
            // attributesOfItem uses lstat (symlinks are not followed) and is portable to iOS.
            guard !isActive, let at = try? FileManager.default.attributesOfItem(atPath: p), at[.type] as? FileAttributeType == .typeRegular,
                  let mtime = at[.modificationDate] as? Date else { continue }
            if now.timeIntervalSince(mtime) >= minAge, unlink(p) == 0 { n += 1 }
        }
        return n
    }

    public static func encryptFile(_ scf: Scf5, input: URL, output: URL, recipients: [Scf5Recipient],
                                   options: Scf5Options = Scf5Options(), hooks: Hooks = Hooks()) throws {
        var tmp: URL?; defer { release(tmp) }
        do {
            let inH = try FileHandle(forReadingFrom: input); defer { try? inH.close() }
            let (t, h) = try createTemp(dir: output.deletingLastPathComponent(), name: output.lastPathComponent); tmp = t
            defer { try? h.close() }
            let sink = BufferedSink(FileSink(h))
            try scf.encrypt(src: FileSource(inH), dst: sink, recipients: recipients, options: options, hooks: hooks)
            try sink.flush(); try h.synchronize()
            try commitNoReplace(t, output)
        } catch let e as Scf5Error { throw e } catch { throw Scf5Error.io }
    }

    /// Returns the final file (baseName + safe extension from metadata). Nothing is published unless every chunk and the signature verified.
    public static func decryptFile(_ scf: Scf5, input: URL, outDir: URL, baseName: String, identity: Scf5Identity,
                                   policy: DecryptPolicy = DecryptPolicy(), hooks: Hooks = Hooks()) throws -> (URL, DecryptResult) {
        precondition(!baseName.contains("/") && !baseName.contains("\\") && baseName != ".." && baseName != ".")
        var tmp: URL?; defer { release(tmp) }
        do {
            let inH = try FileHandle(forReadingFrom: input); defer { try? inH.close() }
            let (t, h) = try createTemp(dir: outDir, name: baseName); tmp = t
            defer { try? h.close() }
            let sink = BufferedSink(FileSink(h))
            let res = try scf.decrypt(src: FileSource(inH), dst: sink, identity: identity, policy: policy, hooks: hooks)
            try sink.flush(); try h.synchronize()
            let e = safeExtension(res.ext)
            let dest = outDir.appendingPathComponent(e.isEmpty ? baseName : "\(baseName).\(e)")
            try commitNoReplace(t, dest)
            return (dest, res)
        } catch let e as Scf5Error { throw e } catch { throw Scf5Error.io }
    }
}

/// Coalesces small writes (chunk sizes can be 4 KiB).
final class BufferedSink: ByteSink {
    let inner: ByteSink; var buf = [UInt8]()
    init(_ i: ByteSink) { inner = i }
    func write(_ b: [UInt8]) throws { buf += b; if buf.count >= 1 << 20 { try inner.write(buf); buf = [] } }
    func flush() throws { if !buf.isEmpty { try inner.write(buf); buf = [] }; try inner.flush() }
}
