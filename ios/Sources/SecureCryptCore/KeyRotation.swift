import Foundation

public protocol KeyStorage: AnyObject {
    func read(_ name: String) -> String?
    /// Applies all changes as one unit; false if persisting failed.
    func commit(puts: [String: String], removes: Set<String>) -> Bool
}
public enum KeyRotationError: String, Error { case noKey = "keyentry_no_secret", failed = "keys_rotate_failed" }

/// Transactional rotation. Old record is kept under "<name> (old)" (or "(old) (2)" …). Old secret is never dropped.
public enum KeyRotation {
    private static let lock = NSLock()
    public static func rotate(_ s: KeyStorage, name: String, newRecord: String) throws -> String {
        lock.lock(); defer { lock.unlock() }
        guard let old = s.read(name) else { throw KeyRotationError.noKey }
        var oldName = "\(name) (old)"; var i = 2
        while s.read(oldName) != nil { oldName = "\(name) (old) (\(i))"; i += 1 }
        let ok = s.commit(puts: [oldName: old, name: newRecord], removes: [])
        if !(ok && s.read(oldName) == old && s.read(name) == newRecord) {
            _ = s.commit(puts: [name: old], removes: [oldName])
            throw KeyRotationError.failed
        }
        return oldName
    }
}
