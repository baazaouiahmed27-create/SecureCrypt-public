package com.securecrypt.core

/** Minimal persistent string store (Android: SharedPreferences). `commit` must apply all puts/removes together or report failure. */
interface KeyStorage {
    fun read(name: String): String?
    /** Applies the changes as one unit. Returns false if persisting failed (the in-memory view may already have changed). */
    fun commit(puts: Map<String, String>, removes: Set<String>): Boolean
}

class KeyRotationException(val code: String, cause: Throwable? = null) : Exception(code, cause)

/**
 * Transactional key-pair rotation. The new record is prepared by the caller BEFORE this runs, so nothing here can fail
 * for crypto reasons. One commit stores the old record under "<name> (old)" and the new one under <name>.
 * On any failure the previous state is restored (best effort) and the old secret is never dropped.
 * Serialised per storage object, so two concurrent rotations cannot interleave.
 */
object KeyRotation {
    const val ERR_NO_KEY = "keyentry_no_secret"
    const val ERR_FAILED = "keys_rotate_failed"

    /** Returns the name under which the previous record was kept. */
    fun rotate(storage: KeyStorage, name: String, newRecord: String): String = synchronized(storage) {
        val old = storage.read(name) ?: throw KeyRotationException(ERR_NO_KEY)
        var oldName = "$name (old)"; var i = 2
        while (storage.read(oldName) != null) oldName = "$name (old) (${i++})"
        val ok = try { storage.commit(mapOf(oldName to old, name to newRecord), emptySet()) } catch (e: Exception) { false }
        val consistent = ok && storage.read(oldName) == old && storage.read(name) == newRecord
        if (!consistent) {
            // Roll back to the exact previous state; a failure here is tolerated because `old` is still stored under at least one name.
            try { storage.commit(mapOf(name to old), setOf(oldName)) } catch (_: Exception) { }
            throw KeyRotationException(ERR_FAILED)
        }
        oldName
    }
}
