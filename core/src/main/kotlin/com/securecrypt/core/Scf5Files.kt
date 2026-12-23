package com.securecrypt.core

import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files

/** Transactional file workflow: output goes to an exclusively-created temp file in the same directory, is fsynced, then published without ever replacing an existing file. */
object Scf5Files {
    /** Extension taken from (authenticated but sender-chosen) metadata is never trusted as a path. */
    fun safeExtension(ext: String): String =
        if (Regex("[A-Za-z0-9]{1,16}").matches(ext)) ext else ""

    private const val TMP_PREFIX = ".scf5."
    private const val TMP_SUFFIX = ".scf5tmp"
    /** Temp files of operations running in THIS process; cleanupTemp never touches them. */
    private val active: MutableSet<String> = java.util.concurrent.ConcurrentHashMap.newKeySet()

    /** Exclusive temp file (O_EXCL, owner-only on POSIX) in `dir`; registered as active until [release]. */
    fun createTemp(dir: File?, name: String): File {
        val f = Files.createTempFile((dir ?: File(".")).toPath(), TMP_PREFIX + name.take(48) + ".", TMP_SUFFIX).toFile()
        active.add(f.absolutePath); return f
    }

    /** Ends tracking and removes the temp name if it still exists (safe after a hard-link publish or a move). */
    fun release(tmp: File?) { if (tmp != null) { active.remove(tmp.absolutePath); tmp.delete() } }

    /**
     * Publishes `tmp` as `dest` WITHOUT ever replacing an existing file. Publishing and cleanup are separate steps:
     *  1. hard link (atomic; fails if `dest` exists). Where links are unsupported (FAT, shared storage) a plain move
     *     without REPLACE_EXISTING is used (a small check/rename window remains there).
     *  2. after a successful link the extra name `tmp` is removed best-effort: a failure here NEVER turns a published
     *     file into an error (a leftover temp name is cleaned later by [cleanupTemp]).
     * Throws FileAlreadyExistsException if `dest` exists; in that case `dest` is untouched and `tmp` is left for the caller.
     */
    fun commitNoReplace(tmp: File, dest: File) {
        val t = tmp.toPath(); val d = dest.toPath()
        val linked = try { Files.createLink(d, t); true }
            catch (e: FileAlreadyExistsException) { throw e }
            catch (e: UnsupportedOperationException) { false }
            catch (e: IOException) { false }
        if (linked) { try { Files.deleteIfExists(t) } catch (_: IOException) { } }
        else Files.move(t, d)       // throws FileAlreadyExistsException if dest exists; consumes tmp on success
    }

    private fun <T> transact(dest: File, body: (FileOutputStream) -> T): T {
        var tmp: File? = null
        try {
            tmp = createTemp(dest.absoluteFile.parentFile, dest.name)
            val r = FileOutputStream(tmp).use { fos -> val x = body(fos); fos.fd.sync(); x }
            commitNoReplace(tmp, dest); return r
        } catch (e: FileAlreadyExistsException) { throw Scf5Exception(Scf5Error.DEST_EXISTS, e) }
        catch (e: IOException) { throw Scf5Exception(Scf5Error.IO, e) }
        finally { release(tmp) }
    }

    /**
     * Removes leftovers of interrupted operations. Only regular files (symlinks never followed) that match this library's
     * own temp naming, are not used by an operation running in this process, and were last modified more than
     * `minAgeMillis` ago (default 1 h: an operation in another process keeps touching its file while it writes).
     */
    fun cleanupTemp(dir: File, minAgeMillis: Long = 3_600_000L, now: Long = System.currentTimeMillis()): Int =
        dir.listFiles { f -> f.name.startsWith(TMP_PREFIX) && f.name.endsWith(TMP_SUFFIX) }
            ?.count { f ->
                f.absolutePath !in active &&
                    Files.isRegularFile(f.toPath(), java.nio.file.LinkOption.NOFOLLOW_LINKS) &&
                    now - f.lastModified() >= minAgeMillis && f.delete()
            } ?: 0

    fun encryptFile(scf: Scf5, input: File, output: File, recipients: List<Scf5Recipient>,
                    opts: Scf5Options = Scf5Options(), hooks: Hooks = Hooks()) {
        transact(output) { fos ->
            try { BufferedInputStream(FileInputStream(input)).use { ins -> val o = BufferedOutputStream(fos); scf.encrypt(ins, o, recipients, opts, hooks); o.flush() } }
            catch (e: IOException) { throw Scf5Exception(Scf5Error.IO, e) }
        }
    }

    /** Returns the final file (name = baseName + safe extension from metadata). Nothing is exposed unless fully verified. */
    fun decryptFile(scf: Scf5, input: File, outDir: File, baseName: String, identity: Scf5Identity,
                    policy: DecryptPolicy = DecryptPolicy(), hooks: Hooks = Hooks()): Pair<File, DecryptResult> {
        require(!baseName.contains('/') && !baseName.contains('\\') && baseName != ".." && baseName != ".")
        var tmp: File? = null
        try {
            tmp = createTemp(outDir, baseName)
            val res = FileOutputStream(tmp).use { fos ->
                val r = BufferedInputStream(FileInputStream(input)).use { ins ->
                    val bo = BufferedOutputStream(fos)
                    scf.decrypt(ins, bo, identity, policy, hooks).also { bo.flush() }
                }
                fos.fd.sync(); r
            }
            val e = safeExtension(res.ext)
            val dest = File(outDir, if (e.isEmpty()) baseName else "$baseName.$e")
            commitNoReplace(tmp, dest)
            return dest to res
        } catch (e: FileAlreadyExistsException) { throw Scf5Exception(Scf5Error.DEST_EXISTS, e) }
        catch (e: IOException) { throw Scf5Exception(Scf5Error.IO, e) }
        finally { release(tmp) }
    }
}
