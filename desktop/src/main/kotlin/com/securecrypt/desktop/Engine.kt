package com.securecrypt.desktop

import com.securecrypt.core.*
import java.io.File
import java.util.Base64

/** Shared by CLI and GUI. Argon2id (id 2) is used for new password files; PBKDF2 (id 1) is kept for reading/testing. */
object Engine {
    fun scf5(kdf: String = "argon2"): Scf5 = Scf5(Scf5Config(
        curve = JdkCurve25519(),
        kdfs = if (kdf == "pbkdf2") listOf(Pbkdf2Kdf(), Argon2idKdf()) else listOf(Argon2idKdf(), Pbkdf2Kdf())))

    private val b64 = Base64.getUrlEncoder().withoutPadding()

    // ---- key files: same text format as the Android app (scpub1 / scprv1 / sckey1 + 4-byte SHA-256 check) ----
    const val PUBLIC = "scpub1"; const val PRIVATE = "scprv1"; const val PRIVATE_LOCKED = "scprve1"; const val SYMMETRIC = "sckey1"

    fun encodeKey(type: String, bytes: ByteArray): String =
        type + ":" + b64.encodeToString(bytes + sha256(type.toByteArray(Charsets.US_ASCII), bytes).copyOf(4))

    /** Returns (type or null for a bare base64 key, bytes). Accepts Android exports and this tool's older bare-base64 files. */
    fun parseKey(text: String): Pair<String?, ByteArray> {
        val line = text.lineSequence().map { it.trim() }.firstOrNull { it.isNotEmpty() && !it.startsWith("#") }
            ?: throw IllegalArgumentException("no key found in file")
        val i = line.indexOf(':')
        if (i <= 0) {
            val k = try { Base64.getUrlDecoder().decode(line) } catch (e: IllegalArgumentException) { throw IllegalArgumentException("not a key file") }
            require(k.size == 32) { "key file must hold 32 bytes" }
            return null to k
        }
        val type = line.substring(0, i).lowercase()
        require(type in setOf(PUBLIC, PRIVATE, PRIVATE_LOCKED, SYMMETRIC)) { "unknown key type" }
        val raw = try { Base64.getUrlDecoder().decode(line.substring(i + 1).filter { !it.isWhitespace() }) }
            catch (e: IllegalArgumentException) { throw IllegalArgumentException("key text contains invalid characters") }
        require(raw.size >= 5) { "key text too short" }
        val body = raw.copyOf(raw.size - 4)
        require(sha256(type.toByteArray(Charsets.US_ASCII), body).copyOf(4).contentEquals(raw.copyOfRange(raw.size - 4, raw.size))) { "key text is corrupt or truncated" }
        require(type != PRIVATE_LOCKED) { "this private key is password-locked (scprve1): export it unlocked from the Android app, or decrypt it there" }
        require(body.size == 32) { "key must hold 32 bytes" }
        return type to body
    }

    fun writeKey(f: File, key: ByteArray, type: String? = null, label: String = "") {
        f.writeText(if (type == null) b64.encodeToString(key) + "\n" else "# SecureCrypt $label\n" + encodeKey(type, key) + "\n")
    }
    fun readKey(f: File): ByteArray = parseKey(f.readText()).second

    // ---- decrypt any supported format ----
    class Opened(val file: File, val senderPublicKey: ByteArray?, val legacy: Boolean)

    fun isScf5(f: File): Boolean = f.inputStream().use { i -> ByteArray(4).let { b -> i.read(b) == 4 && b.contentEquals(Scf5.MAGIC) } }
    fun magic(f: File): ByteArray = f.inputStream().use { i -> ByteArray(4).let { b -> val n = i.read(b); if (n == 4) b else b.copyOf(maxOf(n, 0)) } }

    /**
     * Opens SCF5 (full feature set) or legacy ENC2/3/4. Nothing appears at the destination unless every chunk verified.
     * `baseName` must not contain path separators.
     */
    fun decryptAny(scf: Scf5, input: File, outDir: File, baseName: String, sec: DSecret,
                   policy: DecryptPolicy = DecryptPolicy(), hooks: Hooks = Hooks()): Opened {
        require(!baseName.contains('/') && !baseName.contains('\\') && baseName != ".." && baseName != ".")
        val m = magic(input)
        if (m.contentEquals(Scf5.MAGIC)) {
            val id: Scf5Identity = when (sec) {
                is DSecret.Password -> Scf5Identity.Password(sec.value)
                is DSecret.Sym -> Scf5Identity.Symmetric(sec.key)
                is DSecret.Priv -> Scf5Identity.X25519(sec.key)
            }
            val (f, r) = Scf5Files.decryptFile(scf, input, outDir, baseName, id, policy, hooks)
            return Opened(f, r.senderPublicKey, false)
        }
        if (!Legacy.isLegacyMagic(m)) throw Scf5Exception(Scf5Error.NOT_SCF5)
        if (policy.requireSignature) throw Scf5Exception(Scf5Error.SIGNATURE_REQUIRED)   // legacy formats are never signed
        var tmp: File? = null
        try {
            val ext = try {
                tmp = Scf5Files.createTemp(outDir, baseName)
                java.io.FileOutputStream(tmp).use { fos ->
                    val bo = java.io.BufferedOutputStream(fos)
                    val e = java.io.BufferedInputStream(java.io.FileInputStream(input)).use { ins -> Legacy.decrypt(ins, bo, sec, JdkCurve25519(), hooks) }
                    bo.flush(); fos.fd.sync(); e
                }
            } catch (e: java.io.IOException) { throw Scf5Exception(Scf5Error.IO, e) }
            val safe = Scf5Files.safeExtension(ext)
            val dest = File(outDir, if (safe.isEmpty()) baseName else "$baseName.$safe")
            try { Scf5Files.commitNoReplace(tmp!!, dest) }
            catch (e: java.nio.file.FileAlreadyExistsException) { throw Scf5Exception(Scf5Error.DEST_EXISTS, e) }
            catch (e: java.io.IOException) { throw Scf5Exception(Scf5Error.IO, e) }
            return Opened(dest, null, true)
        } finally { Scf5Files.release(tmp) }
    }

    fun fingerprint(pub: ByteArray): String = sha256(pub).copyOf(8).joinToString(":") { "%02x".format(it) }

    fun message(e: Scf5Exception): String = when (e.code) {
        Scf5Error.NOT_SCF5 -> "Not a SecureCrypt file."
        Scf5Error.NO_MATCHING_RECIPIENT -> "Wrong password/key, wrong key type, or you are not a recipient of this file."
        Scf5Error.AUTHENTICATION_FAILED, Scf5Error.KEY_COMMITMENT_FAILED -> "Wrong password/key, or the file is corrupted or was modified. Nothing was written."
        Scf5Error.TRUNCATED -> "File is incomplete."
        Scf5Error.SIGNATURE_INVALID -> "Sender signature is invalid."
        Scf5Error.SENDER_NOT_TRUSTED -> "Signed by a sender you do not trust."
        Scf5Error.SIGNATURE_REQUIRED -> "A signature was required but the file is not signed."
        Scf5Error.CANCELLED -> "Cancelled."
        Scf5Error.DEST_EXISTS -> "The destination file already exists; nothing was overwritten."
        else -> "Operation failed (${e.code})."
    }
}
