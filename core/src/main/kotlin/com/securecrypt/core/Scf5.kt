package com.securecrypt.core

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.SecureRandom
import java.text.Normalizer
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Coarse error codes only: no secret-dependent detail leaves the core. */
enum class Scf5Error {
    NOT_SCF5, UNSUPPORTED_VERSION, MALFORMED_HEADER, MALFORMED_PAYLOAD, LIMIT_EXCEEDED,
    NO_MATCHING_RECIPIENT, KEY_COMMITMENT_FAILED, AUTHENTICATION_FAILED, TRUNCATED,
    SIGNATURE_INVALID, SIGNATURE_REQUIRED, SENDER_NOT_TRUSTED, CANCELLED, IO, BAD_ARGUMENT, DEST_EXISTS
}
class Scf5Exception(val code: Scf5Error, cause: Throwable? = null) : Exception(code.name, cause)

sealed class Scf5Recipient {
    class X25519(val publicKey: ByteArray) : Scf5Recipient()
    class Password(val password: String) : Scf5Recipient()
    class Symmetric(val key: ByteArray) : Scf5Recipient()
}
sealed class Scf5Identity {
    class X25519(val privateKey: ByteArray) : Scf5Identity()
    class Password(val password: String) : Scf5Identity()
    class Symmetric(val key: ByteArray) : Scf5Identity()
}

class Scf5Options(val chunkLog2: Int = 20, val ext: String = "", val signerSeed: ByteArray? = null)
class DecryptPolicy(val requireSignature: Boolean = false, val trustedSenders: List<ByteArray>? = null)
class DecryptResult(val ext: String, val senderPublicKey: ByteArray?, val plaintextBytes: Long)
class Scf5Info(val version: Int, val suite: Int, val chunkLog2: Int, val signed: Boolean,
               val x25519Recipients: Int, val passwordRecipients: Int, val symmetricRecipients: Int,
               val unknownRecipients: Int, val headerLength: Int)

/** Progress/cancellation hooks, called once per chunk. */
class Hooks(val onProgress: ((Long) -> Unit)? = null, val isCancelled: () -> Boolean = { false })

class Scf5Config(
    val rnd: SecureRandom = SecureRandom(),
    val curve: Curve25519,
    val kdfs: List<PasswordKdf> = listOf(Pbkdf2Kdf()),
    val defaultKdfId: Int = kdfs.first().id
)

/**
 * SCF5 v1 — see docs/CRYPTO_FORMAT.md (normative). Security argument: docs/PROOFS.md.
 */
class Scf5(private val cfg: Scf5Config) {
    companion object {
        val MAGIC = "SCF5".toByteArray(Charsets.US_ASCII)
        const val VERSION = 1
        const val SUITE = 1
        const val FLAG_SIGNED = 1
        const val R_X25519 = 1; const val R_PASSWORD = 2; const val R_SYMMETRIC = 3
        const val MIN_LOG2 = 12; const val MAX_LOG2 = 24
        const val MAX_RECIPIENTS = 32; const val MAX_PASSWORD_RECORDS = 4; const val MAX_RECORD_BODY = 512
        const val TAG = 16; const val SIG_BLOCK = 96; const val MAX_CHUNKS = 0xFFFF_FFFFL
        private const val FIXED = 42            // magic4 ver1 suite1 flags1 log2 1 salt32 nrec2
        private val L_WRAP = "SCF5-v1 wrap".toByteArray()
        private val L_XW = "SCF5-v1 x25519-wrap".toByteArray()
        private val L_PW = "SCF5-v1 pw-wrap".toByteArray()
        private val L_SW = "SCF5-v1 sym-wrap".toByteArray()
        private val L_CK = "SCF5-v1 chunk key".toByteArray()
        private val L_KC = "SCF5-v1 key commit".toByteArray()
        private val L_SIG = "SCF5-v1 signature".toByteArray()

        fun nonce(counter: Long, final: Boolean): ByteArray {
            if (counter < 0 || counter > MAX_CHUNKS) throw Scf5Exception(Scf5Error.LIMIT_EXCEEDED)
            return ByteBuffer.allocate(12).putLong(counter).putInt(if (final) 1 else 0).array()
        }
        fun pwBytes(p: String): ByteArray = Normalizer.normalize(p, Normalizer.Form.NFKC).toByteArray(Charsets.UTF_8)
    }

    private fun rand(n: Int) = ByteArray(n).also(cfg.rnd::nextBytes)
    private fun kdf(id: Int) = cfg.kdfs.firstOrNull { it.id == id }

    // ---------- AES-GCM ----------
    private fun gcm(mode: Int, key: ByteArray, nonce: ByteArray, aad: ByteArray, data: ByteArray): ByteArray =
        Cipher.getInstance("AES/GCM/NoPadding").run {
            init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce)); updateAAD(aad); doFinal(data)
        }
    private val zeroNonce = ByteArray(12)

    private fun u16(v: Int) = byteArrayOf((v ushr 8).toByte(), v.toByte())
    private fun u32(v: Int) = ByteBuffer.allocate(4).putInt(v).array()

    // ---------- recipient records ----------
    private fun wrapAad(salt: ByteArray) = L_WRAP + byteArrayOf(VERSION.toByte(), SUITE.toByte()) + salt

    private fun buildRecord(r: Scf5Recipient, salt: ByteArray, fk: ByteArray): Pair<Int, ByteArray> {
        val base = wrapAad(salt)
        when (r) {
            is Scf5Recipient.X25519 -> {
                if (r.publicKey.size != 32) throw Scf5Exception(Scf5Error.BAD_ARGUMENT)
                val e = rand(32); val ePub = cfg.curve.x25519Base(e)
                val shared = cfg.curve.x25519(e, r.publicKey)
                try {
                    if (shared.all { it == 0.toByte() }) throw Scf5Exception(Scf5Error.BAD_ARGUMENT)
                    val wk = Hkdf.derive(shared, ePub + r.publicKey, L_XW + salt)
                    try {
                        val w = gcm(Cipher.ENCRYPT_MODE, wk, zeroNonce, base + byteArrayOf(R_X25519.toByte()) + ePub + r.publicKey, fk)
                        return R_X25519 to (ePub + w)
                    } finally { wk.fill(0) }
                } finally { shared.fill(0); e.fill(0) }
            }
            is Scf5Recipient.Password -> {
                val k = kdf(cfg.defaultKdfId) ?: throw Scf5Exception(Scf5Error.BAD_ARGUMENT)
                val (p1, p2, p3) = k.defaults
                val rs = rand(32); val pw = pwBytes(r.password)
                val out = try { k.derive(pw, rs, p1, p2, p3) } finally { pw.fill(0) }
                val params = byteArrayOf(k.id.toByte()) + u32(p1) + u32(p2) + u32(p3) + rs
                val wk = try { Hkdf.derive(out, rs, L_PW + salt) } finally { out.fill(0) }
                try {
                    val w = gcm(Cipher.ENCRYPT_MODE, wk, zeroNonce, base + byteArrayOf(R_PASSWORD.toByte()) + params, fk)
                    return R_PASSWORD to (params + w)
                } finally { wk.fill(0) }
            }
            is Scf5Recipient.Symmetric -> {
                if (r.key.size != 32) throw Scf5Exception(Scf5Error.BAD_ARGUMENT)
                val rs = rand(32)
                val wk = Hkdf.derive(r.key, rs, L_SW + salt)
                try {
                    val w = gcm(Cipher.ENCRYPT_MODE, wk, zeroNonce, base + byteArrayOf(R_SYMMETRIC.toByte()) + rs, fk)
                    return R_SYMMETRIC to (rs + w)
                } finally { wk.fill(0) }
            }
        }
    }

    private class Rec(val type: Int, val body: ByteArray)

    /** Returns FK if this record belongs to the identity, null if it does not unwrap. */
    private fun tryUnwrap(rec: Rec, id: Scf5Identity, salt: ByteArray): ByteArray? {
        val base = wrapAad(salt)
        try {
            when {
                rec.type == R_X25519 && id is Scf5Identity.X25519 -> {
                    if (rec.body.size != 80) return null
                    val ePub = rec.body.copyOfRange(0, 32); val w = rec.body.copyOfRange(32, 80)
                    val myPub = cfg.curve.x25519Base(id.privateKey)
                    val shared = cfg.curve.x25519(id.privateKey, ePub)
                    try {
                        if (shared.all { it == 0.toByte() }) return null
                        val wk = Hkdf.derive(shared, ePub + myPub, L_XW + salt)
                        try { return gcm(Cipher.DECRYPT_MODE, wk, zeroNonce, base + byteArrayOf(R_X25519.toByte()) + ePub + myPub, w) }
                        finally { wk.fill(0) }
                    } finally { shared.fill(0) }
                }
                rec.type == R_PASSWORD && id is Scf5Identity.Password -> {
                    if (rec.body.size != 93) return null
                    val bb = ByteBuffer.wrap(rec.body)
                    val kid = bb.get().toInt() and 0xFF; val p1 = bb.int; val p2 = bb.int; val p3 = bb.int
                    val rs = ByteArray(32).also(bb::get); val w = ByteArray(48).also(bb::get)
                    val k = kdf(kid) ?: return null
                    if (!k.acceptable(p1, p2, p3)) return null
                    val pw = pwBytes(id.password)
                    val out = try { k.derive(pw, rs, p1, p2, p3) } finally { pw.fill(0) }
                    val wk = try { Hkdf.derive(out, rs, L_PW + salt) } finally { out.fill(0) }
                    try { return gcm(Cipher.DECRYPT_MODE, wk, zeroNonce, base + byteArrayOf(R_PASSWORD.toByte()) + rec.body.copyOfRange(0, 45), w) }
                    finally { wk.fill(0) }
                }
                rec.type == R_SYMMETRIC && id is Scf5Identity.Symmetric -> {
                    if (rec.body.size != 80 || id.key.size != 32) return null
                    val rs = rec.body.copyOfRange(0, 32); val w = rec.body.copyOfRange(32, 80)
                    val wk = Hkdf.derive(id.key, rs, L_SW + salt)
                    try { return gcm(Cipher.DECRYPT_MODE, wk, zeroNonce, base + byteArrayOf(R_SYMMETRIC.toByte()) + rs, w) }
                    finally { wk.fill(0) }
                }
            }
        } catch (e: AEADBadTagException) { return null }
        catch (e: GeneralSecurityException) { return null }
        return null
    }

    // ---------- header ----------
    private class Header(val pre: ByteArray, val commit: ByteArray, val flags: Int, val log2: Int,
                         val salt: ByteArray, val records: List<Rec>) {
        val bytes get() = pre + commit
    }

    private fun readUpTo(s: InputStream, n: Int): ByteArray {
        val buf = ByteArray(n); var off = 0
        try {
            while (off < n) {
                val r = s.read(buf, off, n - off)
                if (r < 0) break
                if (r == 0) { val one = s.read(); if (one < 0) break; buf[off++] = one.toByte() } else off += r
            }
        } catch (e: IOException) { throw Scf5Exception(Scf5Error.IO, e) }
        return if (off == n) buf else buf.copyOf(off)
    }
    private fun need(s: InputStream, n: Int, ifShort: Scf5Error): ByteArray =
        readUpTo(s, n).also { if (it.size < n) throw Scf5Exception(ifShort) }

    private fun readHeader(src: InputStream): Header {
        val magic = readUpTo(src, 4)
        if (!magic.contentEquals(MAGIC)) throw Scf5Exception(Scf5Error.NOT_SCF5)
        val fixed = need(src, FIXED - 4, Scf5Error.TRUNCATED)
        val ver = fixed[0].toInt() and 0xFF; val suite = fixed[1].toInt() and 0xFF
        if (ver != VERSION || suite != SUITE) throw Scf5Exception(Scf5Error.UNSUPPORTED_VERSION)
        val flags = fixed[2].toInt() and 0xFF; val log2 = fixed[3].toInt() and 0xFF
        if (flags and FLAG_SIGNED.inv() != 0 || log2 !in MIN_LOG2..MAX_LOG2) throw Scf5Exception(Scf5Error.MALFORMED_HEADER)
        val salt = fixed.copyOfRange(4, 36)
        val n = ((fixed[36].toInt() and 0xFF) shl 8) or (fixed[37].toInt() and 0xFF)
        if (n < 1 || n > MAX_RECIPIENTS) throw Scf5Exception(Scf5Error.LIMIT_EXCEEDED)
        val out = ByteArrayOutputStream().apply { write(magic); write(fixed) }
        val recs = ArrayList<Rec>(); var pw = 0
        repeat(n) {
            val th = need(src, 3, Scf5Error.TRUNCATED)
            val type = th[0].toInt() and 0xFF
            val len = ((th[1].toInt() and 0xFF) shl 8) or (th[2].toInt() and 0xFF)
            if (len > MAX_RECORD_BODY) throw Scf5Exception(Scf5Error.LIMIT_EXCEEDED)
            val body = need(src, len, Scf5Error.TRUNCATED)
            if (type == R_PASSWORD && ++pw > MAX_PASSWORD_RECORDS) throw Scf5Exception(Scf5Error.LIMIT_EXCEEDED)
            out.write(th); out.write(body); recs.add(Rec(type, body))
        }
        val commit = need(src, 32, Scf5Error.TRUNCATED)
        return Header(out.toByteArray(), commit, flags, log2, salt, recs)
    }

    private class Keys(val chunkKey: ByteArray, val commit: ByteArray)
    private fun schedule(fk: ByteArray, salt: ByteArray, pre: ByteArray): Keys {
        val h = sha256(pre); val prk = Hkdf.extract(salt, fk)
        try { return Keys(Hkdf.expand(prk, L_CK + h, 32), Hkdf.expand(prk, L_KC + h, 32)) } finally { prk.fill(0) }
    }

    fun inspect(src: InputStream): Scf5Info {
        val h = readHeader(src)
        return Scf5Info(VERSION, SUITE, h.log2, h.flags and FLAG_SIGNED != 0,
            h.records.count { it.type == R_X25519 }, h.records.count { it.type == R_PASSWORD },
            h.records.count { it.type == R_SYMMETRIC }, h.records.count { it.type !in 1..3 }, h.bytes.size)
    }

    // ---------- plaintext layering: meta | content | [pub32 sig64] ----------
    private class InnerPlain(private val meta: ByteArray, private val src: InputStream,
                             private val signer: ((ByteArray) -> ByteArray)?) : InputStream() {
        private val md = MessageDigest.getInstance("SHA-256")
        private var stage = 0; private var cur = meta; private var pos = 0
        override fun read(): Int { val b = ByteArray(1); return if (read(b, 0, 1) < 0) -1 else b[0].toInt() and 0xFF }
        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (len == 0) return 0
            while (true) {
                if (stage == 0 || stage == 2) {
                    if (pos < cur.size) { val n = minOf(len, cur.size - pos); System.arraycopy(cur, pos, b, off, n); pos += n; return n }
                    if (stage == 0) { md.update(meta); stage = 1; continue }
                    stage = 3; return -1
                }
                if (stage == 1) {
                    val n = src.read(b, off, len)
                    if (n > 0) { md.update(b, off, n); return n }
                    if (n < 0) {
                        if (signer == null) { stage = 3; return -1 }
                        cur = signer.invoke(md.digest()); pos = 0; stage = 2; continue
                    }
                    val one = src.read(); if (one < 0) { if (signer == null) { stage = 3; return -1 }; cur = signer.invoke(md.digest()); pos = 0; stage = 2; continue }
                    b[off] = one.toByte(); md.update(b, off, 1); return 1
                }
                return -1
            }
        }
    }

    // ---------- encrypt ----------
    fun encrypt(src: InputStream, dst: OutputStream, recipients: List<Scf5Recipient>,
                opts: Scf5Options = Scf5Options(), hooks: Hooks = Hooks()) {
        if (recipients.isEmpty() || recipients.size > MAX_RECIPIENTS || opts.chunkLog2 !in MIN_LOG2..MAX_LOG2)
            throw Scf5Exception(Scf5Error.BAD_ARGUMENT)
        if (recipients.count { it is Scf5Recipient.Password } > MAX_PASSWORD_RECORDS) throw Scf5Exception(Scf5Error.BAD_ARGUMENT)
        val extB = opts.ext.toByteArray(Charsets.UTF_8)
        if (extB.size > 255) throw Scf5Exception(Scf5Error.BAD_ARGUMENT)
        if (opts.signerSeed != null && opts.signerSeed.size != 32) throw Scf5Exception(Scf5Error.BAD_ARGUMENT)

        val salt = rand(32); val fk = rand(32)
        var keys: Keys? = null
        try {
            val recBytes = ByteArrayOutputStream()
            for (r in recipients) {
                val (t, body) = buildRecord(r, salt, fk)
                recBytes.write(t); recBytes.write(u16(body.size)); recBytes.write(body)
            }
            val flags = if (opts.signerSeed != null) FLAG_SIGNED else 0
            val pre = MAGIC + byteArrayOf(VERSION.toByte(), SUITE.toByte(), flags.toByte(), opts.chunkLog2.toByte()) +
                salt + u16(recipients.size) + recBytes.toByteArray()
            val k = schedule(fk, salt, pre).also { keys = it }
            val header = pre + k.commit
            val hdrHash = sha256(pre)
            val signer: ((ByteArray) -> ByteArray)? = opts.signerSeed?.let { seed ->
                { contentHash: ByteArray ->
                    val pub = cfg.curve.ed25519Public(seed)
                    pub + cfg.curve.ed25519Sign(seed, L_SIG + hdrHash + contentHash)
                }
            }
            val inner = InnerPlain(u16(extB.size) + extB, src, signer)
            try { dst.write(header) } catch (e: IOException) { throw Scf5Exception(Scf5Error.IO, e) }
            val cs = 1 shl opts.chunkLog2
            var cur = readUpTo(inner, cs); var i = 0L; var total = 0L
            while (true) {
                if (hooks.isCancelled()) throw Scf5Exception(Scf5Error.CANCELLED)
                val nxt = readUpTo(inner, cs); val last = nxt.isEmpty()
                val ct = try { gcm(Cipher.ENCRYPT_MODE, k.chunkKey, nonce(i, last), header, cur) }
                         catch (e: GeneralSecurityException) { throw Scf5Exception(Scf5Error.AUTHENTICATION_FAILED, e) }
                try { dst.write(ct) } catch (e: IOException) { throw Scf5Exception(Scf5Error.IO, e) }
                total += cur.size; hooks.onProgress?.invoke(total)
                if (last) break
                cur = nxt; i++
            }
            try { dst.flush() } catch (e: IOException) { throw Scf5Exception(Scf5Error.IO, e) }
        } finally { fk.fill(0); keys?.chunkKey?.fill(0); keys?.commit?.fill(0) }
    }

    // ---------- decrypt ----------
    /** Splits the AEAD plaintext into meta / content and verifies the optional sender signature. */
    private inner class Unlayer(val dst: OutputStream, val signed: Boolean, val hdrHash: ByteArray) {
        private val md = MessageDigest.getInstance("SHA-256")
        private val hold = ByteArrayOutputStream()      // withholds the last 96 bytes when signed
        private var metaNeed = 2; private var metaLen = -1
        private val metaBuf = ByteArrayOutputStream()
        var ext = ""; var total = 0L

        fun write(b: ByteArray) {
            if (!signed) { content(b, 0, b.size); return }
            hold.write(b)
            val h = hold.toByteArray()
            if (h.size > SIG_BLOCK) {
                content(h, 0, h.size - SIG_BLOCK); hold.reset(); hold.write(h, h.size - SIG_BLOCK, SIG_BLOCK)
            }
        }
        private fun content(b: ByteArray, off: Int, len: Int) {
            md.update(b, off, len)
            var o = off; var n = len
            while (metaNeed > 0 && n > 0) {
                val t = minOf(metaNeed, n); metaBuf.write(b, o, t); o += t; n -= t; metaNeed -= t
                if (metaNeed == 0 && metaLen < 0) {
                    val m = metaBuf.toByteArray(); metaLen = ((m[0].toInt() and 0xFF) shl 8) or (m[1].toInt() and 0xFF)
                    if (metaLen > 255) throw Scf5Exception(Scf5Error.MALFORMED_PAYLOAD)
                    metaBuf.reset(); metaNeed = metaLen
                    if (metaLen == 0) break
                } else if (metaNeed == 0) { ext = String(metaBuf.toByteArray(), Charsets.UTF_8) }
            }
            if (metaLen == 0 && metaNeed == 0) ext = ""
            if (n > 0) { try { dst.write(b, o, n) } catch (e: IOException) { throw Scf5Exception(Scf5Error.IO, e) }; total += n }
        }
        fun finish(policy: DecryptPolicy): ByteArray? {
            if (metaLen < 0 || metaNeed != 0) throw Scf5Exception(Scf5Error.MALFORMED_PAYLOAD)
            if (!signed) {
                if (policy.requireSignature) throw Scf5Exception(Scf5Error.SIGNATURE_REQUIRED)
                return null
            }
            val s = hold.toByteArray()
            if (s.size != SIG_BLOCK) throw Scf5Exception(Scf5Error.MALFORMED_PAYLOAD)
            val pub = s.copyOfRange(0, 32); val sig = s.copyOfRange(32, 96)
            if (!cfg.curve.ed25519Verify(pub, L_SIG + hdrHash + md.digest(), sig)) throw Scf5Exception(Scf5Error.SIGNATURE_INVALID)
            val t = policy.trustedSenders
            if (t != null && t.none { MessageDigest.isEqual(it, pub) }) throw Scf5Exception(Scf5Error.SENDER_NOT_TRUSTED)
            return pub
        }
    }

    /**
     * WARNING: plaintext is written to [dst] chunk by chunk, each chunk already authenticated, but the file as a whole
     * (completeness, signature) is only confirmed when this function returns normally. Treat [dst] as untrusted until then;
     * use Scf5Files.decryptFile for the transactional (temp file + atomic rename) workflow.
     */
    fun decrypt(src: InputStream, dst: OutputStream, identity: Scf5Identity,
                policy: DecryptPolicy = DecryptPolicy(), hooks: Hooks = Hooks()): DecryptResult {
        val h = readHeader(src)
        var fk: ByteArray? = null
        for (r in h.records) { fk = tryUnwrap(r, identity, h.salt); if (fk != null) break }
        if (fk == null) throw Scf5Exception(Scf5Error.NO_MATCHING_RECIPIENT)
        var keys: Keys? = null
        try {
            val k = schedule(fk, h.salt, h.pre).also { keys = it }
            if (!MessageDigest.isEqual(k.commit, h.commit)) throw Scf5Exception(Scf5Error.KEY_COMMITMENT_FAILED)
            val header = h.bytes
            val un = Unlayer(dst, h.flags and FLAG_SIGNED != 0, sha256(h.pre))
            val csz = (1 shl h.log2) + TAG
            var cur = readUpTo(src, csz); var i = 0L; var total = 0L
            while (true) {
                if (hooks.isCancelled()) throw Scf5Exception(Scf5Error.CANCELLED)
                if (cur.size < TAG) throw Scf5Exception(Scf5Error.TRUNCATED)
                val nxt = readUpTo(src, csz); val last = nxt.isEmpty()
                val pt = try { gcm(Cipher.DECRYPT_MODE, k.chunkKey, nonce(i, last), header, cur) }
                         catch (e: AEADBadTagException) { throw Scf5Exception(Scf5Error.AUTHENTICATION_FAILED) }
                         catch (e: GeneralSecurityException) { throw Scf5Exception(Scf5Error.AUTHENTICATION_FAILED) }
                un.write(pt); pt.fill(0)
                total += cur.size; hooks.onProgress?.invoke(total)
                if (last) break
                cur = nxt; i++
            }
            val sender = un.finish(policy)
            try { dst.flush() } catch (e: IOException) { throw Scf5Exception(Scf5Error.IO, e) }
            return DecryptResult(un.ext, sender, un.total)
        } finally { fk.fill(0); keys?.chunkKey?.fill(0); keys?.commit?.fill(0) }
    }

    // ---------- key helpers ----------
    fun newPrivateKey(): ByteArray = rand(32)
    fun publicOf(priv: ByteArray): ByteArray = cfg.curve.x25519Base(priv)
    fun newSymmetricKey(): ByteArray = rand(32)
    fun newSigningSeed(): ByteArray = rand(32)
    fun signingPublic(seed: ByteArray): ByteArray = cfg.curve.ed25519Public(seed)
}
