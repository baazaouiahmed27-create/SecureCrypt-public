package com.securecrypt.desktop

import com.securecrypt.core.Curve25519
import com.securecrypt.core.Hkdf
import com.securecrypt.core.Hooks
import com.securecrypt.core.Scf5Error
import com.securecrypt.core.Scf5Exception
import org.bouncycastle.crypto.generators.SCrypt
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.text.Normalizer
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** What the user supplies to open a file. */
sealed class DSecret {
    class Password(val value: String) : DSecret()
    class Sym(val key: ByteArray) : DSecret()
    class Priv(val key: ByteArray) : DSecret()
}

/**
 * Read-only support for the Android app's legacy formats ENC2 / ENC3 / ENC4 (see Crypto.kt in :app).
 * Decrypt only: new files are always SCF5. Same hard bounds on untrusted KDF parameters as the Android build.
 */
object Legacy {
    private val M2 = "ENC2".toByteArray(Charsets.US_ASCII)
    private val M3 = "ENC3".toByteArray(Charsets.US_ASCII)
    private val M4 = "ENC4".toByteArray(Charsets.US_ASCII)
    private const val CHUNK = 1 shl 20
    private const val TAG = 16
    private const val FIXED2 = 29
    private const val FIXED3 = 46
    private const val FIXED4 = 58
    private val INFO_SYM3 = "SecureCrypt ENC3 sym".toByteArray(Charsets.US_ASCII)
    private val INFO_PUB3 = "SecureCrypt ENC3 pub".toByteArray(Charsets.US_ASCII)
    private val INFO_SYM4 = "SecureCrypt ENC4 sym".toByteArray(Charsets.US_ASCII)
    private val INFO_PUB4 = "SecureCrypt ENC4 pub".toByteArray(Charsets.US_ASCII)

    fun isLegacyMagic(m: ByteArray) = m.contentEquals(M2) || m.contentEquals(M3) || m.contentEquals(M4)

    private fun bad(code: Scf5Error = Scf5Error.MALFORMED_HEADER): Nothing = throw Scf5Exception(code)

    private fun readUpTo(s: InputStream, n: Int): ByteArray {
        val buf = ByteArray(n); var off = 0
        while (off < n) {
            val r = s.read(buf, off, n - off)
            if (r < 0) break
            if (r == 0) { val one = s.read(); if (one < 0) break; buf[off++] = one.toByte() } else off += r
        }
        return if (off == n) buf else buf.copyOf(off)
    }

    private class Header(val kind: Int /*2,3,4*/, val scheme: Char /*P,S,K*/, val bytes: ByteArray, val field: ByteArray,
                         val prefix: ByteArray, val ext: ByteArray, val kdfId: Int, val p1: Int, val p2: Int, val p3: Int)

    private fun readHeader(src: InputStream): Header {
        val magic = readUpTo(src, 4)
        if (magic.size < 4) bad(Scf5Error.NOT_SCF5)
        when {
            magic.contentEquals(M2) -> {
                val rest = readUpTo(src, FIXED2 - 4); if (rest.size < FIXED2 - 4) bad(Scf5Error.NOT_SCF5)
                val n = rest.last().toInt() and 0xFF
                val ext = readUpTo(src, n); if (ext.size != n) bad()
                return Header(2, 'P', magic + rest + ext, rest.copyOfRange(0, 16), rest.copyOfRange(16, 24), ext, 0, 0, 0, 0)
            }
            magic.contentEquals(M3) -> {
                val rest = readUpTo(src, FIXED3 - 4); if (rest.size < FIXED3 - 4) bad(Scf5Error.NOT_SCF5)
                val scheme = when (rest[0].toInt()) { 1 -> 'S'; 2 -> 'K'; else -> bad(Scf5Error.NOT_SCF5) }
                val n = rest.last().toInt() and 0xFF
                val ext = readUpTo(src, n); if (ext.size != n) bad()
                return Header(3, scheme, magic + rest + ext, rest.copyOfRange(1, 33), rest.copyOfRange(33, 41), ext, 0, 0, 0, 0)
            }
            magic.contentEquals(M4) -> {
                val rest = readUpTo(src, FIXED4 - 4); if (rest.size < FIXED4 - 4) bad(Scf5Error.NOT_SCF5)
                val bb = ByteBuffer.wrap(rest)
                val mode = bb.get().toInt(); val kid = bb.get().toInt()
                val p1 = bb.int; val p2 = bb.int; val p3 = bb.int
                val field = ByteArray(32).also(bb::get); val prefix = ByteArray(8).also(bb::get)
                val scheme = when (mode) { 1 -> 'S'; 2 -> 'K'; 3 -> 'P'; else -> bad(Scf5Error.NOT_SCF5) }
                if (scheme == 'P') {
                    val ok = when (kid) {
                        1 -> p1 in 10..18 && p2 in 1..8 && p3 in 1..2 &&
                            128L * (1L shl p1) * p2 <= 256L * 1024 * 1024 && (1L shl p1) * p2 * p3 <= 4_194_304L
                        2 -> p1 in 8..(128 * 1024) && p2 in 1..4 && p3 in 1..4 && p1 >= 8 * p3 && p1.toLong() * p2 <= 512L * 1024
                        else -> false
                    }
                    if (!ok) bad()
                } else if (kid != 0) bad()
                return Header(4, scheme, magic + rest, field, prefix, ByteArray(0), kid, p1, p2, p3)
            }
            else -> bad(Scf5Error.NOT_SCF5)
        }
    }

    /** Human-readable description for `inspect`. */
    fun describe(src: InputStream): String {
        val h = readHeader(src)
        val how = when (h.scheme) { 'P' -> "password"; 'S' -> "symmetric key"; else -> "public key" }
        return "legacy ENC${h.kind} ($how) - decrypt only; new files are written as SCF5"
    }

    private fun pwBytes(p: String) = Normalizer.normalize(p, Normalizer.Form.NFKC).toByteArray(Charsets.UTF_8)

    private fun deriveKey(h: Header, s: DSecret, curve: Curve25519): ByteArray = when (h.scheme) {
        'P' -> {
            val pw = (s as? DSecret.Password ?: throw Scf5Exception(Scf5Error.NO_MATCHING_RECIPIENT)).value.let(::pwBytes)
            try {
                if (h.kind == 2) SCrypt.generate(pw, h.field, 1 shl 17, 8, 1, 32)
                else if (h.kdfId == 1) SCrypt.generate(pw, h.field, 1 shl h.p1, h.p2, h.p3, 32)
                else Argon2idKdf().derive(pw, h.field, h.p1, h.p2, h.p3)
            } finally { pw.fill(0) }
        }
        'S' -> {
            val k = (s as? DSecret.Sym ?: throw Scf5Exception(Scf5Error.NO_MATCHING_RECIPIENT)).key
            if (k.size != 32) throw Scf5Exception(Scf5Error.BAD_ARGUMENT)
            Hkdf.derive(k, h.field, if (h.kind == 4) INFO_SYM4 else INFO_SYM3, 32)
        }
        else -> {
            val priv = (s as? DSecret.Priv ?: throw Scf5Exception(Scf5Error.NO_MATCHING_RECIPIENT)).key
            if (priv.size != 32) throw Scf5Exception(Scf5Error.BAD_ARGUMENT)
            val myPub = curve.x25519Base(priv)
            val shared = curve.x25519(priv, h.field)
            if (shared.all { it.toInt() == 0 }) throw Scf5Exception(Scf5Error.AUTHENTICATION_FAILED)
            try { Hkdf.derive(shared, h.field + myPub, if (h.kind == 4) INFO_PUB4 else INFO_PUB3, 32) } finally { shared.fill(0) }
        }
    }

    /** ENC4 keeps `extLen | ext` as the first plaintext bytes; strip them and remember the extension. */
    private class ExtStripper(private val dst: OutputStream) : OutputStream() {
        private var need = 1; private var gotLen = false
        private val buf = ByteArrayOutputStream()
        var ext = ""; private set
        override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)
        override fun write(b: ByteArray, off: Int, len: Int) {
            var o = off; var n = len
            while (need > 0 && n > 0) {
                val t = minOf(need, n); buf.write(b, o, t); o += t; n -= t; need -= t
                if (need == 0 && !gotLen) { gotLen = true; need = buf.toByteArray()[0].toInt() and 0xFF; buf.reset() }
                else if (need == 0) { ext = String(buf.toByteArray()); buf.reset() }
            }
            if (n > 0) dst.write(b, o, n)
        }
        override fun flush() = dst.flush()
        fun complete() { if (need != 0) bad(Scf5Error.TRUNCATED) }
    }

    /** Returns the original extension (without dot), or "" . Output must be treated as unverified until this returns. */
    fun decrypt(src: InputStream, dst: OutputStream, secret: DSecret, curve: Curve25519, hooks: Hooks = Hooks()): String {
        val h = readHeader(src)
        val key = deriveKey(h, secret, curve)
        try {
            val sink: OutputStream = if (h.kind == 4) ExtStripper(dst) else dst
            var i = 0L; var done = 0L
            var cur = readUpTo(src, CHUNK + TAG)
            while (true) {
                if (hooks.isCancelled()) throw Scf5Exception(Scf5Error.CANCELLED)
                if (cur.size < TAG) bad(Scf5Error.TRUNCATED)
                val nxt = readUpTo(src, CHUNK + TAG)
                val last = nxt.isEmpty()
                val c = Cipher.getInstance("AES/GCM/NoPadding").apply {
                    init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"),
                        GCMParameterSpec(128, h.prefix + ByteBuffer.allocate(4).putInt(i.toInt()).array()))
                    updateAAD(h.bytes + byteArrayOf(if (last) 1 else 0))
                }
                val plain = try { c.doFinal(cur) } catch (e: AEADBadTagException) { throw Scf5Exception(Scf5Error.AUTHENTICATION_FAILED, e) }
                sink.write(plain); done += plain.size; hooks.onProgress?.invoke(done)
                if (last) break
                if (i == 0xFFFF_FFFFL) bad(Scf5Error.LIMIT_EXCEEDED)
                cur = nxt; i++
            }
            if (sink is ExtStripper) { sink.complete(); return sink.ext.removePrefix(".") }
            return String(h.ext).removePrefix(".")
        } finally { key.fill(0) }
    }
}
