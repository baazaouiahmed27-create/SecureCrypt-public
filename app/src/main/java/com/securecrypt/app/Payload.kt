package com.securecrypt.app

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream

enum class Kind { TEXT, FILE }

/** ما يحتويه الحِمل المخفي: نوعه، وطريقة حمايته (null = غير مشفّر). */
class PayloadInfo(val kind: Kind, val scheme: Scheme?)

class HiddenFile(val name: String, val data: ByteArray)

/**
 * حِمل الإخفاء: بايت علم ثم البيانات.
 *   0 = نص عادي            (متوافق مع الإصدار السابق)
 *   1 = نص مشفّر           (الإصدار السابق: ENC2؛ الآن قد يكون ENC3 أيضاً)
 *   2 = ملف عادي
 *   3 = ملف مشفّر
 *
 * حزمة الملف: flags(1: bit0=gzip) | nameLen(2) | name(utf8) | sha256(32) | body
 * (SHA-256 للبيانات الأصلية للتحقق من سلامتها بعد الاستخراج).
 */
object Payload {
    private const val TEXT_PLAIN = 0
    private const val TEXT_ENC = 1
    private const val FILE_PLAIN = 2
    private const val FILE_ENC = 3
    private const val MAX_UNPACKED = 256 * 1024 * 1024
    private const val MAX_NAME = 120

    fun packText(text: String, enc: EncSecret?): ByteArray {
        val raw = text.toByteArray(Charsets.UTF_8)
        return if (enc == null) byteArrayOf(TEXT_PLAIN.toByte()) + raw
        else byteArrayOf(TEXT_ENC.toByte()) + Crypto.encryptBytesScf5(raw, enc)
    }

    fun packFile(name: String, data: ByteArray, enc: EncSecret?): ByteArray {
        val pkg = filePackage(name, data)
        return if (enc == null) byteArrayOf(FILE_PLAIN.toByte()) + pkg
        else byteArrayOf(FILE_ENC.toByte()) + Crypto.encryptBytesScf5(pkg, enc)
    }

    fun inspect(data: ByteArray): PayloadInfo {
        if (data.isEmpty()) throw AppError("payload_no_hidden_data")
        return when (data[0].toInt()) {
            TEXT_PLAIN -> PayloadInfo(Kind.TEXT, null)
            FILE_PLAIN -> PayloadInfo(Kind.FILE, null)
            TEXT_ENC -> PayloadInfo(Kind.TEXT, schemeOfBody(data))
            FILE_ENC -> PayloadInfo(Kind.FILE, schemeOfBody(data))
            else -> throw AppError("payload_invalid")
        }
    }

    private fun schemeOfBody(data: ByteArray): Scheme = try {
        Crypto.schemeOf(data.copyOfRange(1, data.size))
    } catch (e: IllegalStateException) {
        throw AppError("payload_invalid")
    }

    private fun body(data: ByteArray, dec: DecSecret?, encrypted: Boolean): ByteArray {
        val b = data.copyOfRange(1, data.size)
        if (!encrypted) return b
        if (dec == null) throw AppError("payload_protected_need_secret")
        return Crypto.decryptBytes(b, dec)
    }

    fun unpackText(data: ByteArray, dec: DecSecret?): String {
        val info = inspect(data)
        if (info.kind != Kind.TEXT) throw AppError("payload_is_file_not_text")
        return String(body(data, dec, info.scheme != null), Charsets.UTF_8)
    }

    fun unpackFile(data: ByteArray, dec: DecSecret?): HiddenFile {
        val info = inspect(data)
        if (info.kind != Kind.FILE) throw AppError("payload_is_text_not_file")
        return parseFilePackage(body(data, dec, info.scheme != null))
    }

    // ---- توافق مع الإصدار السابق (نص + كلمة سر اختيارية) ----
    fun pack(secret: String, pw: String?): ByteArray =
        packText(secret, pw?.takeIf { it.isNotEmpty() }?.let { EncSecret.Password(it) })

    fun unpack(data: ByteArray, pw: String?): String =
        unpackText(data, pw?.takeIf { it.isNotEmpty() }?.let { DecSecret.Password(it) })

    // ---- حزمة الملف ----

    fun safeName(name: String): String {
        val n = name.substringAfterLast('/').substringAfterLast('\\')
            .filter { it >= ' ' && it !in "<>:\"|?*" }.trim().take(MAX_NAME)
        return if (n.isEmpty() || n == "." || n == "..") "file" else n
    }

    private fun filePackage(name: String, data: ByteArray): ByteArray {
        val nameB = safeName(name).toByteArray(Charsets.UTF_8)
        val hash = MessageDigest.getInstance("SHA-256").digest(data)
        val zipped = gzip(data)
        val useZip = zipped.size < data.size
        val bodyB = if (useZip) zipped else data
        return ByteBuffer.allocate(1 + 2 + nameB.size + 32 + bodyB.size)
            .put(if (useZip) 1 else 0)
            .putShort(nameB.size.toShort())
            .put(nameB).put(hash).put(bodyB)
            .array()
    }

    private fun parseFilePackage(p: ByteArray): HiddenFile {
        fun bad(): Nothing = throw AppError("payload_file_package_corrupt")
        if (p.size < 1 + 2 + 32) bad()
        val bb = ByteBuffer.wrap(p)
        val flags = bb.get().toInt()
        val nameLen = bb.short.toInt() and 0xFFFF
        if (nameLen > p.size - 35) bad()
        val nameB = ByteArray(nameLen).also(bb::get)
        val hash = ByteArray(32).also(bb::get)
        val bodyB = ByteArray(bb.remaining()).also(bb::get)
        val data = if (flags and 1 == 1) gunzip(bodyB) else bodyB
        if (!MessageDigest.getInstance("SHA-256").digest(data).contentEquals(hash))
            throw AppError("payload_integrity_failed")
        return HiddenFile(safeName(String(nameB, Charsets.UTF_8)), data)
    }

    private fun gzip(b: ByteArray): ByteArray {
        val o = ByteArrayOutputStream()
        GZIPOutputStream(o).use { it.write(b) }
        return o.toByteArray()
    }

    private fun gunzip(b: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(64 * 1024)
        try {
            GZIPInputStream(ByteArrayInputStream(b)).use { s ->
                while (true) {
                    val r = s.read(buf)
                    if (r < 0) break
                    out.write(buf, 0, r)
                    if (out.size() > MAX_UNPACKED) throw AppError("payload_too_large")
                }
            }
        } catch (e: java.io.IOException) {
            throw AppError("payload_file_package_corrupt")
        }
        return out.toByteArray()
    }
}
