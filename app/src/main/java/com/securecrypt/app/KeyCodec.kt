package com.securecrypt.app

import java.security.MessageDigest
import java.util.Base64

/**
 * صيغة نصية للمفاتيح قابلة للنسخ واللصق والحفظ كملف:
 *
 *   scpub1:<base64url>    مفتاح عام   (يُشارَك بحرية)
 *   scprv1:<base64url>    مفتاح خاص   (سرّي)
 *   scprve1:<base64url>   مفتاح خاص محمي بكلمة سر
 *   sckey1:<base64url>    مفتاح سري متماثل (يُشارَك مع من تثق به فقط)
 *
 * نهاية كل مفتاح 4 بايت تحقّق (SHA-256) لاكتشاف الأخطاء عند النسخ.
 */
object KeyCodec {
    const val PUBLIC = "scpub1"
    const val PRIVATE = "scprv1"
    const val PRIVATE_LOCKED = "scprve1"
    const val SYMMETRIC = "sckey1"
    private val TYPES = setOf(PUBLIC, PRIVATE, PRIVATE_LOCKED, SYMMETRIC)

    class Parsed(val type: String, val bytes: ByteArray)

    private fun sha256(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b)

    fun encode(type: String, bytes: ByteArray): String {
        val tail = sha256(type.toByteArray(Charsets.US_ASCII) + bytes).copyOf(4)
        return type + ":" + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes + tail)
    }

    fun decode(text: String): Parsed {
        val line = text.lineSequence().map { it.trim() }.firstOrNull { it.isNotEmpty() && !it.startsWith("#") }
            ?: throw AppError("keycodec_no_key_in_text")
        val i = line.indexOf(':')
        if (i <= 0) throw AppError("keycodec_bad_format")
        val type = line.substring(0, i).lowercase()
        if (type !in TYPES) throw AppError("keycodec_unknown_type")
        val raw = try {
            Base64.getUrlDecoder().decode(line.substring(i + 1).filter { !it.isWhitespace() })
        } catch (e: IllegalArgumentException) {
            throw AppError("keycodec_corrupt_chars")
        }
        if (raw.size < 5) throw AppError("keycodec_too_short")
        val body = raw.copyOf(raw.size - 4)
        val tail = raw.copyOfRange(raw.size - 4, raw.size)
        if (!sha256(type.toByteArray(Charsets.US_ASCII) + body).copyOf(4).contentEquals(tail))
            throw AppError("keycodec_corrupt_or_truncated")
        if (type != PRIVATE_LOCKED && body.size != Crypto.KEY_LEN)
            throw AppError("keycodec_bad_length")
        return Parsed(type, body)
    }

    /** بصمة قصيرة تُستخدم للتحقق من أن المفتاح العام هو نفسه عند الطرفين. */
    fun fingerprint(pub: ByteArray): String =
        sha256(pub).copyOf(10).joinToString("") { "%02X".format(it) }.chunked(4).joinToString("-")

    // ---- تصدير ----
    fun publicText(pub: ByteArray) = encode(PUBLIC, pub)
    fun symText(key: ByteArray) = encode(SYMMETRIC, key)
    fun privateText(priv: ByteArray, password: String?): String =
        if (password.isNullOrEmpty()) encode(PRIVATE, priv)
        else encode(PRIVATE_LOCKED, Crypto.encryptBytesScf5(priv, EncSecret.Password(password)))

    /** نص ملف المفتاح (سطر تعليق + المفتاح). */
    fun fileText(label: String, keyText: String) = "# SecureCrypt $label\n$keyText\n"

    // ---- استيراد وتحويل لاستخدامه في التشفير ----

    fun toEncrypt(text: String): EncSecret {
        val p = decode(text)
        return when (p.type) {
            PUBLIC -> EncSecret.PublicKey(p.bytes)
            SYMMETRIC -> EncSecret.SymKey(p.bytes)
            else -> throw AppError("keycodec_is_private_for_encrypt")
        }
    }

    fun toDecrypt(text: String, keyPassword: String?): DecSecret {
        val p = decode(text)
        return when (p.type) {
            PRIVATE -> DecSecret.PrivateKey(p.bytes)
            PRIVATE_LOCKED -> {
                if (keyPassword.isNullOrEmpty()) throw AppError("keycodec_private_locked_need_pw")
                DecSecret.PrivateKey(Crypto.decryptBytes(p.bytes, keyPassword))
            }
            SYMMETRIC -> DecSecret.SymKey(p.bytes)
            else -> throw AppError("keycodec_is_public_for_decrypt")
        }
    }

    /** لا يُقبل لصق مفتاح خاص كمفتاح "عام" عن طريق الخطأ. */
    fun parsePublic(text: String): ByteArray {
        val p = decode(text)
        if (p.type != PUBLIC) throw AppError("keycodec_need_public")
        return p.bytes
    }
}
