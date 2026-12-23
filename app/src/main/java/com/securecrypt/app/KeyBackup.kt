package com.securecrypt.app

import java.util.Base64

/**
 * نسخة احتياطية مشفّرة لحلقة المفاتيح (تُستعاد على جهاز آخر).
 * المحتوى: سطر "SCKEYRING1" ثم سطر لكل مفتاح: name(b64)|KIND|pub(b64)|secret(b64)،
 * ثم يُشفَّر كله بكلمة سر (ENC4: Argon2id + AES-256-GCM) فلا يظهر حتى عدد المفاتيح أو أسماؤها.
 */
object KeyBackup {
    class Item(val name: String, val kind: String, val pub: ByteArray?, val secret: ByteArray?)

    private const val MAGIC = "SCKEYRING1"
    private val KINDS = setOf("PAIR", "SYMMETRIC", "CONTACT")
    private fun bad(): Nothing = throw AppError("backup_corrupt_or_foreign")

    private fun b64(b: ByteArray?) = if (b == null) "" else Base64.getEncoder().encodeToString(b)
    private fun unb64(s: String): ByteArray? = if (s.isEmpty()) null else Base64.getDecoder().decode(s)

    fun pack(items: List<Item>, password: String): ByteArray {
        if (password.length < Crypto.MIN_PASSWORD) throw AppError("backup_password_too_short", Crypto.MIN_PASSWORD)
        val sb = StringBuilder(MAGIC).append('\n')
        for (i in items) {
            sb.append(b64(i.name.toByteArray(Charsets.UTF_8))).append('|').append(i.kind).append('|')
                .append(b64(i.pub)).append('|').append(b64(i.secret)).append('\n')
        }
        return Crypto.encryptBytesScf5(sb.toString().toByteArray(Charsets.UTF_8), EncSecret.Password(password))
    }

    fun unpack(data: ByteArray, password: String): List<Item> {
        val text = String(Crypto.decryptBytes(data, password), Charsets.UTF_8)
        val lines = text.split('\n').filter { it.isNotEmpty() }
        if (lines.isEmpty() || lines[0] != MAGIC) bad()
        return lines.drop(1).map { l ->
            try {
                val p = l.split('|')
                if (p.size != 4 || p[1] !in KINDS) bad()
                val pub = unb64(p[2]); val sec = unb64(p[3])
                val kind = p[1]
                val ok = when (kind) {
                    "PAIR" -> pub?.size == Crypto.KEY_LEN && sec?.size == Crypto.KEY_LEN
                    "SYMMETRIC" -> pub == null && sec?.size == Crypto.KEY_LEN
                    else -> pub?.size == Crypto.KEY_LEN && sec == null
                }
                if (!ok) bad()
                Item(String(unb64(p[0]) ?: ByteArray(0), Charsets.UTF_8), kind, pub, sec)
            } catch (e: IllegalArgumentException) { bad() }
        }
    }
}
