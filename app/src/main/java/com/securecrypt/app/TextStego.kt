package com.securecrypt.app

/**
 * إخفاء نص داخل نص: كل بت يُمثَّل برمز غير مرئي.
 * استُخدم U+200B و U+2060 (وليس ZWNJ/ZWJ) كي لا ينكسر اتصال الحروف العربية.
 * يمكن حماية النص المخفي بكلمة سر أو بمفتاح (عام/سري).
 */
object TextStego {
    private const val Z0 = '​'
    private const val Z1 = '⁠'

    fun hide(cover: String, secret: String, enc: EncSecret?): String {
        val payload = Payload.packText(secret, enc)
        val sb = StringBuilder()
        for (b in payload) for (k in 7 downTo 0)
            sb.append(if (((b.toInt() shr k) and 1) == 1) Z1 else Z0)
        val cps = cover.codePointCount(0, cover.length)
        val idx = cover.offsetByCodePoints(0, cps / 2) // في منتصف الكلمة
        return cover.substring(0, idx) + sb + cover.substring(idx)
    }

    private fun bytesOf(text: String): ByteArray {
        val bits = text.filter { it == Z0 || it == Z1 }
        if (bits.isEmpty()) throw AppError("textstego_no_hidden")
        if (bits.length % 8 != 0) throw AppError("textstego_corrupt")
        val out = ByteArray(bits.length / 8)
        for (i in out.indices) {
            var v = 0
            for (k in 0..7) v = (v shl 1) or (if (bits[i * 8 + k] == Z1) 1 else 0)
            out[i] = v.toByte()
        }
        return out
    }

    /** طريقة حماية النص المخفي (null = غير محمي). */
    fun inspect(text: String): PayloadInfo = Payload.inspect(bytesOf(text))

    fun reveal(text: String, dec: DecSecret?): String = Payload.unpackText(bytesOf(text), dec)

    // توافق مع الإصدار السابق
    fun hide(cover: String, secret: String, pw: String?): String =
        hide(cover, secret, pw?.takeIf { it.isNotEmpty() }?.let { EncSecret.Password(it) })

    fun reveal(text: String, pw: String?): String =
        reveal(text, pw?.takeIf { it.isNotEmpty() }?.let { DecSecret.Password(it) })
}
