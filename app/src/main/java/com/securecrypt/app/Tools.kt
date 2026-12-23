package com.securecrypt.app

import java.io.InputStream
import java.security.MessageDigest
import java.security.SecureRandom
import kotlin.math.ln

object Hashing {
    val ALGOS = listOf("SHA-256", "SHA-512", "SHA-1")

    fun hex(src: InputStream, algo: String): String {
        val md = MessageDigest.getInstance(algo)
        val buf = ByteArray(64 * 1024)
        while (true) {
            val r = src.read(buf)
            if (r < 0) break
            md.update(buf, 0, r)
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }

    fun hex(data: ByteArray, algo: String): String =
        MessageDigest.getInstance(algo).digest(data).joinToString("") { "%02x".format(it) }

    /** مقارنة بصمتين متجاهلةً المسافات والفواصل وحالة الأحرف. */
    fun same(a: String, b: String): Boolean {
        fun norm(s: String) = s.filter { it.isLetterOrDigit() }.lowercase()
        val x = norm(a); val y = norm(b)
        return x.isNotEmpty() && x == y
    }
}

object PasswordTools {
    private const val LOWER = "abcdefghijklmnopqrstuvwxyz"
    private const val UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    private const val DIGITS = "0123456789"
    private const val SYMBOLS = "!@#\$%^&*()-_=+[]{};:,.?/"
    private val rnd = SecureRandom()

    class Strength(val bits: Int, val level: Int)   // level: 0..4

    private val LABEL_KEYS = listOf("strength_0", "strength_1", "strength_2", "strength_3", "strength_4")
    val LABELS: List<String> get() = LABEL_KEYS.map { Err.msg(it) }

    /** تقدير تقريبي لعدد بتات الإنتروبيا (ليس ضماناً). */
    fun strength(pw: String): Strength {
        if (pw.isEmpty()) return Strength(0, 0)
        var pool = 0
        if (pw.any { it in LOWER }) pool += 26
        if (pw.any { it in UPPER }) pool += 26
        if (pw.any { it in DIGITS }) pool += 10
        if (pw.any { it in SYMBOLS || (it.code < 128 && !it.isLetterOrDigit()) }) pool += 33
        if (pw.any { it.code >= 128 }) pool += 100
        if (pool == 0) pool = 10
        val distinct = pw.toSet().size
        val eff = distinct + (pw.length - distinct) * 0.3
        val bits = (eff * ln(pool.toDouble()) / ln(2.0)).toInt()
        val level = when {
            bits < 28 -> 0
            bits < 40 -> 1
            bits < 60 -> 2
            bits < 80 -> 3
            else -> 4
        }
        return Strength(bits, level)
    }

    fun generate(length: Int, lower: Boolean, upper: Boolean, digits: Boolean, symbols: Boolean): String {
        val sets = buildList {
            if (lower) add(LOWER); if (upper) add(UPPER); if (digits) add(DIGITS); if (symbols) add(SYMBOLS)
        }
        if (sets.isEmpty()) throw AppError("pwgen_choose_one_type")
        if (length < sets.size) throw AppError("pwgen_length_too_short")
        val all = sets.joinToString("")
        val chars = ArrayList<Char>(length)
        for (s in sets) chars.add(s[rnd.nextInt(s.length)])          // حرف على الأقل من كل نوع
        while (chars.size < length) chars.add(all[rnd.nextInt(all.length)])
        for (i in chars.size - 1 downTo 1) {                           // خلط Fisher–Yates
            val j = rnd.nextInt(i + 1)
            val t = chars[i]; chars[i] = chars[j]; chars[j] = t
        }
        return chars.joinToString("")
    }
}
