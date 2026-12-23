package com.securecrypt.app

import java.security.SecureRandom
import java.util.SplittableRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * إخفاء بايتات داخل مصفوفة بكسلات ARGB بطريقة LSB (دون أي اعتماد على أندرويد).
 *
 * STG2 (الحالي):
 *   الترويسة 9 بايت عند بت واحد لكل قناة: "STG2" | bpc(1) | طول الحِمل(4)
 *   ثم الحِمل بدءاً من البكسل رقم 24 بعدد bpc بت لكل قناة لون (R,G,B).
 * STG3 (للبيانات المحمية، يلزمه مفتاح إخفاء stegoKey مشتق من كلمة السر/المفتاح):
 *   لا ترويسة ظاهرة ولا magic. مواضع القنوات تُرتَّب بتبديل شبه عشوائي مشتق من stegoKey
 *   (شبكة Feistel مع cycle-walking دون مصفوفة في الذاكرة) فتتوزع البيانات على الصورة كلها.
 *   أول 72 قناة (بت لكل قناة): [bpc|طول(4)] مقنّعة بـ HMAC + 4 بايت تحقّق، ثم الحِمل بعمق bpc.
 *   عند بت واحد لكل قناة تُستخدم المطابقة ±1 (LSB matching) بدل استبدال البت فلا يختل مدرج القيم الزوجي/الفردي.
 *   التبديل يخفي الموضع ويقلّل البصمة الإحصائية؛ سرّية المحتوى نفسه من تشفير الحِمل (ENC).
 * STG1 (القديم، نص فقط): "STG1" | طول(4) | حِمل، بت واحد لكل قناة. ما زال يُقرأ.
 */
object PixelStego {
    private val MAGIC1 = "STG1".toByteArray(Charsets.US_ASCII)
    private val MAGIC2 = "STG2".toByteArray(Charsets.US_ASCII)
    private const val H2_BYTES = 9
    const val HEADER_PIXELS = 24            // 72 بتاً / 3 قنوات
    const val MAX_BPC = 3

    private val NO_DATA get() = AppError("stego_no_data")

    /** السعة بالبايت لعدد بكسلات وعمق معيّن (بتات لكل قناة). */
    fun capacity(pixels: Int, bpc: Int = 1): Int =
        (((pixels - HEADER_PIXELS).toLong() * 3 * bpc) / 8).coerceIn(0L, Int.MAX_VALUE.toLong()).toInt()

    private fun channel(px: IntArray, c: Int): Int = (px[c / 3] ushr (16 - 8 * (c % 3))) and 0xFF

    private fun writeBytes(px: IntArray, startCh: Int, data: ByteArray, bpc: Int) {
        var bit = 0
        for (b in data) for (k in 7 downTo 0) {
            val v = (b.toInt() shr k) and 1
            val ch = startCh + bit / bpc
            val pos = bpc - 1 - (bit % bpc)
            val sh = (16 - 8 * (ch % 3)) + pos
            val p = ch / 3
            px[p] = (px[p] and (1 shl sh).inv()) or (v shl sh)
            bit++
        }
    }

    private fun readBytes(px: IntArray, startCh: Int, n: Int, bpc: Int): ByteArray {
        val out = ByteArray(n)
        var bit = 0
        for (i in 0 until n) {
            var v = 0
            for (k in 0..7) {
                val ch = startCh + bit / bpc
                val pos = bpc - 1 - (bit % bpc)
                v = (v shl 1) or ((channel(px, ch) shr pos) and 1)
                bit++
            }
            out[i] = v.toByte()
        }
        return out
    }

    /** يكتب الحِمل داخل px مباشرة. */
    fun embed(px: IntArray, payload: ByteArray, bpc: Int = 1) {
        if (bpc !in 1..MAX_BPC) throw AppError("stego_invalid_depth")
        if (payload.isEmpty()) throw AppError("stego_nothing_to_hide")
        val cap = capacity(px.size, bpc)
        if (payload.size > cap)
            throw AppError("stego_data_exceeds_capacity", payload.size, cap)
        val len = payload.size
        val header = MAGIC2 + byteArrayOf(
            bpc.toByte(), (len shr 24).toByte(), (len shr 16).toByte(), (len shr 8).toByte(), len.toByte()
        )
        writeBytes(px, 0, header, 1)
        writeBytes(px, H2_BYTES * 8, payload, bpc)
    }

    private fun int32(b: ByteArray, off: Int) =
        ((b[off].toInt() and 0xFF) shl 24) or ((b[off + 1].toInt() and 0xFF) shl 16) or
            ((b[off + 2].toInt() and 0xFF) shl 8) or (b[off + 3].toInt() and 0xFF)

    fun extract(px: IntArray): ByteArray {
        if (px.size * 3 / 8 < H2_BYTES) throw NO_DATA
        val magic = readBytes(px, 0, 4, 1)
        if (magic.contentEquals(MAGIC2)) {
            val head = readBytes(px, 0, H2_BYTES, 1)
            val bpc = head[4].toInt()
            val len = int32(head, 5)
            if (bpc !in 1..MAX_BPC || len < 1 || len > capacity(px.size, bpc)) throw NO_DATA
            return readBytes(px, H2_BYTES * 8, len, bpc)
        }
        if (magic.contentEquals(MAGIC1)) {
            val len = int32(readBytes(px, 32, 4, 1), 0)
            if (len < 1 || len > px.size * 3 / 8 - 8) throw NO_DATA
            return readBytes(px, 64, len, 1)
        }
        throw NO_DATA
    }

    // ---------------- STG3 ----------------

    private const val H3_BYTES = 9
    private const val H3_CHANNELS = H3_BYTES * 8   // 72

    private fun mac(key: ByteArray, label: String, extra: ByteArray = ByteArray(0)): ByteArray =
        Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(key, "HmacSHA256"))
            doFinal(label.toByteArray(Charsets.US_ASCII) + extra)
        }

    /** تبديل شبه عشوائي لمجال [0,n) يُحسب لكل فهرس عند الطلب (Feistel + cycle-walking). */
    class Perm(key: ByteArray, private val n: Long) {
        private val h: Int
        private val mask: Long
        private val rk = LongArray(6)

        init {
            require(n >= 1)
            var bits = 2
            while ((1L shl bits) < n) bits += 2
            h = bits / 2; mask = (1L shl h) - 1
            val k = mac(key, "perm keys")
            for (i in rk.indices) {
                var v = 0L
                for (j in 0 until 5) v = (v shl 8) or (mac(k, "r$i", byteArrayOf(j.toByte()))[0].toLong() and 0xFF)
                rk[i] = v or (1L shl 41)
            }
        }

        private fun f(r: Long, k: Long): Long {
            var z = r * -0x61c8864680b583ebL + k
            z = (z xor (z ushr 30)) * -0x40a7b892e31b1a47L
            z = (z xor (z ushr 27)) * -0x6b2fb644ecceee15L
            return (z xor (z ushr 31)) ushr 20 and mask
        }

        private fun enc(x: Long): Long {
            var l = x ushr h; var r = x and mask
            for (k in rk) { val t = r; r = l xor f(r, k); l = t }
            return (l shl h) or r
        }

        fun at(i: Int): Int {
            var x = i.toLong()
            do { x = enc(x) } while (x >= n)
            return x.toInt()
        }
    }

    private val noise = SplittableRandom(SecureRandom().nextLong())

    private fun lsbMatch(px: IntArray, ch: Int, bit: Int) {
        val sh = 16 - 8 * (ch % 3); val p = ch / 3
        val v = (px[p] ushr sh) and 0xFF
        if ((v and 1) == bit) return
        val nv = when (v) { 0 -> 1; 255 -> 254; else -> if (noise.nextBoolean()) v + 1 else v - 1 }
        px[p] = (px[p] and (0xFF shl sh).inv()) or (nv shl sh)
    }

    private fun setLow(px: IntArray, ch: Int, bits: Int, b: Int) {
        val sh = 16 - 8 * (ch % 3); val p = ch / 3
        val m = (1 shl b) - 1
        px[p] = (px[p] and (m shl sh).inv()) or (bits shl sh)
    }

    private fun headerMask(key: ByteArray) = mac(key, "header mask")
    private fun headerCheck(key: ByteArray, plain: ByteArray) = mac(key, "header check", plain).copyOf(4)

    fun embedKeyed(px: IntArray, payload: ByteArray, bpc: Int, stegoKey: ByteArray) {
        if (bpc !in 1..MAX_BPC) throw AppError("stego_invalid_depth")
        if (payload.isEmpty()) throw AppError("stego_nothing_to_hide")
        val cap = capacity(px.size, bpc)
        if (payload.size > cap)
            throw AppError("stego_data_exceeds_capacity", payload.size, cap)
        val perm = Perm(stegoKey, px.size * 3L)
        val len = payload.size
        val plain = byteArrayOf(bpc.toByte(), (len shr 24).toByte(), (len shr 16).toByte(), (len shr 8).toByte(), len.toByte())
        val m = headerMask(stegoKey)
        val header = ByteArray(H3_BYTES) { i -> if (i < 5) (plain[i].toInt() xor m[i].toInt()).toByte() else headerCheck(stegoKey, plain)[i - 5] }
        var ch = 0
        for (b in header) for (k in 7 downTo 0) lsbMatch(px, perm.at(ch++), (b.toInt() shr k) and 1)
        if (bpc == 1) {
            for (b in payload) for (k in 7 downTo 0) lsbMatch(px, perm.at(ch++), (b.toInt() shr k) and 1)
        } else {
            var acc = 0; var nb = 0
            for (b in payload) for (k in 7 downTo 0) {
                acc = (acc shl 1) or ((b.toInt() shr k) and 1); nb++
                if (nb == bpc) { setLow(px, perm.at(ch++), acc, bpc); acc = 0; nb = 0 }
            }
            if (nb > 0) setLow(px, perm.at(ch++), acc shl (bpc - nb), bpc)   // الباقي أصفار؛ يُتجاهل عند القراءة
        }
    }

    fun extractKeyed(px: IntArray, stegoKey: ByteArray): ByteArray {
        if (px.size < H3_CHANNELS) throw NO_DATA_KEYED
        val perm = Perm(stegoKey, px.size * 3L)
        var ch = 0
        val header = ByteArray(H3_BYTES)
        for (i in 0 until H3_BYTES) {
            var v = 0
            for (k in 0..7) v = (v shl 1) or (channel(px, perm.at(ch++)) and 1)
            header[i] = v.toByte()
        }
        val m = headerMask(stegoKey)
        val plain = ByteArray(5) { (header[it].toInt() xor m[it].toInt()).toByte() }
        val bpc = plain[0].toInt()
        val len = int32(plain, 1)
        val check = headerCheck(stegoKey, plain)
        var ok = true
        for (i in 0 until 4) if (check[i] != header[5 + i]) ok = false
        if (!ok || bpc !in 1..MAX_BPC || len < 1 || len > capacity(px.size, bpc)) throw NO_DATA_KEYED
        val out = ByteArray(len)
        var bit = 0
        var cur = 0; var have = 0
        for (i in 0 until len) {
            var v = 0
            for (k in 0..7) {
                if (have == 0) { cur = channel(px, perm.at(ch++)) and ((1 shl bpc) - 1); have = bpc }
                have--
                v = (v shl 1) or ((cur shr have) and 1)
                bit++
            }
            out[i] = v.toByte()
        }
        return out
    }

    private val NO_DATA_KEYED get() = AppError("stego_no_data_keyed")
}
