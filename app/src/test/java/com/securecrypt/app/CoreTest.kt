package com.securecrypt.app

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.security.GeneralSecurityException
import java.util.Random

/** اختبارات وحدة (JVM) للنواة: لا تحتاج جهازاً أو محاكياً. شغّلها بـ ./gradlew test */
class CoreTest {

    private fun bytes(n: Int, seed: Long = 1): ByteArray = ByteArray(n).also { Random(seed).nextBytes(it) }

    private inline fun <reified T : Throwable> expect(block: () -> Unit) {
        try {
            block()
        } catch (e: Throwable) {
            if (e is T) return
            fail("توقّعنا ${T::class.java.simpleName} لكن حدث ${e::class.java.simpleName}: ${e.message}")
        }
        fail("توقّعنا ${T::class.java.simpleName} ولم يحدث شيء")
    }

    // ---------- التشفير ----------

    @Test
    fun password_text_and_wrong_password() {
        val enc = Crypto.encryptText("مرحباً SecureCrypt", "correct horse battery")
        assertEquals("مرحباً SecureCrypt", Crypto.decryptText(enc, "correct horse battery"))
        expect<GeneralSecurityException> { Crypto.decryptText(enc, "wrong password!!") }
    }

    @Test
    fun symmetric_key_roundtrip_and_errors() {
        val key = Crypto.newSymKey()
        val data = bytes(5000)
        val blob = Crypto.encryptBytes(data, EncSecret.SymKey(key))
        assertEquals(Scheme.SYMMETRIC, Crypto.schemeOf(blob))
        assertArrayEquals(data, Crypto.decryptBytes(blob, DecSecret.SymKey(key)))
        expect<GeneralSecurityException> { Crypto.decryptBytes(blob, DecSecret.SymKey(Crypto.newSymKey())) }
        expect<IllegalStateException> { Crypto.decryptBytes(blob, DecSecret.Password("whatever-pass")) }
    }

    @Test
    fun public_key_roundtrip_and_errors() {
        val priv = Crypto.newPrivateKey()
        val pub = Crypto.publicOf(priv)
        val data = bytes(3000, 7)
        val blob = Crypto.encryptBytes(data, EncSecret.PublicKey(pub))
        assertEquals(Scheme.PUBLIC_KEY, Crypto.schemeOf(blob))
        assertArrayEquals(data, Crypto.decryptBytes(blob, DecSecret.PrivateKey(priv)))
        // مفتاح خاص آخر
        expect<GeneralSecurityException> {
            Crypto.decryptBytes(blob, DecSecret.PrivateKey(Crypto.newPrivateKey()))
        }
        // كل تشفير مختلف حتى لنفس البيانات والمفتاح
        val blob2 = Crypto.encryptBytes(data, EncSecret.PublicKey(pub))
        assertFalse(blob.contentEquals(blob2))
    }

    @Test
    fun tamper_and_truncation_detected() {
        val key = Crypto.newSymKey()
        val blob = Crypto.encryptBytes(bytes(2000), EncSecret.SymKey(key))
        val flipped = blob.copyOf().also { it[it.size - 20] = (it[it.size - 20].toInt() xor 1).toByte() }
        expect<GeneralSecurityException> { Crypto.decryptBytes(flipped, DecSecret.SymKey(key)) }
        val hdrFlipped = blob.copyOf().also { it[10] = (it[10].toInt() xor 1).toByte() }
        expect<GeneralSecurityException> { Crypto.decryptBytes(hdrFlipped, DecSecret.SymKey(key)) }
        expect<Exception> { Crypto.decryptBytes(blob.copyOf(blob.size - 5), DecSecret.SymKey(key)) }
    }

    @Test
    fun multi_chunk_file_and_truncated_chunk() {
        val key = Crypto.newSymKey()
        val data = bytes(Crypto.CHUNK * 2 + 12345, 3)
        val out = ByteArrayOutputStream()
        Crypto.encryptStream(ByteArrayInputStream(data), out, EncSecret.SymKey(key), ".bin")
        val blob = out.toByteArray()
        assertEquals("", Crypto.peekExt(ByteArrayInputStream(blob)))   // ENC4: الامتداد مشفّر لا يظهر في الترويسة
        val back = ByteArrayOutputStream()
        assertEquals(".bin", Crypto.decryptStream(ByteArrayInputStream(blob), back, DecSecret.SymKey(key)))
        assertArrayEquals(data, back.toByteArray())
        // بتر آخر قطعة بالكامل يجب أن يُكتشف (بايت "آخر قطعة" في AAD)
        val lastChunk = 12345 + 16
        val cut = blob.copyOf(blob.size - lastChunk)
        expect<Exception> { Crypto.decryptBytes(cut, DecSecret.SymKey(key)) }
    }

    @Test
    fun empty_input_roundtrip() {
        val key = Crypto.newSymKey()
        val blob = Crypto.encryptBytes(ByteArray(0), EncSecret.SymKey(key))
        assertEquals(0, Crypto.decryptBytes(blob, DecSecret.SymKey(key)).size)
    }

    // ---------- صيغة المفاتيح ----------

    @Test
    fun key_codec_roundtrip_and_validation() {
        val priv = Crypto.newPrivateKey()
        val pub = Crypto.publicOf(priv)
        val t = KeyCodec.publicText(pub)
        assertTrue(t.startsWith("scpub1:"))
        assertArrayEquals(pub, KeyCodec.parsePublic(t))
        assertArrayEquals(pub, KeyCodec.parsePublic("# تعليق\n  $t  \n"))
        // خطأ في حرف واحد
        val bad = t.dropLast(3) + (if (t[t.length - 3] == 'A') "B" else "A") + t.takeLast(2)
        expect<IllegalStateException> { KeyCodec.decode(bad) }
        // لصق المفتاح الخاص مكان العام
        expect<IllegalStateException> { KeyCodec.parsePublic(KeyCodec.privateText(priv, null)) }
        expect<IllegalStateException> { KeyCodec.toEncrypt(KeyCodec.privateText(priv, null)) }
        // مفتاح عام لا يصلح للفك
        expect<IllegalStateException> { KeyCodec.toDecrypt(t, null) }
        assertEquals(24, KeyCodec.fingerprint(pub).length)
    }

    @Test
    fun locked_private_key_needs_password() {
        val priv = Crypto.newPrivateKey()
        val text = KeyCodec.privateText(priv, "key-protect-pass")
        assertTrue(text.startsWith("scprve1:"))
        expect<IllegalStateException> { KeyCodec.toDecrypt(text, null) }
        expect<GeneralSecurityException> { KeyCodec.toDecrypt(text, "wrong-wrong-wrong") }
        val d = KeyCodec.toDecrypt(text, "key-protect-pass") as DecSecret.PrivateKey
        assertArrayEquals(priv, d.priv)
    }

    // ---------- الإخفاء في البكسلات ----------

    private fun image(w: Int, h: Int, seed: Long = 5): IntArray {
        val r = Random(seed)
        return IntArray(w * h) { (0xFF shl 24) or (r.nextInt() and 0xFFFFFF) }
    }

    @Test
    fun pixel_stego_roundtrip_all_depths() {
        for (bpc in 1..3) {
            val px = image(64, 48)
            val orig = px.copyOf()
            val payload = bytes(PixelStego.capacity(px.size, bpc), 11 + bpc.toLong())
            PixelStego.embed(px, payload, bpc)
            assertArrayEquals("bpc=$bpc", payload, PixelStego.extract(px))
            // الألفا لم تتغير، والتغيير لا يتجاوز bpc بتات في كل قناة
            val maxDiff = (1 shl bpc) - 1
            for (i in px.indices) {
                assertEquals(0xFF, px[i] ushr 24)
                for (s in intArrayOf(0, 8, 16)) {
                    val d = Math.abs(((px[i] shr s) and 0xFF) - ((orig[i] shr s) and 0xFF))
                    assertTrue(d <= maxDiff)
                }
            }
        }
    }

    @Test
    fun pixel_stego_capacity_and_empty_image() {
        val px = image(40, 40)
        assertEquals((1600 - 24) * 3 / 8, PixelStego.capacity(px.size, 1))
        expect<IllegalStateException> { PixelStego.embed(px, ByteArray(PixelStego.capacity(px.size, 1) + 1), 1) }
        expect<IllegalStateException> { PixelStego.extract(image(40, 40, 99)) }
        expect<IllegalStateException> { PixelStego.extract(IntArray(3)) }
    }

    @Test
    fun legacy_stg1_text_images_still_readable() {
        val px = image(50, 50)
        val data = Payload.pack("نص قديم", null)
        val head = "STG1".toByteArray() + byteArrayOf(0, 0, (data.size shr 8).toByte(), data.size.toByte())
        var j = 0
        for (b in head + data) for (k in 7 downTo 0) {
            val bit = (b.toInt() shr k) and 1
            val sh = 16 - 8 * (j % 3)
            val p = j / 3
            px[p] = (px[p] and (0xFF shl sh).inv()) or (bit shl sh)
            j++
        }
        assertEquals("نص قديم", Payload.unpack(PixelStego.extract(px), null))
    }

    // ---------- الحِمل (نص/ملف) ----------

    @Test
    fun payload_file_plain_and_compressed() {
        val text = ("hello world ".repeat(500)).toByteArray()
        val p = Payload.packFile("../notes\\a.txt", text, null)
        assertTrue(p.size < text.size)                       // ضُغط
        val info = Payload.inspect(p)
        assertEquals(Kind.FILE, info.kind)
        assertEquals(null, info.scheme)
        val f = Payload.unpackFile(p, null)
        assertEquals("a.txt", f.name)
        assertArrayEquals(text, f.data)
        val rnd = bytes(2000, 9)                              // لا يُضغط
        assertArrayEquals(rnd, Payload.unpackFile(Payload.packFile("x.bin", rnd, null), null).data)
    }

    @Test
    fun payload_file_encrypted_with_public_key() {
        val priv = Crypto.newPrivateKey()
        val data = bytes(1234, 21)
        val p = Payload.packFile("secret.pdf", data, EncSecret.PublicKey(Crypto.publicOf(priv)))
        val info = Payload.inspect(p)
        assertEquals(Kind.FILE, info.kind)
        assertEquals(Scheme.PUBLIC_KEY, info.scheme)
        expect<IllegalStateException> { Payload.unpackFile(p, null) }
        expect<IllegalStateException> { Payload.unpackText(p, DecSecret.PrivateKey(priv)) }
        val f = Payload.unpackFile(p, DecSecret.PrivateKey(priv))
        assertEquals("secret.pdf", f.name)
        assertArrayEquals(data, f.data)
    }

    @Test
    fun payload_text_with_symmetric_key_and_wrong_kind() {
        val key = Crypto.newSymKey()
        val p = Payload.packText("سر", EncSecret.SymKey(key))
        assertEquals(Scheme.SYMMETRIC, Payload.inspect(p).scheme)
        assertEquals("سر", Payload.unpackText(p, DecSecret.SymKey(key)))
        expect<IllegalStateException> { Payload.unpackFile(p, DecSecret.SymKey(key)) }
    }

    @Test
    fun file_hidden_end_to_end_in_image() {
        val px = image(200, 200)
        val key = Crypto.newSymKey()
        val data = bytes(6000, 31)
        PixelStego.embed(px, Payload.packFile("photo.jpg", data, EncSecret.SymKey(key)), 2)
        val f = Payload.unpackFile(PixelStego.extract(px), DecSecret.SymKey(key))
        assertEquals("photo.jpg", f.name)
        assertArrayEquals(data, f.data)
    }

    @Test
    fun text_stego_roundtrip_with_key() {
        val key = Crypto.newSymKey()
        val hidden = TextStego.hide("محمد", "أحمد", EncSecret.SymKey(key))
        assertEquals(Scheme.SYMMETRIC, TextStego.inspect(hidden).scheme)
        assertEquals("أحمد", TextStego.reveal(hidden, DecSecret.SymKey(key)))
        assertEquals("أحمد", TextStego.reveal(TextStego.hide("محمد", "أحمد", null as EncSecret?), null as DecSecret?))
        expect<IllegalStateException> { TextStego.reveal("نص عادي", null as DecSecret?) }
    }

    // ---------- أدوات ----------

    @Test
    fun hashing_known_vector_and_compare() {
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            Hashing.hex("abc".toByteArray(), "SHA-256")
        )
        assertTrue(Hashing.same("BA78 16BF-8F01", "ba7816bf8f01"))
        assertFalse(Hashing.same("", ""))
    }

    @Test
    fun password_generator_and_strength() {
        repeat(50) {
            val p = PasswordTools.generate(12, lower = true, upper = true, digits = true, symbols = true)
            assertEquals(12, p.length)
            assertTrue(p.any { it.isLowerCase() } && p.any { it.isUpperCase() } && p.any { it.isDigit() })
        }
        expect<IllegalStateException> { PasswordTools.generate(10, false, false, false, false) }
        val weak = PasswordTools.strength("aaaaaaaaaa")
        val strong = PasswordTools.strength(PasswordTools.generate(24, true, true, true, true))
        assertTrue(weak.bits < strong.bits)
        assertTrue(weak.level < strong.level)
    }

    // ---------- متجهات إجابة معروفة (Known-Answer) ----------
    // وُلِّدت بتنفيذ مستقل بلغة Python (مكتبة cryptography: scrypt + HKDF + X25519 + AES-GCM) وفق مواصفة الصيغ في Crypto.kt.
    // تثبت أن الصيغة على الأسلاك مطابقة للمواصفة، لا أن التطبيق يقرأ ما كتبه هو فقط.
    // لإثبات التوافق مع نسخة الحاسوب فعلياً: شفّر ملفاً صغيراً هناك بكلمة سر معروفة وألصق ناتجه (hex) في اختبار مشابه.

    private fun hex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    private val KAT_PLAIN = "SecureCrypt KAT ✓ مرحبا".toByteArray(Charsets.UTF_8)
    private val KAT_ENC2 = "454e4332101112131415161718191a1b1c1d1e1f30313233343536370374787464db62cb71dd94b7f5d35fe9552f554b738c3f646cce4e0c76d5256ea5cd4add878f65ad2d367a57ae5ce268b24c"
    private val KAT_ENC3_SYM = "454e433301606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f303132333435363703747874a121e0109155dd0d03dc2d0146da739670d30a62770b81a9ec2a5648559cfd54ddec08e1a97c5ae17a81cf087000"
    private val KAT_ENC3_PUB = "454e433302605a725d2a4adfeeb1a29e17edd621c1b7593ee8cdbc44ac6c4ab6e2f805d23c303132333435363703747874a94ecfaef436dbb224d9cbd2d85cfb177800e9ab03dfdfa777b10a86652f426036accd2ec5450790644dfb3ab89e"
    private val KAT_SYM_KEY = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"
    private val KAT_RECV_PRIV = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"

    @Test
    fun kat_enc2_password_from_independent_implementation() {
        val out = ByteArrayOutputStream()
        val ext = Crypto.decryptStream(ByteArrayInputStream(hex(KAT_ENC2)), out, "correct horse battery")
        assertEquals("txt", ext)
        assertArrayEquals(KAT_PLAIN, out.toByteArray())
        expect<GeneralSecurityException> { Crypto.decryptBytes(hex(KAT_ENC2), "correct horse batterY") }
    }

    @Test
    fun kat_enc3_symmetric_from_independent_implementation() {
        assertEquals(Scheme.SYMMETRIC, Crypto.schemeOf(hex(KAT_ENC3_SYM)))
        assertArrayEquals(KAT_PLAIN, Crypto.decryptBytes(hex(KAT_ENC3_SYM), DecSecret.SymKey(hex(KAT_SYM_KEY))))
    }

    @Test
    fun kat_enc3_public_key_from_independent_implementation() {
        assertEquals(Scheme.PUBLIC_KEY, Crypto.schemeOf(hex(KAT_ENC3_PUB)))
        assertArrayEquals(KAT_PLAIN, Crypto.decryptBytes(hex(KAT_ENC3_PUB), DecSecret.PrivateKey(hex(KAT_RECV_PRIV))))
    }


    @Test
    fun stream_reader_handles_zero_length_reads_without_hanging_or_losing_data() {
        val key = Crypto.newSymKey()
        val plain = bytes(4097, 991)
        val source = object : InputStream() {
            private val delegate = ByteArrayInputStream(plain)
            private var first = true
            override fun read(): Int = delegate.read()
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (first) {
                    first = false
                    return 0 // legal InputStream behavior for some wrappers
                }
                return delegate.read(b, off, len)
            }
        }
        val encrypted = ByteArrayOutputStream()
        Crypto.encryptStream(source, encrypted, EncSecret.SymKey(key))
        assertArrayEquals(plain, Crypto.decryptBytes(encrypted.toByteArray(), DecSecret.SymKey(key)))
    }

    @Test
    fun multi_chunk_and_exact_chunk_boundary_roundtrip() {
        val key = Crypto.newSymKey()
        for (n in intArrayOf(0, 1, Crypto.CHUNK - 1, Crypto.CHUNK, Crypto.CHUNK + 1, 2 * Crypto.CHUNK)) {
            val data = bytes(n, n.toLong())
            assertArrayEquals(data, Crypto.decryptBytes(Crypto.encryptBytes(data, EncSecret.SymKey(key)), DecSecret.SymKey(key)))
        }
    }

    // ---------- ENC4 ----------

    private val KAT_ENC4_PW = "454e43340302000004000000000200000001101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30313233343536372fdf047b329106ed3ae05556d89365ab579107012524497fb2e0caed2f44a52a56abe1105d60aed7d9e2bd0dd81fefeada893d"
    private val KAT_ENC4_SYM = "454e43340100000000000000000000000000101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334353637b3fd3fe6a9f5ea3353fc4996587e1c1c67e8d7039daa96337d5fdce30e8f724e381620ffcc827269fee1f8c3886927d686517b"

    @Test
    fun kat_enc4_argon2id_and_symmetric_from_independent_implementation() {
        assertEquals(Scheme.PASSWORD, Crypto.schemeOf(hex(KAT_ENC4_PW)))
        val out = ByteArrayOutputStream()
        val ext = Crypto.decryptStream(ByteArrayInputStream(hex(KAT_ENC4_PW)), out, "correct horse battery")
        assertEquals(".txt", ext)
        assertArrayEquals(KAT_PLAIN, out.toByteArray())
        expect<GeneralSecurityException> { Crypto.decryptBytes(hex(KAT_ENC4_PW), "correct horse batterY") }
        val out2 = ByteArrayOutputStream()
        assertEquals(".txt", Crypto.decryptStream(ByteArrayInputStream(hex(KAT_ENC4_SYM)), out2, DecSecret.SymKey(hex(KAT_SYM_KEY))))
        assertArrayEquals(KAT_PLAIN, out2.toByteArray())
    }

    @Test
    fun enc4_roundtrip_all_schemes_and_extension_is_hidden() {
        val data = bytes(Crypto.CHUNK + 777, 11)
        val priv = Crypto.newPrivateKey()
        val key = Crypto.newSymKey()
        val cases = listOf(
            EncSecret.Password("a-long-password-1") to DecSecret.Password("a-long-password-1"),
            EncSecret.SymKey(key) to DecSecret.SymKey(key),
            EncSecret.PublicKey(Crypto.publicOf(priv)) to DecSecret.PrivateKey(priv)
        )
        for ((e, d) in cases) {
            val out = ByteArrayOutputStream()
            Crypto.encryptLegacy(ByteArrayInputStream(data), out, e, ".secret-ext")
            val blob = out.toByteArray()
            assertTrue(String(blob, Charsets.ISO_8859_1).startsWith("ENC4"))
            assertFalse("الامتداد يجب ألا يظهر", String(blob, Charsets.ISO_8859_1).contains(".secret-ext"))
            val info = Crypto.peek(ByteArrayInputStream(blob))
            assertTrue(info.extHidden); assertEquals("", info.ext)
            val back = ByteArrayOutputStream()
            assertEquals(".secret-ext", Crypto.decryptStream(ByteArrayInputStream(blob), back, d))
            assertArrayEquals(data, back.toByteArray())
        }
    }

    @Test
    fun enc4_empty_ext_and_empty_data() {
        val key = Crypto.newSymKey()
        val blob = Crypto.encryptBytes(ByteArray(0), EncSecret.SymKey(key))
        val back = ByteArrayOutputStream()
        assertEquals("", Crypto.decryptStream(ByteArrayInputStream(blob), back, DecSecret.SymKey(key)))
        assertEquals(0, back.size())
    }

    @Test
    fun enc4_every_header_byte_is_authenticated() {
        val key = Crypto.newSymKey()
        val blob = Crypto.encryptBytes(bytes(500), EncSecret.SymKey(key))
        for (i in 0 until 58) {
            val t = blob.copyOf(); t[i] = (t[i].toInt() xor 1).toByte()
            expect<Exception> { Crypto.decryptBytes(t, DecSecret.SymKey(key)) }
        }
    }

    @Test
    fun enc4_rejects_dangerous_kdf_params() {
        // نعدّل ذاكرة Argon2 داخل الترويسة إلى 2 GiB: يجب الرفض قبل أي اشتقاق
        val blob = hex(KAT_ENC4_PW)
        val t = blob.copyOf()
        t[6] = 0x7f
        val start = System.nanoTime()
        expect<IllegalStateException> { Crypto.decryptBytes(t, "correct horse battery") }
        assertTrue((System.nanoTime() - start) / 1_000_000 < 2000)
    }

    @Test
    fun enc4_rejects_scrypt_parameters_that_exceed_resource_budget() {
        val blob = hex(KAT_ENC4_PW)
        val t = blob.copyOf()
        t[5] = 1 // scrypt
        // log2(N)=18, r=16, p=8: تتجاوز سقف الذاكرة والعمل المسموح.
        java.nio.ByteBuffer.wrap(t, 6, 12).putInt(18).putInt(16).putInt(8)
        val start = System.nanoTime()
        expect<IllegalStateException> { Crypto.decryptBytes(t, "correct horse battery") }
        assertTrue((System.nanoTime() - start) / 1_000_000 < 2000)
    }

    @Test
    fun legacy_password_option_writes_enc2() {
        val blob = Crypto.encryptBytes("x".toByteArray(), EncSecret.Password("long-enough-pass", legacy = true))
        assertTrue(String(blob, Charsets.ISO_8859_1).startsWith("ENC2"))
        assertEquals("x", String(Crypto.decryptBytes(blob, "long-enough-pass")))
    }

    @Test
    fun enc4_truncation_and_chunk_reorder_detected() {
        val key = Crypto.newSymKey()
        val blob = Crypto.encryptBytes(bytes(Crypto.CHUNK * 3, 5), EncSecret.SymKey(key))
        val hdr = 58; val c = Crypto.CHUNK + 16
        // حذف القطعة الأخيرة
        expect<Exception> { Crypto.decryptBytes(blob.copyOf(blob.size - (blob.size - hdr - 3 * c).let { if (it > 0) it else c }), DecSecret.SymKey(key)) }
        // تبديل قطعتين
        val sw = blob.copyOf()
        System.arraycopy(blob, hdr + c, sw, hdr, c); System.arraycopy(blob, hdr, sw, hdr + c, c)
        expect<GeneralSecurityException> { Crypto.decryptBytes(sw, DecSecret.SymKey(key)) }
    }

    // ---------- STG3 (إخفاء موزَّع بمفتاح) ----------

    private val SK = ByteArray(32) { (it * 7 + 3).toByte() }

    @Test
    fun perm_is_a_bijection_for_various_sizes() {
        for (n in longArrayOf(1, 2, 3, 7, 100, 1000, 4097, 30001)) {
            val p = PixelStego.Perm(SK, n)
            val seen = BooleanArray(n.toInt())
            for (i in 0 until n.toInt()) {
                val v = p.at(i)
                assertTrue("n=$n v=$v", v in 0 until n.toInt())
                assertFalse("تكرار n=$n", seen[v]); seen[v] = true
            }
        }
    }

    @Test
    fun perm_depends_on_key() {
        val a = PixelStego.Perm(SK, 5000); val b = PixelStego.Perm(ByteArray(32) { 9 }, 5000)
        var same = 0
        for (i in 0 until 5000) if (a.at(i) == b.at(i)) same++
        assertTrue("same=$same", same < 50)
    }

    @Test
    fun keyed_stego_roundtrip_all_depths_incl_full_capacity() {
        for (bpc in 1..3) {
            val px = image(64, 48)
            val orig = px.copyOf()
            val payload = bytes(PixelStego.capacity(px.size, bpc), 40 + bpc.toLong())
            PixelStego.embedKeyed(px, payload, bpc, SK)
            assertArrayEquals("bpc=$bpc", payload, PixelStego.extractKeyed(px, SK))
            val maxDiff = if (bpc == 1) 1 else (1 shl bpc) - 1
            for (i in px.indices) {
                assertEquals(0xFF, px[i] ushr 24)
                for (s in intArrayOf(0, 8, 16))
                    assertTrue(Math.abs(((px[i] shr s) and 0xFF) - ((orig[i] shr s) and 0xFF)) <= maxDiff)
            }
        }
    }

    @Test
    fun keyed_stego_odd_lengths_and_extreme_pixels() {
        for (bpc in 1..3) for (len in intArrayOf(1, 2, 3, 5, 13, 101)) {
            val px = IntArray(40 * 40) { if (it % 2 == 0) 0xFF000000.toInt() else 0xFFFFFFFF.toInt() }   // قنوات 0 و255
            val payload = bytes(len, len.toLong())
            PixelStego.embedKeyed(px, payload, bpc, SK)
            assertArrayEquals("bpc=$bpc len=$len", payload, PixelStego.extractKeyed(px, SK))
        }
    }

    @Test
    fun keyed_stego_wrong_key_and_plain_image_find_nothing() {
        val px = image(64, 64)
        PixelStego.embedKeyed(px, bytes(300, 2), 1, SK)
        expect<IllegalStateException> { PixelStego.extractKeyed(px, ByteArray(32) { 1 }) }
        expect<IllegalStateException> { PixelStego.extractKeyed(image(64, 64, 77), SK) }
        expect<IllegalStateException> { PixelStego.extract(px) }           // لا ترويسة STG ظاهرة
        expect<IllegalStateException> { PixelStego.extractKeyed(IntArray(10), SK) }
    }

    @Test
    fun keyed_stego_spreads_over_whole_image_and_flips_about_half_the_touched_lsbs() {
        val w = 200; val h = 200
        val px = image(w, h)
        val orig = px.copyOf()
        val payload = bytes(PixelStego.capacity(px.size, 1) / 10, 3)    // 10% من السعة
        PixelStego.embedKeyed(px, payload, 1, SK)
        val quarters = IntArray(4)
        var changed = 0
        for (i in px.indices) if (px[i] != orig[i]) { changed++; quarters[i * 4 / px.size]++ }
        // تتوزع التغييرات على الأرباع الأربعة بتقارب
        for (q in quarters) assertTrue("quarters=${quarters.toList()}", q > changed / 4 * 0.8 && q < changed / 4 * 1.2)
        // المطابقة ±1: نصف البتات تقريباً تحتاج تغييراً
        val bitsWritten = payload.size * 8 + 72
        val flips = (0 until px.size * 3).count { c -> val sh = 16 - 8 * (c % 3); ((px[c / 3] ushr sh) and 0xFF) != ((orig[c / 3] ushr sh) and 0xFF) }
        assertTrue("flips=$flips of $bitsWritten", flips > bitsWritten * 0.4 && flips < bitsWritten * 0.6)
    }

    @Test
    fun stego_key_per_secret_type_matches_between_sides() {
        val pw = "correct horse battery"
        assertArrayEquals(Crypto.stegoKey(EncSecret.Password(pw)), Crypto.stegoKey(DecSecret.Password(pw)))
        assertFalse(Crypto.stegoKey(EncSecret.Password(pw)).contentEquals(Crypto.stegoKey(EncSecret.Password(pw + "x"))))
        val k = Crypto.newSymKey()
        assertArrayEquals(Crypto.stegoKey(EncSecret.SymKey(k)), Crypto.stegoKey(DecSecret.SymKey(k)))
        val priv = Crypto.newPrivateKey()
        assertArrayEquals(Crypto.stegoKey(EncSecret.PublicKey(Crypto.publicOf(priv))), Crypto.stegoKey(DecSecret.PrivateKey(priv)))
    }

    @Test
    fun keyed_stego_end_to_end_with_encrypted_payload() {
        val priv = Crypto.newPrivateKey()
        val enc = EncSecret.PublicKey(Crypto.publicOf(priv))
        val payload = Payload.packFile("a.bin", bytes(500, 8), enc)
        val px = image(100, 100)
        PixelStego.embedKeyed(px, payload, 2, Crypto.stegoKey(enc))
        val dec = DecSecret.PrivateKey(priv)
        val got = PixelStego.extractKeyed(px, Crypto.stegoKey(dec))
        assertEquals(Scheme.PUBLIC_KEY, Payload.inspect(got).scheme)
        assertArrayEquals(bytes(500, 8), Payload.unpackFile(got, dec).data)
    }

    // ---------- نسخة المفاتيح الاحتياطية ----------

    @Test
    fun key_backup_roundtrip_and_hides_names() {
        val priv = Crypto.newPrivateKey(); val sym = Crypto.newSymKey(); val other = Crypto.publicOf(Crypto.newPrivateKey())
        val items = listOf(
            KeyBackup.Item("مفتاحي الشخصي", "PAIR", Crypto.publicOf(priv), priv),
            KeyBackup.Item("shared", "SYMMETRIC", null, sym),
            KeyBackup.Item("Sofyen", "CONTACT", other, null)
        )
        val blob = KeyBackup.pack(items, "backup-pass-123")
        assertEquals(Scheme.PASSWORD, Crypto.schemeOf(blob))
        assertFalse(String(blob, Charsets.ISO_8859_1).contains("Sofyen"))
        val back = KeyBackup.unpack(blob, "backup-pass-123")
        assertEquals(3, back.size)
        assertEquals("مفتاحي الشخصي", back[0].name); assertArrayEquals(priv, back[0].secret); assertArrayEquals(Crypto.publicOf(priv), back[0].pub)
        assertArrayEquals(sym, back[1].secret); assertEquals(null, back[1].pub)
        assertArrayEquals(other, back[2].pub); assertEquals(null, back[2].secret)
        expect<GeneralSecurityException> { KeyBackup.unpack(blob, "wrong-pass-1234") }
        expect<IllegalStateException> { KeyBackup.pack(items, "short") }
    }

    @Test
    fun key_backup_rejects_foreign_or_malformed_content() {
        // ملف مشفّر صحيح لكنه ليس نسخة مفاتيح
        val notBackup = Crypto.encryptBytes("hello".toByteArray(), "backup-pass-123")
        expect<IllegalStateException> { KeyBackup.unpack(notBackup, "backup-pass-123") }
        // سطر بطول مفتاح خاطئ
        val bad = Crypto.encryptBytes("SCKEYRING1\nYQ==|PAIR|AAAA|AAAA\n".toByteArray(), "backup-pass-123")
        expect<IllegalStateException> { KeyBackup.unpack(bad, "backup-pass-123") }
        val badKind = Crypto.encryptBytes("SCKEYRING1\nYQ==|EVIL||\n".toByteArray(), "backup-pass-123")
        expect<IllegalStateException> { KeyBackup.unpack(badKind, "backup-pass-123") }
    }

    // ---------- SCF5 مدمج في Crypto (الافتراضي للتشفير الجديد) ----------

    private fun scf5Blob(data: ByteArray, secret: EncSecret, ext: String = ""): ByteArray {
        val out = ByteArrayOutputStream()
        Crypto.encryptStream(ByteArrayInputStream(data), out, secret, ext)
        return out.toByteArray()
    }

    @Test
    fun scf5_is_default_and_roundtrips_all_secret_types() {
        val data = bytes(4000, 11)
        val key = Crypto.newSymKey()
        val priv = Crypto.newPrivateKey()
        val cases = listOf(
            Triple(EncSecret.Password("correct horse battery"), DecSecret.Password("correct horse battery"), Scheme.PASSWORD),
            Triple(EncSecret.SymKey(key), DecSecret.SymKey(key), Scheme.SYMMETRIC),
            Triple(EncSecret.PublicKey(Crypto.publicOf(priv)), DecSecret.PrivateKey(priv), Scheme.PUBLIC_KEY)
        )
        for ((e, d, scheme) in cases) {
            val blob = scf5Blob(data, e)
            assertEquals("SCF5", String(blob.copyOf(4), Charsets.US_ASCII))
            assertEquals(scheme, Crypto.schemeOf(blob))
            assertArrayEquals(data, Crypto.decryptBytes(blob, d))
        }
    }

    @Test
    fun scf5_extension_roundtrip_and_tamper_and_wrong_key() {
        val key = Crypto.newSymKey()
        val data = bytes(Crypto.CHUNK + 777, 12)
        val blob = scf5Blob(data, EncSecret.SymKey(key), ".png")
        val back = ByteArrayOutputStream()
        assertEquals(".png", Crypto.decryptStream(ByteArrayInputStream(blob), back, DecSecret.SymKey(key)))
        assertArrayEquals(data, back.toByteArray())
        val flipped = blob.copyOf().also { it[it.size - 20] = (it[it.size - 20].toInt() xor 1).toByte() }
        expect<GeneralSecurityException> { Crypto.decryptBytes(flipped, DecSecret.SymKey(key)) }
        expect<GeneralSecurityException> { Crypto.decryptBytes(blob, DecSecret.SymKey(Crypto.newSymKey())) }
        expect<Exception> { Crypto.decryptBytes(blob.copyOf(blob.size - 5), DecSecret.SymKey(key)) }
    }

    @Test
    fun scf5_text_roundtrip_and_scheme_detection() {
        val key = Crypto.newSymKey()
        val enc = Crypto.encryptText("مرحباً SCF5", EncSecret.SymKey(key))
        assertEquals(Scheme.SYMMETRIC, Crypto.schemeOfText(enc))
        assertEquals("مرحباً SCF5", Crypto.decryptText(enc, DecSecret.SymKey(key)))
    }

    @Test
    fun legacy_enc4_files_still_decrypt_after_scf5_became_default() {
        val key = Crypto.newSymKey()
        val data = bytes(3000, 13)
        val out = ByteArrayOutputStream()
        Crypto.encryptLegacy(ByteArrayInputStream(data), out, EncSecret.SymKey(key), ".txt")
        val blob = out.toByteArray()
        assertEquals("ENC4", String(blob.copyOf(4), Charsets.US_ASCII))
        val back = ByteArrayOutputStream()
        assertEquals(".txt", Crypto.decryptStream(ByteArrayInputStream(blob), back, DecSecret.SymKey(key)))
        assertArrayEquals(data, back.toByteArray())
    }

    @Test
    fun legacy_flag_still_produces_enc2() {
        val blob = scf5Blob(bytes(100, 14), EncSecret.Password("long enough pw", legacy = true))
        assertEquals("ENC2", String(blob.copyOf(4), Charsets.US_ASCII))
    }

    @Test
    fun scf5_cancellation_stops_encryption_and_decryption() {
        val key = Crypto.newSymKey()
        val data = bytes(Crypto.CHUNK * 3, 15)
        expect<IllegalStateException> {
            Crypto.encryptStream(ByteArrayInputStream(data), ByteArrayOutputStream(), EncSecret.SymKey(key), "",
                com.securecrypt.core.Hooks(isCancelled = { true }))
        }
        val blob = scf5Blob(data, EncSecret.SymKey(key))
        expect<IllegalStateException> {
            Crypto.decryptStream(ByteArrayInputStream(blob), ByteArrayOutputStream(), DecSecret.SymKey(key),
                com.securecrypt.core.Hooks(isCancelled = { true }))
        }
    }

    @Test
    fun key_backup_uses_scf5_and_roundtrips() {
        val items = listOf(KeyBackup.Item("a", "SYMMETRIC", null, bytes(32, 16)))
        val blob = KeyBackup.pack(items, "backup password 1")
        assertEquals("SCF5", String(blob.copyOf(4), Charsets.US_ASCII))
        val back = KeyBackup.unpack(blob, "backup password 1")
        assertEquals("a", back[0].name)
        assertArrayEquals(items[0].secret, back[0].secret)
        expect<GeneralSecurityException> { KeyBackup.unpack(blob, "wrong password 12") }
    }
}
