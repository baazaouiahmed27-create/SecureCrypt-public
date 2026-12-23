package com.securecrypt.app

import com.securecrypt.core.DecryptPolicy
import com.securecrypt.core.Hooks
import com.securecrypt.core.Scf5
import com.securecrypt.core.Scf5Error
import com.securecrypt.core.Scf5Exception
import com.securecrypt.core.Scf5Files
import com.securecrypt.core.Scf5Identity
import com.securecrypt.core.Scf5Options
import com.securecrypt.core.Scf5Recipient
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.generators.SCrypt
import org.bouncycastle.crypto.params.Argon2Parameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import java.io.BufferedInputStream
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.io.SequenceInputStream
import java.nio.ByteBuffer
import java.security.GeneralSecurityException
import java.security.SecureRandom
import java.text.Normalizer
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** طريقة حماية البيانات المشفّرة. */
enum class Scheme { PASSWORD, SYMMETRIC, PUBLIC_KEY }

/** ما يُستخدم للتشفير. */
sealed class EncSecret {
    /** legacy=true: صيغة ENC2 (scrypt) المتوافقة مع نسخة الحاسوب بدل ENC4/Argon2id. */
    class Password(val value: String, val legacy: Boolean = false) : EncSecret()
    class SymKey(val key: ByteArray) : EncSecret()
    class PublicKey(val pub: ByteArray) : EncSecret()
}

/** ما يُستخدم لفك التشفير. */
sealed class DecSecret {
    class Password(val value: String) : DecSecret()
    class SymKey(val key: ByteArray) : DecSecret()
    class PrivateKey(val priv: ByteArray) : DecSecret()
}

/** ext فارغ في ENC4 لأن الامتداد مشفّر داخل البيانات؛ يُعاد من decryptStream بعد فك التشفير. */
class EncInfo(val scheme: Scheme, val ext: String, val extHidden: Boolean = false)

/**
 * صيغتان للملفات المشفّرة، كلاهما AES-256-GCM مُقطَّع (1 ميغابايت لكل قطعة):
 *
 *  ENC2 (كلمة سر، متوافقة مع نسخة الحاسوب):
 *      "ENC2" | salt(16) | noncePrefix(8) | extLen(1) | ext
 *      المفتاح = scrypt(كلمة السر, salt)
 *
 *  ENC3 (مفاتيح):
 *      "ENC3" | mode(1) | field(32) | noncePrefix(8) | extLen(1) | ext
 *      mode=1 مفتاح سري 32 بايت: field = salt عشوائي،            المفتاح = HKDF(key, salt=field)
 *      mode=2 مفتاح عام X25519: field = المفتاح العام المؤقت للمرسل، المفتاح = HKDF(DH, salt=field||pubReceiver)
 *
 *  ENC4 (الافتراضية للتشفير الجديد، كل الطرق):
 *      "ENC4" | mode(1) | kdf(1) | p1(4) | p2(4) | p3(4) | field(32) | noncePrefix(8)
 *      mode: 1 مفتاح سري، 2 مفتاح عام، 3 كلمة سر.   field = salt أو المفتاح العام المؤقت.
 *      kdf: 0 بلا، 1 scrypt (p1=log2N, p2=r, p3=p)، 2 Argon2id (p1=ذاكرة KiB, p2=تكرارات, p3=توازي)
 *      الامتداد لا يظهر في الترويسة: أول بايتات النص الصريح هي extLen(1) | ext ثم محتوى الملف،
 *      فتُشفَّر مع أول قطعة. معاملات الـKDF في الترويسة فيمكن رفعها مستقبلاً دون كسر التوافق.
 *
 *  بعد الترويسة: قطع الشيفرة. الترويسة كاملة + بايت "آخر قطعة" تدخل في AAD،
 *  فأي تعديل أو بتر للملف يُكتشف عند فك التشفير.
 */
object Crypto {
    private val MAGIC2 = "ENC2".toByteArray(Charsets.US_ASCII)
    private val MAGIC3 = "ENC3".toByteArray(Charsets.US_ASCII)
    private val MAGIC4 = "ENC4".toByteArray(Charsets.US_ASCII)
    const val CHUNK = 1 shl 20
    private const val TAG = 16
    private const val SALT_LEN = 16
    private const val PREFIX_LEN = 8
    private const val FIELD3 = 32
    private const val FIXED2 = 4 + SALT_LEN + PREFIX_LEN + 1       // 29
    private const val FIXED3 = 4 + 1 + FIELD3 + PREFIX_LEN + 1     // 46
    private const val FIXED4 = 4 + 1 + 1 + 12 + 32 + 8             // 58
    private const val MODE_SYM: Byte = 1
    private const val MODE_PUB: Byte = 2
    private const val MODE_PW: Byte = 3
    private const val KDF_NONE: Byte = 0
    private const val KDF_SCRYPT: Byte = 1
    private const val KDF_ARGON2ID: Byte = 2
    // معاملات Argon2id للتشفير الجديد (64 MiB، 3 تكرارات)
    private const val ARGON_MEM_KIB = 64 * 1024
    private const val ARGON_ITER = 3
    private const val ARGON_LANES = 1
    // حدود قبول المعاملات القادمة من ملف غير موثوق (تمنع استنزاف الذاكرة)
    // حدود صارمة لملفات ENC4 غير الموثوقة: لا نسمح بتضخيم الذاكرة/زمن الاشتقاق عبر الترويسة.
    private const val MAX_ARGON_MEM_KIB = 128 * 1024
    private const val MAX_ARGON_ITER = 4
    private const val MAX_ARGON_LANES = 4
    private const val MAX_ARGON_COST_KIB = 512 * 1024 // memory * iterations
    private const val MAX_SCRYPT_LOGN = 18
    private const val MAX_SCRYPT_R = 8
    private const val MAX_SCRYPT_P = 2
    private const val MAX_SCRYPT_MEMORY_BYTES = 256L * 1024 * 1024
    private const val MAX_SCRYPT_WORK = 4_194_304L // N * r * p
    private const val N = 1 shl 17   // خفّضه إلى 1 shl 15 إن واجهت نقص ذاكرة (لكن سيفقد التوافق مع نسخة الحاسوب)
    private const val R = 8
    private const val P = 1
    const val MIN_PASSWORD = 10
    const val KEY_LEN = 32
    private val INFO_SYM = "SecureCrypt ENC3 sym".toByteArray(Charsets.US_ASCII)
    private val INFO_PUB = "SecureCrypt ENC3 pub".toByteArray(Charsets.US_ASCII)
    private val INFO_SYM4 = "SecureCrypt ENC4 sym".toByteArray(Charsets.US_ASCII)
    private val INFO_PUB4 = "SecureCrypt ENC4 pub".toByteArray(Charsets.US_ASCII)
    private val rnd = SecureRandom()

    private fun MSG_NOT_ENC() = AppError("enc_not_app_format")
    private fun MSG_CORRUPT() = AppError("enc_corrupt")

    private fun random(n: Int) = ByteArray(n).also(rnd::nextBytes)

    // ---------------- المفاتيح ----------------

    fun deriveKey(password: String, salt: ByteArray): ByteArray {
        val pw = Normalizer.normalize(password, Normalizer.Form.NFKC).toByteArray(Charsets.UTF_8)
        return try { SCrypt.generate(pw, salt, N, R, P, 32) } finally { pw.fill(0) }
    }

    private fun safeScryptParams(k: Kdf): Boolean {
        if (k.p1 !in 10..MAX_SCRYPT_LOGN || k.p2 !in 1..MAX_SCRYPT_R || k.p3 !in 1..MAX_SCRYPT_P) return false
        val n = 1L shl k.p1
        val memory = 128L * n * k.p2
        val work = n * k.p2 * k.p3
        return memory <= MAX_SCRYPT_MEMORY_BYTES && work <= MAX_SCRYPT_WORK
    }

    private fun deriveKey4(password: String, k: Kdf, salt: ByteArray): ByteArray {
        val pw = Normalizer.normalize(password, Normalizer.Form.NFKC).toByteArray(Charsets.UTF_8)
        return try {
            when (k.id) {
                KDF_SCRYPT -> SCrypt.generate(pw, salt, 1 shl k.p1, k.p2, k.p3, 32)
                KDF_ARGON2ID -> {
                    val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                        .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                        .withIterations(k.p2).withMemoryAsKB(k.p1).withParallelism(k.p3)
                        .withSalt(salt).build()
                    ByteArray(32).also { Argon2BytesGenerator().apply { init(params) }.generateBytes(pw, it) }
                }
                else -> throw MSG_CORRUPT()
            }
        } finally { pw.fill(0) }
    }

    private val STEGO_SALT: ByteArray by lazy {
        java.security.MessageDigest.getInstance("SHA-256").digest("SecureCrypt STG3 salt v1".toByteArray(Charsets.US_ASCII))
    }
    private val STEGO_INFO = "SecureCrypt STG3 key".toByteArray(Charsets.US_ASCII)

    /**
     * مفتاح تحديد مواضع الإخفاء في الصورة (STG3). كلمة السر ← Argon2id بملح ثابت؛ المفتاح السري ← HKDF.
     * في وضع المفتاح العام يُشتق من المفتاح العام للمستلم (يعرفه المرسل، ويحسبه المستلم من خاصّه).
     */
    fun stegoKey(secret: EncSecret): ByteArray = when (secret) {
        is EncSecret.Password -> deriveKey4(secret.value, Kdf(KDF_ARGON2ID, ARGON_MEM_KIB, ARGON_ITER, ARGON_LANES), STEGO_SALT)
        is EncSecret.SymKey -> { requireKey(secret.key); hkdf(secret.key, STEGO_SALT, STEGO_INFO) }
        is EncSecret.PublicKey -> { requireKey(secret.pub); hkdf(secret.pub, STEGO_SALT, STEGO_INFO) }
    }

    fun stegoKey(secret: DecSecret): ByteArray = when (secret) {
        is DecSecret.Password -> deriveKey4(secret.value, Kdf(KDF_ARGON2ID, ARGON_MEM_KIB, ARGON_ITER, ARGON_LANES), STEGO_SALT)
        is DecSecret.SymKey -> { requireKey(secret.key); hkdf(secret.key, STEGO_SALT, STEGO_INFO) }
        is DecSecret.PrivateKey -> hkdf(publicOf(secret.priv), STEGO_SALT, STEGO_INFO)
    }

    fun generatePassword(): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(random(15))

    fun newSymKey(): ByteArray = random(KEY_LEN)

    /** اسم عشوائي (12 خانة hex) لملف مشفّر لا يكشف اسمه الأصلي. */
    fun randomFileStem(): String = random(6).joinToString("") { "%02x".format(it) }

    fun newPrivateKey(): ByteArray = X25519PrivateKeyParameters(rnd).encoded

    fun publicOf(priv: ByteArray): ByteArray {
        requireKey(priv)
        return X25519PrivateKeyParameters(priv, 0).generatePublicKey().encoded
    }

    private fun requireKey(k: ByteArray) {
        if (k.size != KEY_LEN) throw AppError("key_invalid_length")
    }

    private fun x25519(priv: ByteArray, pub: ByteArray): ByteArray {
        requireKey(priv); requireKey(pub)
        val out = ByteArray(32)
        try {
            X25519PrivateKeyParameters(priv, 0).generateSecret(X25519PublicKeyParameters(pub, 0), out, 0)
        } catch (e: IllegalStateException) {
            throw GeneralSecurityException(Err.msg("key_exchange_failed"), e)
        }
        return out
    }

    private fun hmac(key: ByteArray, data: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(key, "HmacSHA256"))
            doFinal(data)
        }

    /** HKDF-SHA256 (RFC 5869) بطول إخراج 32 بايت (كتلة واحدة). */
    private fun hkdf(ikm: ByteArray, salt: ByteArray, info: ByteArray): ByteArray {
        val prk = hmac(salt, ikm)
        return try { hmac(prk, info + byteArrayOf(1)) } finally { prk.fill(0) }
    }

    // ---------------- محرك القطع ----------------

    private const val MAX_CHUNK_INDEX = 0xFFFF_FFFFL

    /** 96-bit GCM nonce: 64-bit random per-file prefix + unsigned 32-bit chunk index. */
    private fun nonce(prefix: ByteArray, i: Long): ByteArray {
        if (i !in 0..MAX_CHUNK_INDEX) throw AppError("enc_too_many_chunks")
        return prefix + ByteBuffer.allocate(4).putInt(i.toInt()).array()
    }

    private fun cipher(mode: Int, key: ByteArray, nonce: ByteArray, aad: ByteArray): Cipher =
        Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            updateAAD(aad)
        }

    private fun readUpTo(s: InputStream, n: Int): ByteArray {
        val buf = ByteArray(n)
        var off = 0
        while (off < n) {
            val r = s.read(buf, off, n - off)
            if (r < 0) break
            if (r == 0) {
                val one = s.read()
                if (one < 0) break
                buf[off++] = one.toByte()
            } else {
                off += r
            }
        }
        return if (off == n) buf else buf.copyOf(off)
    }

    private fun encryptChunks(src: InputStream, dst: OutputStream, key: ByteArray, prefix: ByteArray, header: ByteArray) {
        dst.write(header)
        var i = 0L
        var cur = readUpTo(src, CHUNK)
        while (true) {
            val nxt = readUpTo(src, CHUNK)
            val last = nxt.isEmpty()
            val aad = header + byteArrayOf(if (last) 1 else 0)
            dst.write(cipher(Cipher.ENCRYPT_MODE, key, nonce(prefix, i), aad).doFinal(cur))
            if (last) break
            if (i == MAX_CHUNK_INDEX) throw AppError("enc_too_many_chunks")
            cur = nxt
            i++
        }
    }

    private fun decryptChunks(src: InputStream, dst: OutputStream, key: ByteArray, prefix: ByteArray, header: ByteArray) {
        var i = 0L
        var cur = readUpTo(src, CHUNK + TAG)
        while (true) {
            if (cur.size < TAG) throw MSG_CORRUPT()
            val nxt = readUpTo(src, CHUNK + TAG)
            val last = nxt.isEmpty()
            val aad = header + byteArrayOf(if (last) 1 else 0)
            dst.write(cipher(Cipher.DECRYPT_MODE, key, nonce(prefix, i), aad).doFinal(cur))
            if (last) break
            if (i == MAX_CHUNK_INDEX) throw MSG_CORRUPT()
            cur = nxt
            i++
        }
    }

    // ---------------- الترويسة ----------------

    private class Header(
        val scheme: Scheme,
        val bytes: ByteArray,     // الترويسة كاملة (تدخل في AAD)
        val ext: ByteArray,
        val field: ByteArray,     // salt أو المفتاح العام المؤقت
        val prefix: ByteArray,
        val v4: Boolean = false,  // ENC4: الامتداد داخل البيانات المشفّرة لا في الترويسة
        val kdf: Kdf? = null
    )

    private class Kdf(val id: Byte, val p1: Int, val p2: Int, val p3: Int)

    private fun readHeader(src: InputStream): Header {
        val magic = readUpTo(src, 4)
        if (magic.size < 4) throw MSG_NOT_ENC()
        if (magic.contentEquals(MAGIC2)) {
            val rest = readUpTo(src, FIXED2 - 4)
            if (rest.size < FIXED2 - 4) throw MSG_NOT_ENC()
            val n = rest[rest.size - 1].toInt() and 0xFF
            val ext = readUpTo(src, n)
            if (ext.size != n) throw MSG_CORRUPT()
            return Header(
                Scheme.PASSWORD, magic + rest + ext, ext,
                rest.copyOfRange(0, SALT_LEN), rest.copyOfRange(SALT_LEN, SALT_LEN + PREFIX_LEN)
            )
        }
        if (magic.contentEquals(MAGIC4)) {
            val rest = readUpTo(src, FIXED4 - 4)
            if (rest.size < FIXED4 - 4) throw MSG_NOT_ENC()
            val bb = ByteBuffer.wrap(rest)
            val mode = bb.get(); val kid = bb.get()
            val p1 = bb.int; val p2 = bb.int; val p3 = bb.int
            val field = ByteArray(32).also(bb::get)
            val prefix = ByteArray(PREFIX_LEN).also(bb::get)
            val scheme = when (mode) {
                MODE_SYM -> Scheme.SYMMETRIC
                MODE_PUB -> Scheme.PUBLIC_KEY
                MODE_PW -> Scheme.PASSWORD
                else -> throw MSG_NOT_ENC()
            }
            val kdf: Kdf? = if (scheme == Scheme.PASSWORD) {
                val ok = when (kid) {
                    KDF_SCRYPT -> safeScryptParams(Kdf(kid, p1, p2, p3))
                    KDF_ARGON2ID -> p1 in 8..MAX_ARGON_MEM_KIB && p2 in 1..MAX_ARGON_ITER && p3 in 1..MAX_ARGON_LANES &&
                        p1 >= 8 * p3 && p1.toLong() * p2 <= MAX_ARGON_COST_KIB
                    else -> false
                }
                if (!ok) throw MSG_CORRUPT()
                Kdf(kid, p1, p2, p3)
            } else {
                if (kid != KDF_NONE) throw MSG_CORRUPT()
                null
            }
            return Header(scheme, magic + rest, ByteArray(0), field, prefix, v4 = true, kdf = kdf)
        }
        if (magic.contentEquals(MAGIC3)) {
            val rest = readUpTo(src, FIXED3 - 4)
            if (rest.size < FIXED3 - 4) throw MSG_NOT_ENC()
            val scheme = when (rest[0]) {
                MODE_SYM -> Scheme.SYMMETRIC
                MODE_PUB -> Scheme.PUBLIC_KEY
                else -> throw MSG_NOT_ENC()
            }
            val n = rest[rest.size - 1].toInt() and 0xFF
            val ext = readUpTo(src, n)
            if (ext.size != n) throw MSG_CORRUPT()
            return Header(
                scheme, magic + rest + ext, ext,
                rest.copyOfRange(1, 1 + FIELD3), rest.copyOfRange(1 + FIELD3, 1 + FIELD3 + PREFIX_LEN)
            )
        }
        throw MSG_NOT_ENC()
    }

    private fun wrongSecret(s: Scheme) = AppError("wrong_secret_type", schemeLabel(s))

    // ---------------- التشفير ----------------

    /** الصيغ القديمة ENC2/ENC4: تبقى للنسخ الاحتياطية وملفات المفاتيح والإخفاء حتى يُختبر ترحيلها. */
    fun encryptLegacy(src: InputStream, dst: OutputStream, secret: EncSecret, ext: String = "") {
        val e = ext.toByteArray().let { if (it.size > 255) it.copyOf(255) else it }
        val extPart = byteArrayOf(e.size.toByte()) + e
        val prefix = random(PREFIX_LEN)
        if (secret is EncSecret.Password && secret.legacy) {
            val salt = random(SALT_LEN)
            val header = MAGIC2 + salt + prefix + extPart
            val key = deriveKey(secret.value, salt)
            try {
                encryptChunks(src, dst, key, prefix, header)
            } finally {
                key.fill(0)
            }
            return
        }
        val header: ByteArray
        val key: ByteArray
        when (secret) {
            is EncSecret.Password -> {
                val salt = random(FIELD3)
                val k = Kdf(KDF_ARGON2ID, ARGON_MEM_KIB, ARGON_ITER, ARGON_LANES)
                header = header4(MODE_PW, k, salt, prefix)
                key = deriveKey4(secret.value, k, salt)
            }
            is EncSecret.SymKey -> {
                requireKey(secret.key)
                val salt = random(FIELD3)
                header = header4(MODE_SYM, null, salt, prefix)
                key = hkdf(secret.key, salt, INFO_SYM4)
            }
            is EncSecret.PublicKey -> {
                requireKey(secret.pub)
                val eph = X25519PrivateKeyParameters(rnd)
                val ephPub = eph.generatePublicKey().encoded
                val shared = x25519(eph.encoded, secret.pub)
                header = header4(MODE_PUB, null, ephPub, prefix)
                key = try { hkdf(shared, ephPub + secret.pub, INFO_PUB4) } finally { shared.fill(0) }
            }
        }
        // الامتداد أول بايتات النص الصريح فيُشفَّر مع أول قطعة.
        // لا نُبقي مفتاح الملف في الذاكرة بعد انتهاء العملية أو فشلها.
        try {
            encryptChunks(SequenceInputStream(ByteArrayInputStream(extPart), src), dst, key, prefix, header)
        } finally {
            key.fill(0)
        }
    }

    private fun header4(mode: Byte, k: Kdf?, field: ByteArray, prefix: ByteArray): ByteArray =
        ByteBuffer.allocate(FIXED4).put(MAGIC4).put(mode).put(k?.id ?: KDF_NONE)
            .putInt(k?.p1 ?: 0).putInt(k?.p2 ?: 0).putInt(k?.p3 ?: 0)
            .put(field).put(prefix).array()

    /** يمرّر البيانات بعد نزع extLen|ext من أولها (ENC4) ويحتفظ بالامتداد. */
    private class ExtStripper(private val dst: OutputStream) : OutputStream() {
        private var need = 1
        private var gotLen = false
        private val buf = ByteArrayOutputStream()
        var ext: String = ""
            private set

        override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)

        override fun write(b: ByteArray, off: Int, len: Int) {
            var o = off; var n = len
            while (need > 0 && n > 0) {
                val t = minOf(need, n)
                buf.write(b, o, t); o += t; n -= t; need -= t
                if (need == 0 && !gotLen) {
                    gotLen = true
                    need = buf.toByteArray()[0].toInt() and 0xFF
                    buf.reset()
                    if (need == 0) ext = ""
                } else if (need == 0) {
                    ext = String(buf.toByteArray()); buf.reset()
                }
            }
            if (n > 0) dst.write(b, o, n)
        }

        override fun flush() = dst.flush()
        fun complete() { if (need != 0) throw MSG_CORRUPT() }
    }

    /** يعيد امتداد الملف الأصلي (من الترويسة في ENC2/3، ومن داخل البيانات المشفّرة في ENC4). */
    private fun decryptLegacy(src: InputStream, dst: OutputStream, secret: DecSecret): String {
        val h = readHeader(src)
        val key = when (h.scheme) {
            Scheme.PASSWORD -> {
                val s = secret as? DecSecret.Password ?: throw wrongSecret(h.scheme)
                if (h.v4) deriveKey4(s.value, h.kdf!!, h.field) else deriveKey(s.value, h.field)
            }
            Scheme.SYMMETRIC -> {
                val s = secret as? DecSecret.SymKey ?: throw wrongSecret(h.scheme)
                requireKey(s.key)
                hkdf(s.key, h.field, if (h.v4) INFO_SYM4 else INFO_SYM)
            }
            Scheme.PUBLIC_KEY -> {
                val s = secret as? DecSecret.PrivateKey ?: throw wrongSecret(h.scheme)
                val myPub = publicOf(s.priv)
                val shared = x25519(s.priv, h.field)
                try {
                    hkdf(shared, h.field + myPub, if (h.v4) INFO_PUB4 else INFO_PUB)
                } finally {
                    shared.fill(0)
                }
            }
        }
        try {
            if (h.v4) {
                val strip = ExtStripper(dst)
                decryptChunks(src, strip, key, h.prefix, h.bytes)
                strip.complete()
                return strip.ext
            }
            decryptChunks(src, dst, key, h.prefix, h.bytes)
            return String(h.ext)
        } finally {
            key.fill(0)
        }
    }

    // ---------------- SCF5 (الافتراضي للتشفير الجديد) ----------------

    private val scf5: Scf5 by lazy { Scf5Factory.create() }

    private fun mapScf5(e: Scf5Exception): Throwable = when (e.code) {
        Scf5Error.NOT_SCF5 -> MSG_NOT_ENC()
        // نفس عقد الصيغ القديمة: فشل التحقق = GeneralSecurityException (الواجهة تعرض err_bad_secret_or_corrupt)
        Scf5Error.AUTHENTICATION_FAILED, Scf5Error.NO_MATCHING_RECIPIENT, Scf5Error.KEY_COMMITMENT_FAILED ->
            javax.crypto.AEADBadTagException("scf5 authentication failed")
        Scf5Error.CANCELLED -> AppError("job_cancelled")
        Scf5Error.IO -> e.cause ?: AppError("err_generic")
        else -> MSG_CORRUPT()   // TRUNCATED، MALFORMED_*، LIMIT_EXCEEDED، UNSUPPORTED_VERSION، التوقيع...
    }

    private fun isScf5(src: InputStream): Boolean {
        src.mark(8)
        val m = readUpTo(src, 4)
        src.reset()
        return m.contentEquals(Scf5.MAGIC)
    }

    private fun buffered(src: InputStream): InputStream = if (src.markSupported()) src else BufferedInputStream(src)

    /** التشفير الجديد: SCF5 (مفتاح الملف يُغلَّف للمستلم). كلمة السر مع legacy=true تبقى ENC2 للتوافق مع نسخة الحاسوب القديمة. */
    fun encryptStream(src: InputStream, dst: OutputStream, secret: EncSecret, ext: String = "", hooks: Hooks = Hooks()) {
        if (secret is EncSecret.Password && secret.legacy) { encryptLegacy(src, dst, secret, ext); return }
        val rec = when (secret) {
            is EncSecret.Password -> Scf5Recipient.Password(secret.value)
            is EncSecret.SymKey -> { requireKey(secret.key); Scf5Recipient.Symmetric(secret.key) }
            is EncSecret.PublicKey -> { requireKey(secret.pub); Scf5Recipient.X25519(secret.pub) }
        }
        // SCF5 يقبل امتداداً أبجدياً رقمياً فقط (بلا نقطة)؛ واجهة التطبيق تمرّر ".png" فنزيل النقطة.
        val safeExt = Scf5Files.safeExtension(ext.removePrefix("."))
        try {
            scf5.encrypt(src, dst, listOf(rec), Scf5Options(ext = safeExt), hooks)
        } catch (e: Scf5Exception) { throw mapScf5(e) }
    }

    /** يكتشف الصيغة من الترويسة: SCF5 أو ENC2/3/4. يعيد الامتداد (بنقطة إن وُجد). */
    fun decryptStream(src: InputStream, dst: OutputStream, secret: DecSecret, hooks: Hooks = Hooks()): String {
        val bin = buffered(src)
        if (!isScf5(bin)) return decryptLegacy(bin, dst, secret)
        val id = when (secret) {
            is DecSecret.Password -> Scf5Identity.Password(secret.value)
            is DecSecret.SymKey -> { requireKey(secret.key); Scf5Identity.Symmetric(secret.key) }
            is DecSecret.PrivateKey -> { requireKey(secret.priv); Scf5Identity.X25519(secret.priv) }
        }
        try {
            val r = scf5.decrypt(bin, dst, id, DecryptPolicy(), hooks)
            val e = Scf5Files.safeExtension(r.ext)
            return if (e.isEmpty()) "" else ".$e"
        } catch (e: Scf5Exception) { throw mapScf5(e) }
    }

    fun peek(src: InputStream): EncInfo {
        val bin = buffered(src)
        if (isScf5(bin)) {
            val i = try { scf5.inspect(bin) } catch (e: Scf5Exception) { throw mapScf5(e) }
            val scheme = when {
                i.passwordRecipients > 0 -> Scheme.PASSWORD
                i.x25519Recipients > 0 -> Scheme.PUBLIC_KEY
                i.symmetricRecipients > 0 -> Scheme.SYMMETRIC
                else -> throw MSG_CORRUPT()
            }
            return EncInfo(scheme, "", extHidden = true)
        }
        return readHeader(bin).let { EncInfo(it.scheme, String(it.ext), it.v4) }
    }

    fun peekExt(src: InputStream): String = peek(src).ext

    // ---------------- مساعدات (بايتات ونصوص) ----------------

    /** ENC4 عمداً: تستعملها النسخ الاحتياطية للمفاتيح وملفات المفاتيح والإخفاء، وصيغها مثبّتة للتوافق. */
    fun encryptBytes(data: ByteArray, secret: EncSecret): ByteArray {
        val out = ByteArrayOutputStream()
        encryptLegacy(ByteArrayInputStream(data), out, secret)
        return out.toByteArray()
    }

    fun encryptBytesScf5(data: ByteArray, secret: EncSecret): ByteArray {
        val out = ByteArrayOutputStream()
        encryptStream(ByteArrayInputStream(data), out, secret)
        return out.toByteArray()
    }

    fun decryptBytes(data: ByteArray, secret: DecSecret): ByteArray {
        val out = ByteArrayOutputStream()
        decryptStream(ByteArrayInputStream(data), out, secret)
        return out.toByteArray()
    }

    fun schemeOf(blob: ByteArray): Scheme = peek(ByteArrayInputStream(blob)).scheme

    /** نص base64 مشفّر -> طريقة الحماية، أو null إن لم يكن نصاً مشفّراً بالتطبيق. */
    fun schemeOfText(b64: String): Scheme? = try {
        // ترويسة SCF5 لمستلم واحد أقل من 400 بايت؛ نفكّ أول 4096 حرفاً (مضاعف لـ 4) فقط دون فكّ النص كله
        val head = b64.filter { !it.isWhitespace() }.take(4096)
        schemeOf(decodeB64(head))
    } catch (e: Exception) {
        null
    }

    // توافق مع الاستدعاءات القديمة (كلمة سر فقط)
    fun encryptStream(src: InputStream, dst: OutputStream, password: String, ext: String = "") =
        encryptStream(src, dst, EncSecret.Password(password), ext)

    fun decryptStream(src: InputStream, dst: OutputStream, password: String): String =
        decryptStream(src, dst, DecSecret.Password(password))

    fun encryptBytes(data: ByteArray, password: String): ByteArray = encryptBytes(data, EncSecret.Password(password))

    fun decryptBytes(data: ByteArray, password: String): ByteArray = decryptBytes(data, DecSecret.Password(password))

    private fun decodeB64(b64: String): ByteArray {
        val clean = b64.filter { !it.isWhitespace() }.replace('+', '-').replace('/', '_')
        return Base64.getUrlDecoder().decode(clean)
    }

    fun encryptText(text: String, secret: EncSecret): String =
        Base64.getUrlEncoder().encodeToString(encryptBytesScf5(text.toByteArray(Charsets.UTF_8), secret))

    fun decryptText(b64: String, secret: DecSecret): String =
        String(decryptBytes(decodeB64(b64), secret), Charsets.UTF_8)

    fun encryptText(text: String, password: String): String = encryptText(text, EncSecret.Password(password))

    fun decryptText(b64: String, password: String): String = decryptText(b64, DecSecret.Password(password))
}
