package com.securecrypt.core

import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** Algorithm interfaces are separated from implementations (JDK here, BouncyCastle in :app). */
interface Curve25519 {
    /** RFC 7748 X25519. Both inputs 32 bytes. Output 32 bytes (may be all-zero; the core rejects that). */
    fun x25519(priv: ByteArray, pub: ByteArray): ByteArray
    fun x25519Base(priv: ByteArray): ByteArray
    fun ed25519Public(seed: ByteArray): ByteArray
    fun ed25519Sign(seed: ByteArray, msg: ByteArray): ByteArray
    fun ed25519Verify(pub: ByteArray, msg: ByteArray, sig: ByteArray): Boolean
}

interface PasswordKdf {
    val id: Int                       // 1 byte in the wire format
    val defaults: Triple<Int, Int, Int>
    fun acceptable(p1: Int, p2: Int, p3: Int): Boolean   // bounds for untrusted header parameters
    fun derive(password: ByteArray, salt: ByteArray, p1: Int, p2: Int, p3: Int): ByteArray
}

object Hkdf {
    fun hmac(key: ByteArray, data: ByteArray): ByteArray {
        val k = if (key.isEmpty()) ByteArray(32) else key
        return Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(k, "HmacSHA256")); doFinal(data) }
    }
    fun extract(salt: ByteArray, ikm: ByteArray): ByteArray = hmac(salt, ikm)
    fun expand(prk: ByteArray, info: ByteArray, len: Int): ByteArray {
        require(len in 1..255 * 32)
        val out = ByteArray(len); var t = ByteArray(0); var pos = 0; var c = 1
        while (pos < len) {
            t = hmac(prk, t + info + byteArrayOf(c.toByte()))
            val n = minOf(32, len - pos); System.arraycopy(t, 0, out, pos, n); pos += n; c++
        }
        return out
    }
    fun derive(ikm: ByteArray, salt: ByteArray, info: ByteArray, len: Int = 32): ByteArray {
        val prk = extract(salt, ikm)
        return try { expand(prk, info, len) } finally { prk.fill(0) }
    }
}

fun sha256(vararg parts: ByteArray): ByteArray =
    MessageDigest.getInstance("SHA-256").also { md -> parts.forEach(md::update) }.digest()

/** Reference PBKDF2-HMAC-SHA256 (p1 = iterations). Argon2id lives in :app (BouncyCastle). */
class Pbkdf2Kdf(override val defaults: Triple<Int, Int, Int> = Triple(600_000, 0, 0)) : PasswordKdf {
    override val id = 1
    override fun acceptable(p1: Int, p2: Int, p3: Int) = p1 in 1..5_000_000 && p2 == 0 && p3 == 0
    override fun derive(password: ByteArray, salt: ByteArray, p1: Int, p2: Int, p3: Int): ByteArray {
        val mac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec((if (password.isEmpty()) ByteArray(1) else password), "HmacSHA256")) }
        var u = mac.doFinal(salt + byteArrayOf(0, 0, 0, 1))
        val t = u.copyOf()
        for (i in 2..p1) { u = mac.doFinal(u); for (j in t.indices) t[j] = (t[j].toInt() xor u[j].toInt()).toByte() }
        return t
    }
}
