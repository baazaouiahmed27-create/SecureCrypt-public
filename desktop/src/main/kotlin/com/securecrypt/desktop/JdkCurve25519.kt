package com.securecrypt.desktop

import com.securecrypt.core.Curve25519

import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.EdECPublicKey
import java.security.spec.EdECPoint
import java.security.spec.EdECPrivateKeySpec
import java.security.spec.EdECPublicKeySpec
import java.security.spec.NamedParameterSpec
import java.security.spec.XECPrivateKeySpec
import java.security.spec.XECPublicKeySpec
import javax.crypto.KeyAgreement

/** Desktop/JVM (JDK 15+) implementation, used by tests and tools only. Android uses BcCurve25519 (see :app). */
class JdkCurve25519 : Curve25519 {
    private val xkf = KeyFactory.getInstance("XDH")
    private val ekf = KeyFactory.getInstance("Ed25519")

    private fun leBig(b: ByteArray, maskTop: Boolean): BigInteger {
        val r = b.reversedArray(); if (maskTop) r[0] = (r[0].toInt() and 0x7F).toByte(); return BigInteger(1, r)
    }

    override fun x25519(priv: ByteArray, pub: ByteArray): ByteArray {
        require(priv.size == 32 && pub.size == 32)
        val sk = xkf.generatePrivate(XECPrivateKeySpec(NamedParameterSpec.X25519, priv.copyOf()))
        val pk = xkf.generatePublic(XECPublicKeySpec(NamedParameterSpec.X25519, leBig(pub, true)))
        return KeyAgreement.getInstance("XDH").run { init(sk); doPhase(pk, true); generateSecret() }
    }
    override fun x25519Base(priv: ByteArray): ByteArray = x25519(priv, ByteArray(32).also { it[0] = 9 })

    private class FixedRandom(private val seed: ByteArray) : SecureRandom() {
        override fun nextBytes(bytes: ByteArray) { System.arraycopy(seed, 0, bytes, 0, minOf(bytes.size, seed.size)) }
    }
    private fun le32(v: BigInteger): ByteArray {
        val be = v.toByteArray().let { if (it.size > 1 && it[0] == 0.toByte()) it.copyOfRange(1, it.size) else it }
        val out = ByteArray(32); for (i in be.indices) out[i] = be[be.size - 1 - i]; return out
    }
    override fun ed25519Public(seed: ByteArray): ByteArray {
        require(seed.size == 32)
        val g = KeyPairGenerator.getInstance("Ed25519").apply { initialize(NamedParameterSpec.ED25519, FixedRandom(seed)) }
        val p = (g.generateKeyPair().public as EdECPublicKey).point
        val out = le32(p.y); if (p.isXOdd) out[31] = (out[31].toInt() or 0x80).toByte(); return out
    }
    override fun ed25519Sign(seed: ByteArray, msg: ByteArray): ByteArray {
        require(seed.size == 32)
        return Signature.getInstance("Ed25519").run {
            initSign(ekf.generatePrivate(EdECPrivateKeySpec(NamedParameterSpec.ED25519, seed.copyOf()))); update(msg); sign()
        }
    }
    override fun ed25519Verify(pub: ByteArray, msg: ByteArray, sig: ByteArray): Boolean {
        if (pub.size != 32 || sig.size != 64) return false
        return try {
            val odd = (pub[31].toInt() and 0x80) != 0
            val y = leBig(pub, false).clearBit(255)
            val pk = ekf.generatePublic(EdECPublicKeySpec(NamedParameterSpec.ED25519, EdECPoint(odd, y)))
            Signature.getInstance("Ed25519").run { initVerify(pk); update(msg); verify(sig) }
        } catch (e: Exception) { false }
    }
}
