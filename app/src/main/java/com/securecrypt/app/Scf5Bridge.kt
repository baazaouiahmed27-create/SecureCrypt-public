package com.securecrypt.app

import com.securecrypt.core.Curve25519
import com.securecrypt.core.PasswordKdf
import com.securecrypt.core.Scf5
import com.securecrypt.core.Scf5Config
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer

/**
 * BouncyCastle (lightweight API) implementations of the :core algorithm interfaces.
 * UNVERIFIED: written against BC 1.78 but not compiled or run in the build environment (no Android SDK / Maven).
 */
class BcCurve25519 : Curve25519 {
    override fun x25519(priv: ByteArray, pub: ByteArray): ByteArray {
        val out = ByteArray(32)
        try {
            X25519PrivateKeyParameters(priv, 0).generateSecret(X25519PublicKeyParameters(pub, 0), out, 0)
        } catch (e: IllegalStateException) {
            out.fill(0)            // all-zero secret: the core rejects it
        }
        return out
    }
    override fun x25519Base(priv: ByteArray): ByteArray = X25519PrivateKeyParameters(priv, 0).generatePublicKey().encoded
    override fun ed25519Public(seed: ByteArray): ByteArray = Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().encoded
    override fun ed25519Sign(seed: ByteArray, msg: ByteArray): ByteArray =
        Ed25519Signer().apply { init(true, Ed25519PrivateKeyParameters(seed, 0)); update(msg, 0, msg.size) }.generateSignature()
    override fun ed25519Verify(pub: ByteArray, msg: ByteArray, sig: ByteArray): Boolean = try {
        pub.size == 32 && sig.size == 64 &&
            Ed25519Signer().apply { init(false, Ed25519PublicKeyParameters(pub, 0)); update(msg, 0, msg.size) }.verifySignature(sig)
    } catch (e: Exception) { false }
}

/** Argon2id v1.3, id 2. p1 = memory KiB, p2 = iterations, p3 = lanes. Same bounds as legacy ENC4. */
class Argon2idKdf(override val defaults: Triple<Int, Int, Int> = Triple(64 * 1024, 3, 1)) : PasswordKdf {
    override val id = 2
    override fun acceptable(p1: Int, p2: Int, p3: Int) =
        p1 in 8..(128 * 1024) && p2 in 1..4 && p3 in 1..4 && p1 >= 8 * p3 && p1.toLong() * p2 <= 512L * 1024
    override fun derive(password: ByteArray, salt: ByteArray, p1: Int, p2: Int, p3: Int): ByteArray {
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withIterations(p2).withMemoryAsKB(p1).withParallelism(p3).withSalt(salt).build()
        return ByteArray(32).also { Argon2BytesGenerator().apply { init(params) }.generateBytes(password, it) }
    }
}

object Scf5Factory {
    fun create(): Scf5 = Scf5(Scf5Config(curve = BcCurve25519(), kdfs = listOf(Argon2idKdf())))
}
