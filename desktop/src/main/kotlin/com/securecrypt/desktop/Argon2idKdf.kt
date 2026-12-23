package com.securecrypt.desktop

import com.securecrypt.core.PasswordKdf
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters

/** Argon2id v1.3 (id 2) — identical parameters/bounds to the Android build, so password files are interchangeable.
 *  UNVERIFIED: needs bcprov at runtime (Gradle provides it); not executed in the build environment. */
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
