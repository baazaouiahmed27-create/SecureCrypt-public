package com.securecrypt.core

import java.io.File

/** Generates docs/test-vectors/scf5-v1.txt (run: see docs/TESTING.md). Vectors are cross-checked by tools/scf5_ref.py. */
object VectorGen {
    fun vectors(): List<Map<String, String>> {
        val out = ArrayList<Map<String, String>>()
        fun mk(name: String, seed: String, recips: (Scf5) -> List<Scf5Recipient>, ident: String, kind: String,
               pt: ByteArray, o: Scf5Options, extra: Map<String, String> = emptyMap()) {
            val scf = testScf(DetRandom(seed.toByteArray()))
            val ct = enc(scf, pt, recips(scf), o)
            out.add(mapOf("name" to name, "kind" to kind, "identity" to ident, "plaintext" to pt.toHex(), "ext" to o.ext,
                "chunkLog2" to o.chunkLog2.toString(), "ciphertext" to ct.toHex()) + extra)
        }
        val sym = ByteArray(32) { (it + 1).toByte() }
        mk("sym-empty", "v1", { listOf(Scf5Recipient.Symmetric(sym)) }, sym.toHex(), "sym", ByteArray(0), Scf5Options(12))
        val priv = ByteArray(32) { (0xA0 + it).toByte() }
        mk("x25519-multichunk", "v2", { s -> listOf(Scf5Recipient.X25519(s.publicOf(priv))) }, priv.toHex(), "x25519",
            ByteArray(9000) { (it * 31 + 7).toByte() }, Scf5Options(12, "bin"))
        mk("password-1000-iter", "v3", { listOf(Scf5Recipient.Password("vector-password-ü")) }, "vector-password-ü", "password",
            "hello SCF5".toByteArray(), Scf5Options(12, "txt"), mapOf("pbkdf2Iterations" to "1000"))
        val seed = ByteArray(32) { (0x40 + it).toByte() }
        mk("signed-sym", "v4", { listOf(Scf5Recipient.Symmetric(sym)) }, sym.toHex(), "sym",
            ByteArray(5000) { it.toByte() }, Scf5Options(12, "", seed), mapOf("signerSeed" to seed.toHex()))
        return out
    }
    @JvmStatic fun main(a: Array<String>) {
        val f = File(a[0]); f.parentFile.mkdirs()
        f.writeText(vectors().joinToString("\n\n") { v -> v.entries.joinToString("\n") { "${it.key}=${it.value}" } } + "\n")
        println("wrote ${f.path}")
    }
}
