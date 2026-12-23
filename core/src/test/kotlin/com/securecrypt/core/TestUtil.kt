package com.securecrypt.core

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.security.SecureRandom

fun hex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
fun ByteArray.toHex() = joinToString("") { "%02x".format(it) }

/** Deterministic SecureRandom for test vectors only (SHA-256 counter mode). */
class DetRandom(private val seed: ByteArray) : SecureRandom() {
    private var ctr = 0L
    override fun nextBytes(bytes: ByteArray) {
        var o = 0
        while (o < bytes.size) {
            val blk = sha256(seed, java.nio.ByteBuffer.allocate(8).putLong(ctr++).array())
            val n = minOf(32, bytes.size - o); System.arraycopy(blk, 0, bytes, o, n); o += n
        }
    }
}

/** Fast KDF settings so tests run quickly. */
fun testScf(rnd: SecureRandom = SecureRandom()) = Scf5(Scf5Config(rnd = rnd, curve = JdkCurve25519(), kdfs = listOf(Pbkdf2Kdf(Triple(1000, 0, 0)))))

fun enc(scf: Scf5, data: ByteArray, r: List<Scf5Recipient>, o: Scf5Options = Scf5Options(chunkLog2 = 12)): ByteArray =
    ByteArrayOutputStream().also { scf.encrypt(ByteArrayInputStream(data), it, r, o) }.toByteArray()

fun dec(scf: Scf5, ct: ByteArray, id: Scf5Identity, p: DecryptPolicy = DecryptPolicy()): Pair<ByteArray, DecryptResult> {
    val out = ByteArrayOutputStream(); val r = scf.decrypt(ByteArrayInputStream(ct), out, id, p); return out.toByteArray() to r
}

fun errorOf(f: () -> Unit): Scf5Error? = try { f(); null } catch (e: Scf5Exception) { e.code }

fun randBytes(n: Int, seed: Long) = ByteArray(n).also { java.util.Random(seed).nextBytes(it) }

class FailingStream(private val data: ByteArray, private val failAfter: Int) : InputStream() {
    private var pos = 0
    override fun read(): Int { if (pos >= failAfter) throw java.io.IOException("boom"); return if (pos < data.size) data[pos++].toInt() and 0xFF else -1 }
    override fun read(b: ByteArray, off: Int, len: Int): Int {
        if (pos >= failAfter) throw java.io.IOException("boom")
        if (pos >= data.size) return -1
        val n = minOf(len, data.size - pos, failAfter - pos); System.arraycopy(data, pos, b, off, n); pos += n; return n
    }
}
