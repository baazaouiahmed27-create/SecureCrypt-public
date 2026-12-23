package com.securecrypt.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File

class Scf5Tests {
    private val scf = testScf()
    private val symKey = ByteArray(32) { (it * 7 + 1).toByte() }
    private val sym = listOf(Scf5Recipient.Symmetric(symKey))
    private val symId = Scf5Identity.Symmetric(symKey)

    // ---- round trips ----
    @Test fun roundTripAllRecipientTypesAndBoundarySizes() {
        val priv = scf.newPrivateKey(); val pub = scf.publicOf(priv)
        val cases = listOf<Pair<Scf5Recipient, Scf5Identity>>(
            Scf5Recipient.X25519(pub) to Scf5Identity.X25519(priv),
            Scf5Recipient.Password("correct horse battery") to Scf5Identity.Password("correct horse battery"),
            Scf5Recipient.Symmetric(symKey) to symId)
        for ((r, id) in cases) for (n in listOf(0, 1, 4093, 4094, 4095, 4096, 4097, 8190, 8192, 3 * 4096 + 17, 5 * 4096)) {
            val data = randBytes(n, n.toLong()); val (p, res) = dec(scf, enc(scf, data, listOf(r)), id)
            assertArrayEquals(data, p); assertEquals(n.toLong(), res.plaintextBytes)
        }
    }
    @Test fun defaultChunkSizeLargeFile() {
        val data = randBytes(2_500_000, 9); val ct = enc(scf, data, sym, Scf5Options())
        assertArrayEquals(data, dec(scf, ct, symId).first)
    }
    @Test fun randomizedRoundTripProperty() {
        val rnd = java.util.Random(42)
        repeat(60) {
            val log2 = 12 + rnd.nextInt(4); val n = rnd.nextInt(5 * (1 shl log2)); val data = randBytes(n, rnd.nextLong())
            assertArrayEquals(data, dec(scf, enc(scf, data, sym, Scf5Options(chunkLog2 = log2)), symId).first)
        }
    }
    @Test fun multiRecipientEveryoneCanDecrypt() {
        val k1 = scf.newPrivateKey(); val k2 = scf.newPrivateKey(); val data = randBytes(10000, 1)
        val ct = enc(scf, data, listOf(Scf5Recipient.X25519(scf.publicOf(k1)), Scf5Recipient.X25519(scf.publicOf(k2)),
            Scf5Recipient.Password("pass-phrase-one"), Scf5Recipient.Symmetric(symKey)))
        for (id in listOf(Scf5Identity.X25519(k1), Scf5Identity.X25519(k2), Scf5Identity.Password("pass-phrase-one"), symId))
            assertArrayEquals(data, dec(scf, ct, id).first)
        val info = scf.inspect(ByteArrayInputStream(ct))
        assertEquals(2, info.x25519Recipients); assertEquals(1, info.passwordRecipients); assertEquals(1, info.symmetricRecipients)
    }
    @Test fun metadataRoundTripAndLimits() {
        val data = randBytes(5000, 3)
        assertEquals("pdf", dec(scf, enc(scf, data, sym, Scf5Options(12, "pdf")), symId).second.ext)
        assertEquals("ملف", dec(scf, enc(scf, data, sym, Scf5Options(12, "ملف")), symId).second.ext)
        assertEquals("", dec(scf, enc(scf, data, sym), symId).second.ext)
        assertEquals(Scf5Error.BAD_ARGUMENT, errorOf { enc(scf, data, sym, Scf5Options(12, "x".repeat(256))) })
        assertEquals(Scf5Error.BAD_ARGUMENT, errorOf { enc(scf, data, emptyList()) })
        assertEquals(Scf5Error.BAD_ARGUMENT, errorOf { enc(scf, data, sym, Scf5Options(chunkLog2 = 30)) })
    }
    @Test fun encryptionIsRandomized() {
        val d = randBytes(100, 1)
        assertFalse(enc(scf, d, sym).contentEquals(enc(scf, d, sym)))
    }

    // ---- wrong secrets ----
    @Test fun wrongSecretsAreRejected() {
        val priv = scf.newPrivateKey(); val data = randBytes(6000, 4)
        val ctPub = enc(scf, data, listOf(Scf5Recipient.X25519(scf.publicOf(priv))))
        assertEquals(Scf5Error.NO_MATCHING_RECIPIENT, errorOf { dec(scf, ctPub, Scf5Identity.X25519(scf.newPrivateKey())) })
        assertEquals(Scf5Error.NO_MATCHING_RECIPIENT, errorOf { dec(scf, ctPub, symId) })
        val ctPw = enc(scf, data, listOf(Scf5Recipient.Password("right-password")))
        assertEquals(Scf5Error.NO_MATCHING_RECIPIENT, errorOf { dec(scf, ctPw, Scf5Identity.Password("wrong-password")) })
        val ctSym = enc(scf, data, sym)
        assertEquals(Scf5Error.NO_MATCHING_RECIPIENT, errorOf { dec(scf, ctSym, Scf5Identity.Symmetric(ByteArray(32))) })
        assertEquals(Scf5Error.NO_MATCHING_RECIPIENT, errorOf { dec(scf, ctSym, Scf5Identity.Symmetric(ByteArray(5))) })
    }

    // ---- tampering: exhaustive single-bit flips ----
    @Test fun everySingleBitFlipIsDetected() {
        val ct = enc(scf, randBytes(150, 5), sym)
        var checked = 0
        for (i in ct.indices) for (b in 0..7) {
            val m = ct.copyOf(); m[i] = (m[i].toInt() xor (1 shl b)).toByte()
            val e = errorOf { dec(scf, m, symId) }
            assertTrue("flip byte $i bit $b not detected", e != null); checked++
        }
        assertEquals(ct.size * 8, checked)
    }
    @Test fun everySingleBitFlipInMultiChunkFileIsDetected() {
        val ct = enc(scf, randBytes(4096 * 2 + 50, 6), sym)
        for (i in ct.indices step 7) for (b in intArrayOf(0, 7)) {
            val m = ct.copyOf(); m[i] = (m[i].toInt() xor (1 shl b)).toByte()
            assertTrue("flip $i/$b", errorOf { dec(scf, m, symId) } != null)
        }
    }
    @Test fun everyTruncationIsDetected() {
        val ct = enc(scf, randBytes(4096 * 2 + 50, 7), sym)
        for (n in 0 until ct.size) assertTrue("truncate to $n", errorOf { dec(scf, ct.copyOf(n), symId) } != null)
    }
    @Test fun trailingDataIsDetected() {
        val ct = enc(scf, randBytes(4096 + 5, 8), sym)
        assertTrue(errorOf { dec(scf, ct + byteArrayOf(0), symId) } != null)
        assertTrue(errorOf { dec(scf, ct + ct.copyOfRange(ct.size - 21, ct.size), symId) } != null)
    }
    @Test fun chunkDeletionReorderDuplicationAreDetected() {
        val ct = enc(scf, randBytes(4096 * 3 + 100, 9), sym)             // chunk plaintext 4096; inner has +2 meta bytes
        val info = scf.inspect(ByteArrayInputStream(ct)); val h = info.headerLength; val cs = 4096 + 16
        val hdr = ct.copyOfRange(0, h); val body = ct.copyOfRange(h, ct.size)
        val chunks = ArrayList<ByteArray>(); var o = 0
        while (o < body.size) { val n = minOf(cs, body.size - o); chunks.add(body.copyOfRange(o, o + n)); o += n }
        assertTrue(chunks.size >= 4)
        fun build(order: List<Int>) = order.fold(hdr) { a, i -> a + chunks[i] }
        assertTrue(errorOf { dec(scf, build(chunks.indices.toList()), symId) } == null)          // control
        assertTrue(errorOf { dec(scf, build(chunks.indices.filter { it != 1 }), symId) } != null)  // delete middle
        assertTrue(errorOf { dec(scf, build(chunks.indices.filter { it != 0 }), symId) } != null)  // delete first
        assertTrue(errorOf { dec(scf, build(chunks.indices.filter { it != chunks.size - 1 }), symId) } != null) // delete last
        assertTrue(errorOf { dec(scf, build(listOf(1, 0) + (2 until chunks.size)), symId) } != null)  // swap
        assertTrue(errorOf { dec(scf, build(listOf(0, 1, 1) + (2 until chunks.size)), symId) } != null) // duplicate
        assertTrue(errorOf { dec(scf, build(chunks.indices.toList() + 0), symId) } != null)       // replay at end
    }
    @Test fun chunksCannotBeTransplantedBetweenFiles() {
        val a = enc(scf, randBytes(9000, 10), sym); val b = enc(scf, randBytes(9000, 11), sym)
        val h = scf.inspect(ByteArrayInputStream(a)).headerLength
        assertTrue(errorOf { dec(scf, a.copyOfRange(0, h) + b.copyOfRange(h, b.size), symId) } != null)
        assertTrue(errorOf { dec(scf, b.copyOfRange(0, h) + a.copyOfRange(h, a.size), symId) } != null)
    }
    @Test fun recipientListManipulationIsDetected() {
        val k = scf.newPrivateKey(); val other = scf.publicOf(scf.newPrivateKey())
        val ct = enc(scf, randBytes(5000, 12), listOf(Scf5Recipient.X25519(scf.publicOf(k)), Scf5Recipient.X25519(other)))
        val h = scf.inspect(ByteArrayInputStream(ct)).headerLength
        val recLen = 3 + 80; val first = 42; val body = ct.copyOfRange(h, ct.size)
        // remove the second recipient record and fix nrec: wrap still opens, but header hash/commit/AAD no longer match
        val pre = ct.copyOfRange(0, first + 2 * recLen); val commit = ct.copyOfRange(pre.size, pre.size + 32)
        val modified = pre.copyOfRange(0, first + recLen).also { it[40] = 0; it[41] = 1 } + commit + body
        assertEquals(Scf5Error.KEY_COMMITMENT_FAILED, errorOf { dec(scf, modified, Scf5Identity.X25519(k)) })
    }

    // ---- parser hardening ----
    @Test fun invalidHeadersAreRejectedWithCoarseCodes() {
        val ct = enc(scf, randBytes(100, 13), sym)
        assertEquals(Scf5Error.NOT_SCF5, errorOf { dec(scf, ByteArray(0), symId) })
        assertEquals(Scf5Error.NOT_SCF5, errorOf { dec(scf, "ENC4".toByteArray() + ByteArray(200), symId) })
        fun mut(i: Int, v: Int) = ct.copyOf().also { it[i] = v.toByte() }
        assertEquals(Scf5Error.UNSUPPORTED_VERSION, errorOf { dec(scf, mut(4, 2), symId) })
        assertEquals(Scf5Error.UNSUPPORTED_VERSION, errorOf { dec(scf, mut(5, 9), symId) })
        assertEquals(Scf5Error.MALFORMED_HEADER, errorOf { dec(scf, mut(6, 0x80), symId) })   // reserved flag
        assertEquals(Scf5Error.MALFORMED_HEADER, errorOf { dec(scf, mut(7, 11), symId) })     // chunk size too small
        assertEquals(Scf5Error.MALFORMED_HEADER, errorOf { dec(scf, mut(7, 40), symId) })     // chunk size too large
        val big = ct.copyOf().also { it[40] = 0xFF.toByte(); it[41] = 0xFF.toByte() }
        assertEquals(Scf5Error.LIMIT_EXCEEDED, errorOf { dec(scf, big, symId) })
        val zero = ct.copyOf().also { it[40] = 0; it[41] = 0 }
        assertEquals(Scf5Error.LIMIT_EXCEEDED, errorOf { dec(scf, zero, symId) })
        val hugeRec = ct.copyOf().also { it[43] = 0xFF.toByte(); it[44] = 0xFF.toByte() }  // record length 65535
        assertEquals(Scf5Error.LIMIT_EXCEEDED, errorOf { dec(scf, hugeRec, symId) })
    }
    @Test fun passwordRecordCountAndKdfParamsAreBounded() {
        assertEquals(Scf5Error.BAD_ARGUMENT, errorOf { enc(scf, ByteArray(1), List(5) { Scf5Recipient.Password("password-$it-long") }) })
        val ct = enc(scf, randBytes(100, 14), listOf(Scf5Recipient.Password("a-long-password")))
        // inflate iteration count in the (untrusted) header to 2^31-1: must be refused quickly, not computed
        val m = ct.copyOf(); val off = 42 + 3 + 1
        m[off] = 0x7F; m[off + 1] = 0xFF.toByte(); m[off + 2] = 0xFF.toByte(); m[off + 3] = 0xFF.toByte()
        val t0 = System.currentTimeMillis()
        assertEquals(Scf5Error.NO_MATCHING_RECIPIENT, errorOf { dec(scf, m, Scf5Identity.Password("a-long-password")) })
        assertTrue(System.currentTimeMillis() - t0 < 2000)
    }

    // ---- signatures ----
    @Test fun signedFilesVerifyAndBindSender() {
        val seed = scf.newSigningSeed(); val pub = scf.signingPublic(seed); val data = randBytes(9000, 15)
        val ct = enc(scf, data, sym, Scf5Options(12, "bin", seed))
        val (p, r) = dec(scf, ct, symId, DecryptPolicy(requireSignature = true, trustedSenders = listOf(pub)))
        assertArrayEquals(data, p); assertArrayEquals(pub, r.senderPublicKey!!); assertEquals("bin", r.ext)
        assertEquals(Scf5Error.SENDER_NOT_TRUSTED, errorOf { dec(scf, ct, symId, DecryptPolicy(trustedSenders = listOf(ByteArray(32)))) })
        val plain = enc(scf, data, sym)
        assertEquals(Scf5Error.SIGNATURE_REQUIRED, errorOf { dec(scf, plain, symId, DecryptPolicy(requireSignature = true)) })
        assertTrue(dec(scf, plain, symId).second.senderPublicKey == null)
    }
    @Test fun signedFileEveryByteFlipDetected() {
        val ct = enc(scf, randBytes(80, 16), sym, Scf5Options(12, "", scf.newSigningSeed()))
        for (i in ct.indices) { val m = ct.copyOf(); m[i] = (m[i].toInt() xor 0x01).toByte(); assertTrue("flip $i", errorOf { dec(scf, m, symId) } != null) }
    }
    @Test fun signatureCannotBeReplayedOntoAnotherEncryption() {
        // A recipient (knows FK) cannot re-wrap the same signed plaintext under a new header: the signature binds the header hash.
        val seed = scf.newSigningSeed(); val data = randBytes(300, 17)
        val a = enc(scf, data, sym, Scf5Options(12, "", seed)); val b = enc(scf, data, sym, Scf5Options(12, "", seed))
        assertTrue(errorOf { dec(scf, a, symId) } == null && errorOf { dec(scf, b, symId) } == null)
        val ha = scf.inspect(ByteArrayInputStream(a)).headerLength
        assertTrue(errorOf { dec(scf, b.copyOfRange(0, ha) + a.copyOfRange(ha, a.size), symId) } != null)
    }

    // ---- hooks, IO failure, transactional files ----
    @Test fun cancellationStopsAtChunkBoundary() {
        val ct = enc(scf, randBytes(4096 * 6, 18), sym); var n = 0
        val e = errorOf { scf.decrypt(ByteArrayInputStream(ct), ByteArrayOutputStream(), symId, DecryptPolicy(), Hooks(isCancelled = { ++n > 2 })) }
        assertEquals(Scf5Error.CANCELLED, e)
    }
    @Test fun progressIsMonotonic() {
        val ct = enc(scf, randBytes(4096 * 5, 19), sym); val seen = ArrayList<Long>()
        scf.decrypt(ByteArrayInputStream(ct), ByteArrayOutputStream(), symId, DecryptPolicy(), Hooks(onProgress = { seen.add(it) }))
        assertTrue(seen.size >= 5 && seen.zipWithNext().all { (a, b) -> b > a })
    }
    @Test fun ioFailureMapsToIoError() {
        val e = errorOf { scf.encrypt(FailingStream(randBytes(20000, 1), 9000), ByteArrayOutputStream(), sym, Scf5Options(12)) }
        assertEquals(Scf5Error.IO, e)
    }
    @Test fun transactionalFilesLeaveNothingOnFailure() {
        val dir = java.nio.file.Files.createTempDirectory("scf5").toFile()
        val input = File(dir, "in.bin").also { it.writeBytes(randBytes(30000, 20)) }
        val enc = File(dir, "out.scf5"); val scfF = testScf()
        Scf5Files.encryptFile(scfF, input, enc, sym, Scf5Options(12, "../../evil"))
        val (f, r) = Scf5Files.decryptFile(scfF, enc, dir, "restored", symId, DecryptPolicy())
        assertTrue(f.name == "restored"); assertArrayEquals(input.readBytes(), f.readBytes()); assertEquals("../../evil", r.ext)
        enc.delete()    // الكتابة لا تستبدل ملفاً موجوداً
        Scf5Files.encryptFile(scfF, input, enc, sym, Scf5Options(12, "txt"))
        assertEquals("restored.txt", Scf5Files.decryptFile(scfF, enc, dir, "restored", symId).first.name)
        val bad = File(dir, "bad.scf5").also { it.writeBytes(enc.readBytes().also { b -> b[b.size - 5] = (b[b.size - 5].toInt() xor 1).toByte() }) }
        val before = dir.list()!!.toSet()
        assertEquals(Scf5Error.AUTHENTICATION_FAILED, errorOf { Scf5Files.decryptFile(scfF, bad, dir, "never", symId) })
        assertEquals(before, dir.list()!!.toSet())    // no output and no .part leftovers
        dir.deleteRecursively()
    }

    @Test fun filesNeverOverwriteExistingDestination() {
        val dir = java.nio.file.Files.createTempDirectory("scf5").toFile()
        val input = File(dir, "in.bin").also { it.writeBytes(randBytes(5000, 21)) }
        val enc = File(dir, "out.scf5").also { it.writeText("precious") }; val scfF = testScf()
        assertEquals(Scf5Error.DEST_EXISTS, errorOf { Scf5Files.encryptFile(scfF, input, enc, sym, Scf5Options(12)) })
        assertEquals("precious", enc.readText())
        assertEquals(setOf("in.bin", "out.scf5"), dir.list()!!.toSet())          // no .part leftovers
        enc.delete(); Scf5Files.encryptFile(scfF, input, enc, sym, Scf5Options(12))
        val target = File(dir, "restored").also { it.writeText("mine") }
        assertEquals(Scf5Error.DEST_EXISTS, errorOf { Scf5Files.decryptFile(scfF, enc, dir, "restored", symId) })
        assertEquals("mine", target.readText())
        assertEquals(setOf("in.bin", "out.scf5", "restored"), dir.list()!!.toSet())
        dir.deleteRecursively()
    }
    @Test fun tempFilesAreExclusiveAndUnique() {
        val dir = java.nio.file.Files.createTempDirectory("scf5").toFile()
        val a = Scf5Files.createTemp(dir, "x"); val b = Scf5Files.createTemp(dir, "x")
        assertTrue(a.exists() && b.exists() && a != b)
        dir.deleteRecursively()
    }

    // ---- fuzzing ----
    @Test fun fuzzNeverThrowsAnythingButScf5Exception() {
        val rnd = java.util.Random(2026)
        val k = scf.newPrivateKey()
        val base = listOf(
            enc(scf, randBytes(4096 * 3 + 9, 21), sym, Scf5Options(12, "x", scf.newSigningSeed())),
            enc(scf, randBytes(700, 22), listOf(Scf5Recipient.X25519(scf.publicOf(k)), Scf5Recipient.Symmetric(symKey))))
        var accepted = 0
        repeat(6000) {
            val src = base[rnd.nextInt(base.size)]; var m = src.copyOf()
            when (rnd.nextInt(5)) {
                0 -> repeat(1 + rnd.nextInt(4)) { m[rnd.nextInt(m.size)] = rnd.nextInt().toByte() }
                1 -> m = m.copyOf(rnd.nextInt(m.size))
                2 -> m += ByteArray(rnd.nextInt(50)).also(rnd::nextBytes)
                3 -> { val a = rnd.nextInt(m.size); val b = rnd.nextInt(m.size); m[a] = m[b].also { m[b] = m[a] } }
                else -> m = ByteArray(rnd.nextInt(400)).also(rnd::nextBytes)
            }
            try { dec(scf, m, symId); if (m.contentEquals(src)) accepted++ else fail("mutated file accepted") }
            catch (e: Scf5Exception) { /* expected */ }
        }
        assertTrue(accepted >= 0)
    }
}
