package com.securecrypt.desktop

import com.securecrypt.core.*
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.Random

class DesktopTests {
    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    private val plain = "SecureCrypt KAT ✓ مرحبا".toByteArray(Charsets.UTF_8)
    // Known-answer vectors produced by an independent implementation (same ones the Android CoreTest uses).
    private val enc2 = "454e4332101112131415161718191a1b1c1d1e1f30313233343536370374787464db62cb71dd94b7f5d35fe9552f554b738c3f646cce4e0c76d5256ea5cd4add878f65ad2d367a57ae5ce268b24c"
    private val enc3Sym = "454e433301606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f303132333435363703747874a121e0109155dd0d03dc2d0146da739670d30a62770b81a9ec2a5648559cfd54ddec08e1a97c5ae17a81cf087000"
    private val enc3Pub = "454e433302605a725d2a4adfeeb1a29e17edd621c1b7593ee8cdbc44ac6c4ab6e2f805d23c303132333435363703747874a94ecfaef436dbb224d9cbd2d85cfb177800e9ab03dfdfa777b10a86652f426036accd2ec5450790644dfb3ab89e"
    private val symKey = hex("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f")
    private val recvPriv = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")

    private fun tmp(): File = Files.createTempDirectory("sc").toFile().also { it.deleteOnExit() }
    private fun scf() = Engine.scf5("pbkdf2")   // Argon2 needs BouncyCastle at runtime; PBKDF2 is first in this list

    private fun open(blob: ByteArray, s: DSecret, name: String = "out"): Pair<File, ByteArray> {
        val d = tmp(); val f = File(d, "in.bin").also { it.writeBytes(blob) }
        val o = Engine.decryptAny(scf(), f, d, name, s)
        return o.file to o.file.readBytes()
    }

    @Test fun legacyEnc2PasswordKnownAnswer() {
        val (f, b) = open(hex(enc2), DSecret.Password("correct horse battery"))
        assertArrayEquals(plain, b); assertEquals("out.txt", f.name)
    }
    @Test fun legacyEnc2WrongPassword() {
        try { open(hex(enc2), DSecret.Password("correct horse batterY")); fail() } catch (e: Scf5Exception) { assertEquals(Scf5Error.AUTHENTICATION_FAILED, e.code) }
    }
    @Test fun legacyEnc3SymmetricKnownAnswer() { assertArrayEquals(plain, open(hex(enc3Sym), DSecret.Sym(symKey)).second) }
    @Test fun legacyEnc3PublicKeyKnownAnswer() { assertArrayEquals(plain, open(hex(enc3Pub), DSecret.Priv(recvPriv)).second) }
    @Test fun legacyWrongSecretTypeIsRejected() {
        try { open(hex(enc3Sym), DSecret.Priv(recvPriv)); fail() } catch (e: Scf5Exception) { assertEquals(Scf5Error.NO_MATCHING_RECIPIENT, e.code) }
    }
    @Test fun legacyTamperLeavesNothingBehind() {
        val b = hex(enc3Sym); b[b.size - 3] = (b[b.size - 3].toInt() xor 1).toByte()
        val d = tmp(); val f = File(d, "in.bin").also { it.writeBytes(b) }
        try { Engine.decryptAny(scf(), f, d, "out", DSecret.Sym(symKey)); fail() } catch (e: Scf5Exception) { }
        assertEquals(listOf("in.bin"), d.list()!!.toList())
    }
    @Test fun legacyTruncationIsRejected() {
        val b = hex(enc3Sym).copyOf(hex(enc3Sym).size - 5)
        try { open(b, DSecret.Sym(symKey)); fail() } catch (e: Scf5Exception) { }
    }
    @Test fun scf5RoundTripThroughDecryptAny() {
        val d = tmp(); val data = ByteArray(2_500_000).also { Random(1).nextBytes(it) }
        val inF = File(d, "photo.png").also { it.writeBytes(data) }
        val priv = scf().newPrivateKey()
        val enc = File(d, "photo.png.scf5")
        Scf5Files.encryptFile(scf(), inF, enc, listOf(Scf5Recipient.X25519(scf().publicOf(priv))), Scf5Options(20, "png"))
        val o = Engine.decryptAny(scf(), enc, d, "restored", DSecret.Priv(priv))
        assertEquals("restored.png", o.file.name); assertFalse(o.legacy); assertArrayEquals(data, o.file.readBytes())
    }
    @Test fun legacyDecryptNeverOverwrites() {
        val d = tmp(); val f = File(d, "in.bin").also { it.writeBytes(hex(enc3Sym)) }
        val first = Engine.decryptAny(scf(), f, d, "o", DSecret.Sym(symKey)).file
        first.writeText("mine")
        try { Engine.decryptAny(scf(), f, d, "o", DSecret.Sym(symKey)); fail() } catch (e: Scf5Exception) { assertEquals(Scf5Error.DEST_EXISTS, e.code) }
        assertEquals("mine", first.readText())
        assertEquals(setOf("in.bin", first.name), d.list()!!.toSet())
    }
    @Test fun requireSignatureRejectsLegacy() {
        val d = tmp(); val f = File(d, "in.bin").also { it.writeBytes(hex(enc3Sym)) }
        try { Engine.decryptAny(scf(), f, d, "o", DSecret.Sym(symKey), DecryptPolicy(requireSignature = true)); fail() }
        catch (e: Scf5Exception) { assertEquals(Scf5Error.SIGNATURE_REQUIRED, e.code) }
    }
    @Test fun notASecureCryptFile() {
        try { open("hello world, not encrypted".toByteArray(), DSecret.Password("whatever password")); fail() }
        catch (e: Scf5Exception) { assertEquals(Scf5Error.NOT_SCF5, e.code) }
    }
    @Test fun pathSeparatorsInBaseNameAreRejected() {
        val d = tmp(); val f = File(d, "in.bin").also { it.writeBytes(hex(enc3Sym)) }
        try { Engine.decryptAny(scf(), f, d, "../evil", DSecret.Sym(symKey)); fail() } catch (e: IllegalArgumentException) { }
    }
    @Test fun androidKeyTextFormatRoundTripAndValidation() {
        val k = ByteArray(32) { it.toByte() }
        for (t in listOf(Engine.PUBLIC, Engine.PRIVATE, Engine.SYMMETRIC)) {
            val (type, b) = Engine.parseKey("# comment\n" + Engine.encodeKey(t, k) + "\n")
            assertEquals(t, type); assertArrayEquals(k, b)
        }
        val s = Engine.encodeKey(Engine.PUBLIC, k); val bad = s.dropLast(2) + (if (s.last() == 'A') "BB" else "AA")
        try { Engine.parseKey(bad); fail() } catch (e: IllegalArgumentException) { }
        // older bare-base64 files still load
        assertArrayEquals(k, Engine.parseKey(java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(k)).second)
    }
    @Test fun lockedAndroidPrivateKeyGivesClearMessage() {
        val t = Engine.encodeKey(Engine.PRIVATE_LOCKED, ByteArray(40))
        try { Engine.parseKey(t); fail() } catch (e: IllegalArgumentException) { assertTrue(e.message!!.contains("locked")) }
    }
    @Test fun cliEndToEndWithKeysSignAndLegacyInspect() {
        val d = tmp(); val old = System.getProperty("user.dir")
        fun c(vararg a: String) = Cli.run(a.toList())
        val n = File(d, "alice").path
        assertEquals(0, c("keygen", n)); assertEquals(0, c("signkey", File(d, "bob").path))
        val src = File(d, "doc.txt").also { it.writeText("hello desktop") }
        val out = File(d, "doc.scf5")
        assertEquals(0, c("encrypt", "-i", src.path, "-o", out.path, "--pub", "$n.pub", "--sign", File(d, "bob.sign").path, "--kdf", "pbkdf2"))
        assertEquals(0, c("decrypt", "-i", out.path, "-d", d.path, "-n", "back", "--key", "$n.key", "--trust", File(d, "bob.signpub").path, "--require-signature", "--kdf", "pbkdf2"))
        assertEquals("hello desktop", File(d, "back.txt").readText())
        File(d, "legacy.enc").writeBytes(hex(enc3Sym))
        assertEquals(0, c("inspect", File(d, "legacy.enc").path))
        File(d, "sym.key").writeText(Engine.encodeKey(Engine.SYMMETRIC, symKey))
        assertEquals(0, c("decrypt", "-i", File(d, "legacy.enc").path, "-d", d.path, "-n", "legacyout", "--symkey", File(d, "sym.key").path))
        assertArrayEquals(plain, File(d, "legacyout.txt").readBytes())
    }
}
