package com.securecrypt.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class PrimitiveTests {
    @Test fun hkdfRfc5869Case1() {
        val ikm = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
        val prk = Hkdf.extract(hex("000102030405060708090a0b0c"), ikm)
        assertEquals("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5", prk.toHex())
        val okm = Hkdf.expand(prk, hex("f0f1f2f3f4f5f6f7f8f9"), 42)
        assertEquals("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", okm.toHex())
    }
    @Test fun pbkdf2Vector() {
        val out = Pbkdf2Kdf().derive("passwd".toByteArray(), "salt".toByteArray(), 1, 0, 0)
        assertEquals("55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc", out.toHex())
    }
    @Test fun x25519Rfc7748() {
        val c = JdkCurve25519()
        val out = c.x25519(hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
            hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"))
        assertEquals("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552", out.toHex())
        val alice = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        assertEquals("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", c.x25519Base(alice).toHex())
    }
    @Test fun ed25519Rfc8032() {
        val c = JdkCurve25519()
        val seed = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        val pub = c.ed25519Public(seed)
        assertEquals("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", pub.toHex())
        val sig = c.ed25519Sign(seed, ByteArray(0))
        assertEquals("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b", sig.toHex())
        assertTrue(c.ed25519Verify(pub, ByteArray(0), sig))
        sig[0] = (sig[0].toInt() xor 1).toByte()
        assertFalse(c.ed25519Verify(pub, ByteArray(0), sig))
    }
    @Test fun nonceIsInjectiveAndBounded() {
        val seen = HashSet<String>()
        for (i in listOf(0L, 1L, 2L, 255L, 256L, 65535L, 65536L, 0xFFFF_FFFEL, 0xFFFF_FFFFL))
            for (f in listOf(false, true)) assertTrue(seen.add(Scf5.nonce(i, f).toHex()))
        assertEquals(18, seen.size)
        assertEquals(Scf5Error.LIMIT_EXCEEDED, errorOf { Scf5.nonce(0x1_0000_0000L, false) })
        assertEquals(Scf5Error.LIMIT_EXCEEDED, errorOf { Scf5.nonce(-1, false) })
    }
}
