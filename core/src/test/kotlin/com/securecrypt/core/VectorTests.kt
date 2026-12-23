package com.securecrypt.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Test
import java.io.File

class VectorTests {
    private fun load(): List<Map<String, String>> {
        val f = File(System.getProperty("scf5.vectors") ?: "../docs/test-vectors/scf5-v1.txt")
        if (!f.exists()) fail("missing vector file ${f.absolutePath}")
        return f.readText().trim().split("\n\n").map { b -> b.lines().associate { l -> l.substringBefore('=') to l.substringAfter('=') } }
    }
    @Test fun committedVectorsDecrypt() {
        for (v in load()) {
            val id = when (v["kind"]) {
                "sym" -> Scf5Identity.Symmetric(hex(v["identity"]!!))
                "x25519" -> Scf5Identity.X25519(hex(v["identity"]!!))
                else -> Scf5Identity.Password(v["identity"]!!)
            }
            val (p, r) = dec(testScf(), hex(v["ciphertext"]!!), id)
            assertArrayEquals(hex(v["plaintext"]!!), p); assertEquals(v["ext"], r.ext)
        }
    }
    @Test fun deterministicEncryptionReproducesCommittedVectors() {
        val gen = VectorGen.vectors().associateBy { it["name"] }
        for (v in load()) assertEquals(v["name"]!!, gen[v["name"]]!!["ciphertext"], v["ciphertext"])
    }
}
