package com.securecrypt.core

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.OutputStream

/** JVM micro-benchmark (not an Android benchmark). Run: java -cp ... com.securecrypt.core.Bench */
object Bench {
    @JvmStatic fun main(a: Array<String>) {
        val scf = testScf(); val key = ByteArray(32) { it.toByte() }
        val data = ByteArray(64 shl 20).also { java.util.Random(1).nextBytes(it) }
        for (log2 in listOf(16, 20, 22)) {
            val bos = ByteArrayOutputStream(data.size + (1 shl 20))
            var t0 = System.nanoTime()
            scf.encrypt(ByteArrayInputStream(data), bos, listOf(Scf5Recipient.Symmetric(key)), Scf5Options(log2))
            val te = (System.nanoTime() - t0) / 1e9; val ct = bos.toByteArray()
            val sink = object : OutputStream() { var n = 0L; override fun write(b: Int) { n++ }; override fun write(b: ByteArray, o: Int, l: Int) { n += l } }
            t0 = System.nanoTime(); scf.decrypt(ByteArrayInputStream(ct), sink, Scf5Identity.Symmetric(key)); val td = (System.nanoTime() - t0) / 1e9
            println("chunk=2^$log2  encrypt %.0f MiB/s  decrypt %.0f MiB/s".format(64 / te, 64 / td))
        }
    }
}
