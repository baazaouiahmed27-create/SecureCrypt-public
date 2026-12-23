package com.securecrypt.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicInteger

class FileEngineTests {
    private val symKey = ByteArray(32) { (it * 5 + 3).toByte() }
    private val sym = listOf(Scf5Recipient.Symmetric(symKey))
    private val symId = Scf5Identity.Symmetric(symKey)
    private fun dir() = Files.createTempDirectory("fe").toFile()
    private fun names(d: File) = d.list()!!.toSet()

    @Test fun commitNoReplacePublishesAndConsumesTemp() {
        val d = dir(); val t = Scf5Files.createTemp(d, "x").also { it.writeText("data") }; val dest = File(d, "dest")
        Scf5Files.commitNoReplace(t, dest)
        assertEquals("data", dest.readText()); Scf5Files.release(t)
        assertEquals(setOf("dest"), names(d)); d.deleteRecursively()
    }
    @Test fun commitNoReplaceLeavesExistingDestinationUntouched() {
        val d = dir(); val t = Scf5Files.createTemp(d, "x").also { it.writeText("new") }; val dest = File(d, "dest").also { it.writeText("old") }
        try { Scf5Files.commitNoReplace(t, dest); throw AssertionError("must fail") } catch (e: java.nio.file.FileAlreadyExistsException) { }
        assertEquals("old", dest.readText()); Scf5Files.release(t)
        assertEquals(setOf("dest"), names(d)); d.deleteRecursively()
    }
    @Test fun concurrentWritersToSameDestinationExactlyOneWins() {
        val d = dir(); val scf = testScf(); val n = 8
        val inputs = (0 until n).map { i -> File(d, "in$i.bin").also { it.writeBytes(randBytes(20000, 100L + i)) } }
        val dest = File(d, "out.scf5"); val start = CountDownLatch(1)
        val wins = AtomicInteger(); val exists = AtomicInteger(); val other = AtomicInteger(); var winner = -1
        val ts = (0 until n).map { i -> Thread {
            start.await()
            try { Scf5Files.encryptFile(scf, inputs[i], dest, sym, Scf5Options(12)); synchronized(this) { winner = i }; wins.incrementAndGet() }
            catch (e: Scf5Exception) { if (e.code == Scf5Error.DEST_EXISTS) exists.incrementAndGet() else other.incrementAndGet() }
        } }
        ts.forEach { it.start() }; start.countDown(); ts.forEach { it.join() }
        assertEquals(1, wins.get()); assertEquals(n - 1, exists.get()); assertEquals(0, other.get())
        // the published file is the complete, valid output of the winner (never a mix)
        val (f, _) = Scf5Files.decryptFile(scf, dest, d, "check", symId)
        assertArrayEquals(inputs[winner].readBytes(), f.readBytes())
        assertEquals(n + 2, names(d).size)                 // inputs + out.scf5 + check, no temp leftovers
        d.deleteRecursively()
    }
    @Test fun concurrentDecryptsToSameNameExactlyOneWins() {
        val d = dir(); val scf = testScf(); val src = File(d, "in.bin").also { it.writeBytes(randBytes(9000, 7)) }
        val enc = File(d, "e.scf5"); Scf5Files.encryptFile(scf, src, enc, sym, Scf5Options(12))
        val start = CountDownLatch(1); val wins = AtomicInteger(); val exists = AtomicInteger()
        val ts = (0 until 6).map { Thread { start.await()
            try { Scf5Files.decryptFile(scf, enc, d, "r", symId); wins.incrementAndGet() }
            catch (e: Scf5Exception) { if (e.code == Scf5Error.DEST_EXISTS) exists.incrementAndGet() } } }
        ts.forEach { it.start() }; start.countDown(); ts.forEach { it.join() }
        assertEquals(1, wins.get()); assertEquals(5, exists.get())
        assertArrayEquals(src.readBytes(), File(d, "r").readBytes()); assertEquals(setOf("in.bin", "e.scf5", "r"), names(d))
        d.deleteRecursively()
    }
    @Test fun cancelMidWayLeavesNoDestinationAndNoTemp() {
        val d = dir(); val scf = testScf(); val src = File(d, "in.bin").also { it.writeBytes(randBytes(60000, 3)) }
        val dest = File(d, "out.scf5"); val calls = AtomicInteger()
        val hooks = Hooks(isCancelled = { calls.incrementAndGet() > 3 })
        assertEquals(Scf5Error.CANCELLED, errorOf { Scf5Files.encryptFile(scf, src, dest, sym, Scf5Options(12), hooks) })
        assertEquals(setOf("in.bin"), names(d)); d.deleteRecursively()
    }
    @Test fun missingInputAndMissingDirectoryFailCleanly() {
        val d = dir(); val scf = testScf()
        assertEquals(Scf5Error.IO, errorOf { Scf5Files.encryptFile(scf, File(d, "nope"), File(d, "o"), sym) })
        assertEquals(emptySet<String>(), names(d))
        val src = File(d, "in").also { it.writeBytes(randBytes(100, 1)) }
        assertEquals(Scf5Error.IO, errorOf { Scf5Files.encryptFile(scf, src, File(d, "no/such/dir/o"), sym) })
        assertEquals(setOf("in"), names(d)); d.deleteRecursively()
    }
    @Test fun cleanupTempOnlyRemovesOldOwnedInactiveFiles() {
        val d = dir(); val old = System.currentTimeMillis() - 7_200_000L
        val stale = Scf5Files.createTemp(d, "a"); Scf5Files.release(stale); stale.createNewFile()   // simulate crash leftover
        stale.setLastModified(old)
        val live = Scf5Files.createTemp(d, "b"); live.setLastModified(old)                           // still active in this process
        val fresh = File(d, ".scf5.fresh.1.scf5tmp").also { it.writeText("x") }                      // too recent
        val foreignPart = File(d, ".backup.123.part").also { it.writeText("x"); it.setLastModified(old) }
        val foreignDot = File(d, ".scf5.other.txt").also { it.writeText("x"); it.setLastModified(old) }
        val user = File(d, "mine.txt").also { it.writeText("x"); it.setLastModified(old) }
        assertEquals(1, Scf5Files.cleanupTemp(d))
        assertFalse(stale.exists()); assertTrue(live.exists()); assertTrue(fresh.exists())
        assertTrue(foreignPart.exists() && foreignDot.exists() && user.exists())
        Scf5Files.release(live); d.deleteRecursively()
    }
    @Test fun cleanupTempDoesNotFollowSymlinks() {
        val d = dir(); val target = File(d, "precious").also { it.writeText("keep") }
        val link = File(d, ".scf5.link.1.scf5tmp")
        try { Files.createSymbolicLink(link.toPath(), target.toPath()) } catch (e: Exception) { d.deleteRecursively(); return }
        Scf5Files.cleanupTemp(d, minAgeMillis = 0)
        assertTrue(target.exists() && target.readText() == "keep"); assertTrue(Files.isSymbolicLink(link.toPath()))
        d.deleteRecursively()
    }
}
