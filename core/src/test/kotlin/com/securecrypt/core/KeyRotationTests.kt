package com.securecrypt.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** In-memory storage with failure injection. */
class FakeStorage : KeyStorage {
    val m = LinkedHashMap<String, String>()
    var failNext = 0            // number of upcoming commits that report failure
    var applyOnFail = false     // failed commit still changed the in-memory view (like SharedPreferences)
    var throwNext = false
    override fun read(name: String): String? = synchronized(m) { m[name] }
    override fun commit(puts: Map<String, String>, removes: Set<String>): Boolean = synchronized(m) {
        if (throwNext) { throwNext = false; throw RuntimeException("disk") }
        if (failNext > 0) { failNext--; if (applyOnFail) { m.putAll(puts); removes.forEach { m.remove(it) } }; return false }
        m.putAll(puts); removes.forEach { m.remove(it) }; true
    }
}

class KeyRotationTests {
    private fun store() = FakeStorage().also { it.m["alice"] = "OLD" }
    private fun codeOf(f: () -> Unit): String? = try { f(); null } catch (e: KeyRotationException) { e.code }

    @Test fun rotationKeepsOldAndInstallsNew() {
        val s = store()
        assertEquals("alice (old)", KeyRotation.rotate(s, "alice", "NEW1"))
        assertEquals("NEW1", s.m["alice"]); assertEquals("OLD", s.m["alice (old)"]); assertEquals(2, s.m.size)
    }
    @Test fun repeatedRotationNeverLosesAnyGeneration() {
        val s = store()
        for (i in 1..4) KeyRotation.rotate(s, "alice", "NEW$i")
        assertEquals(setOf("OLD", "NEW1", "NEW2", "NEW3", "NEW4"), s.m.values.toSet()); assertEquals(5, s.m.size)
        assertEquals("NEW4", s.m["alice"])
    }
    @Test fun failedCommitLeavesStateUntouched() {
        val s = store(); s.failNext = 1
        assertEquals(KeyRotation.ERR_FAILED, codeOf { KeyRotation.rotate(s, "alice", "NEW") })
        assertEquals(mapOf("alice" to "OLD"), s.m)
    }
    @Test fun failedCommitThatChangedMemoryIsRolledBack() {
        val s = store(); s.failNext = 1; s.applyOnFail = true
        assertEquals(KeyRotation.ERR_FAILED, codeOf { KeyRotation.rotate(s, "alice", "NEW") })
        assertEquals(mapOf("alice" to "OLD"), s.m)
    }
    @Test fun throwingStorageIsReportedAndStateUntouched() {
        val s = store(); s.throwNext = true
        assertEquals(KeyRotation.ERR_FAILED, codeOf { KeyRotation.rotate(s, "alice", "NEW") })
        assertEquals(mapOf("alice" to "OLD"), s.m)
    }
    @Test fun oldSecretSurvivesEvenIfRollbackAlsoFails() {
        val s = store(); s.failNext = 2; s.applyOnFail = true
        assertEquals(KeyRotation.ERR_FAILED, codeOf { KeyRotation.rotate(s, "alice", "NEW") })
        assertTrue("OLD" in s.m.values)      // never dropped, whatever the partial state
    }
    @Test fun missingKeyIsRejectedWithoutWrites() {
        val s = FakeStorage()
        assertEquals(KeyRotation.ERR_NO_KEY, codeOf { KeyRotation.rotate(s, "ghost", "NEW") })
        assertTrue(s.m.isEmpty())
    }
    @Test fun concurrentRotationsAreSerialisedAndLoseNothing() {
        val s = store(); val n = 8; val per = 10
        val ts = (0 until n).map { t -> Thread { for (i in 0 until per) KeyRotation.rotate(s, "alice", "N-$t-$i") } }
        ts.forEach { it.start() }; ts.forEach { it.join() }
        val expected = HashSet<String>().apply { add("OLD"); for (t in 0 until n) for (i in 0 until per) add("N-$t-$i") }
        assertEquals(expected, s.m.values.toSet()); assertEquals(1 + n * per, s.m.size)
    }
}
