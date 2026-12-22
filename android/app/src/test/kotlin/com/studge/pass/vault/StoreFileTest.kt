package com.studge.pass.vault

import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * Host-JVM tests for the crash-atomic store write (temp file + fsync +
 * atomic replace move). They run on the host (Windows locally, ubuntu in
 * CI) — no emulator needed. The production target is Android's ext4/f2fs,
 * where the same-directory replace move is rename(2).
 *
 * Proven here: the temp file never becomes visible as the store; a
 * stale/partial temp left by a crashed write is never read and is cleaned
 * up; a failed write leaves the previous store byte-identical; every
 * successful write leaves a complete file and no temp behind. What rests
 * on filesystem semantics rather than a test (no fault-injection seam):
 * that the replace move itself is atomic for concurrent readers.
 */
class StoreFileTest {

    private lateinit var dir: File
    private lateinit var store: StoreFile

    @Before
    fun setUp() {
        dir = Files.createTempDirectory("studge-store-test").toFile()
        store = StoreFile(dir)
    }

    @After
    fun tearDown() {
        dir.deleteRecursively()
    }

    private val storeFile get() = File(dir, StoreFile.FILE_NAME)
    private val tempFile get() = File(dir, StoreFile.FILE_NAME + ".tmp")

    @Test
    fun writeThenReadRoundTrip() {
        assertFalse(store.exists())
        store.write("""{"ops":[],"v":1}""")
        assertTrue(store.exists())
        assertEquals("""{"ops":[],"v":1}""", store.read())
        assertFalse("no temp file may remain after a successful write", tempFile.exists())
    }

    @Test
    fun secondWriteReplacesTheFirst() {
        store.write("""{"v":1}""")
        store.write("""{"v":2}""")
        assertEquals("""{"v":2}""", store.read())
        assertFalse(tempFile.exists())
    }

    @Test
    fun staleTempFromACrashedWriteIsNeverReadAndIsCleanedUp() {
        // Simulate a crash after the temp file was written but before the
        // replace: a partial temp next to a complete previous store.
        store.write("""{"v":1}""")
        tempFile.writeText("""{"v":2""") // truncated JSON
        assertEquals(
            "the read path must never look at the temp file",
            """{"v":1}""",
            store.read(),
        )
        store.write("""{"v":3}""")
        assertEquals("""{"v":3}""", store.read())
        assertFalse(tempFile.exists())
    }

    @Test
    fun failedWriteLeavesThePreviousStoreByteIdentical() {
        store.write("""{"v":1}""")
        val before = storeFile.readBytes()
        // Block the temp path with a directory: the write must fail before
        // any replace happens, and the previous store must survive untouched.
        assertTrue(tempFile.mkdirs())
        try {
            store.write("""{"v":2}""")
            fail("expected VaultError.Storage")
        } catch (e: VaultError.Storage) {
            // expected: static, secret-free message
        }
        assertArrayEquals(before, storeFile.readBytes())
    }

    @Test
    fun readOfMissingStoreThrowsStorage() {
        try {
            store.read()
            fail("expected VaultError.Storage")
        } catch (e: VaultError.Storage) {
            // expected
        }
    }

    @Test
    fun deleteRemovesStoreAndTemp() {
        store.write("""{"v":1}""")
        tempFile.writeText("stale")
        store.delete()
        assertFalse(store.exists())
        assertFalse(tempFile.exists())
    }
}
