package com.studge.pass.vault

import android.content.Context
import android.system.Os
import android.system.OsConstants
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/**
 * The vault store file (ciphertext + non-secret metadata only, produced by
 * core-ffi `export_store`). Lives in app-private internal storage, excluded
 * from cloud backup and device transfer by the manifest + res/xml rules
 * (SPEC §12.2, R-1304).
 *
 * Writes are crash-atomic: the new store is written to a temp file in the
 * same directory, fsynced, then moved over the old store with replace
 * semantics (rename(2) on Android's ext4/f2fs), and finally the containing
 * directory is fsynced best-effort so the rename itself survives power
 * loss. A crash at any point leaves either the previous complete store or
 * the new complete store — never a partial file and never a missing file.
 * The previous implementation deleted the old store before renaming, which
 * opened a window where a crash left no store at all, and a failed rename
 * after a successful delete destroyed the only remaining copy (the temp).
 * Found while fixing the M2 persistence bug (13a follow-up).
 *
 * A temp file left behind by a crash is never read (the read path only
 * ever opens the store file), is truncated and replaced by the next write,
 * and lives in app-private storage excluded from backup — it can never be
 * loaded as the vault.
 */
class StoreFile internal constructor(private val directory: File) {

    constructor(context: Context) : this(context.filesDir)

    companion object {
        const val FILE_NAME = "studge-store.json"
        private const val TEMP_NAME = "studge-store.json.tmp"
    }

    private val file = File(directory, FILE_NAME)
    private val temp = File(directory, TEMP_NAME)

    fun exists(): Boolean = file.isFile

    fun read(): String = try {
        file.readText(Charsets.UTF_8)
    } catch (e: IOException) {
        throw VaultError.Storage("cannot read the vault store")
    }

    fun write(json: String) {
        try {
            // 1. Write the complete new store to the temp file and force it
            //    to stable storage before it can become visible as the store.
            FileOutputStream(temp).use { out ->
                out.write(json.toByteArray(Charsets.UTF_8))
                out.fd.sync()
            }
            // 2. Replace the old store in one step. Both paths are in the
            //    same directory, so this is a rename: readers see either the
            //    old or the new complete file, never a mix and never a gap.
            try {
                Files.move(
                    temp.toPath(),
                    file.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE,
                )
            } catch (e: IOException) {
                if (e is AtomicMoveNotSupportedException || e is FileAlreadyExistsException) {
                    // Platform refuses the atomic replace (not expected on
                    // Android's ext4/f2fs): a same-directory replace move is
                    // the strongest guarantee available there.
                    Files.move(temp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING)
                } else {
                    throw e
                }
            }
            // 3. Best-effort: fsync the containing directory so the rename
            //    itself is durable across power loss, not just the file
            //    contents. Android (Linux) allows opening a directory
            //    O_RDONLY and fsyncing it; java.io cannot do this portably.
            syncParentDirectory()
        } catch (e: IOException) {
            // The previous store is still in place — the replace only swaps
            // at the final step — so dropping the temp cannot destroy data.
            temp.delete()
            throw VaultError.Storage("cannot write the vault store")
        }
    }

    /**
     * Best-effort fsync of the containing directory after the atomic move,
     * so the directory entry itself survives power loss. Android (Linux)
     * permits opening a directory O_RDONLY and fsyncing it. On the host JVM
     * used for unit tests the android.system stubs throw, and some
     * filesystems refuse directory fsync — both are fine: this is a
     * durability hint on top of the atomic rename, never a reason to fail
     * the write. Process death (the reported data-loss class) does not
     * need it either.
     */
    private fun syncParentDirectory() {
        try {
            val fd = Os.open(directory.absolutePath, OsConstants.O_RDONLY, 0)
            try {
                Os.fsync(fd)
            } finally {
                Os.close(fd)
            }
        } catch (e: Exception) {
            // Host-JVM stubs or a filesystem that refuses directory fsync.
        } catch (e: LinkageError) {
            // android.system.Os unavailable on this runtime.
        }
    }

    fun delete() {
        file.delete()
        temp.delete()
    }
}
