package com.studge.pass.vault

import android.content.Context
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
 * semantics (rename(2) on Android's ext4/f2fs). A crash at any point leaves
 * either the previous complete store or the new complete store — never a
 * partial file and never a missing file. The previous implementation
 * deleted the old store before renaming, which opened a window where a
 * crash left no store at all, and a failed rename after a successful
 * delete destroyed the only remaining copy (the temp). Found while fixing
 * the M2 persistence bug (13a follow-up).
 *
 * The directory fsync that would make the rename itself durable across
 * power loss is not portable through java.io; process death (the reported
 * data-loss class) does not need it. Recorded as a hardening follow-up.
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
        } catch (e: IOException) {
            // The previous store is still in place — the replace only swaps
            // at the final step — so dropping the temp cannot destroy data.
            temp.delete()
            throw VaultError.Storage("cannot write the vault store")
        }
    }

    fun delete() {
        file.delete()
        temp.delete()
    }
}
