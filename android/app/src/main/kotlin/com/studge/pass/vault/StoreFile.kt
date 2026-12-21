package com.studge.pass.vault

import android.content.Context
import java.io.File
import java.io.IOException

/**
 * The vault store file (ciphertext + non-secret metadata only, produced by
 * core-ffi `export_store`). Lives in app-private internal storage, excluded
 * from cloud backup and device transfer by the manifest + res/xml rules
 * (SPEC §12.2, R-1304). Writes are atomic (temp file + rename) so a crash
 * mid-write cannot corrupt the only copy.
 */
class StoreFile(context: Context) {

    companion object {
        const val FILE_NAME = "studge-store.json"
        private const val TEMP_NAME = "studge-store.json.tmp"
    }

    private val directory: File = context.filesDir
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
            temp.writeText(json, Charsets.UTF_8)
            if (file.exists() && !file.delete()) {
                throw IOException("cannot replace the vault store")
            }
            if (!temp.renameTo(file)) {
                throw IOException("cannot commit the vault store")
            }
        } catch (e: IOException) {
            temp.delete()
            throw VaultError.Storage("cannot write the vault store")
        }
    }

    fun delete() {
        file.delete()
        temp.delete()
    }
}
