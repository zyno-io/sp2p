// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app.storage

import android.content.ContentResolver
import android.content.ContentValues
import android.net.Uri
import android.os.Environment
import android.provider.MediaStore
import android.webkit.MimeTypeMap
import java.io.IOException

/** An IS_PENDING row in MediaStore Downloads, and the descriptor to write it through. */
class PendingDownload(val uri: Uri, val displayName: String, val mime: String, val fd: Int)

/** Creates, publishes and deletes Downloads items through MediaStore (API 29+, no storage permission). */
class DownloadsStore(private val resolver: ContentResolver) {
    /**
     * Inserts a pending item and opens it for writing. The returned [PendingDownload.fd]
     * is detached: the caller (the core) owns and closes it.
     */
    fun create(name: String): PendingDownload {
        val display = TreeCopyPaths.sanitizeName(name) ?: "sp2p-download"
        val mime = mimeFor(display)
        val values = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, display)
            put(MediaStore.Downloads.MIME_TYPE, mime)
            put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
            put(MediaStore.Downloads.IS_PENDING, 1)
        }
        val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
            ?: throw IOException("MediaStore insert returned null")
        try {
            val pfd = resolver.openFileDescriptor(uri, "w") ?: throw IOException("openFileDescriptor returned null")
            // MediaStore may rename on a name clash ("name (1).pdf"); show the real one.
            val actual = resolver.query(uri, arrayOf(MediaStore.Downloads.DISPLAY_NAME), null, null, null)?.use {
                if (it.moveToFirst()) it.getString(0) else null
            } ?: display
            return PendingDownload(uri, actual, mime, pfd.detachFd())
        } catch (e: Exception) {
            discard(uri)
            throw e
        }
    }

    /** Clears IS_PENDING so the file becomes visible. */
    fun publish(uri: Uri) {
        val values = ContentValues().apply { put(MediaStore.Downloads.IS_PENDING, 0) }
        if (resolver.update(uri, values, null, null) < 1) throw IOException("MediaStore update failed")
    }

    /** Deletes the row and its file. Never throws: it runs on failure paths. */
    fun discard(uri: Uri) {
        try {
            resolver.delete(uri, null, null)
        } catch (_: Exception) {
            // Already gone, or the provider is unavailable; a stale pending item is reaped by the system.
        }
    }

    companion object {
        fun mimeFor(name: String): String {
            val ext = name.substringAfterLast('.', "").lowercase()
            return MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext) ?: "application/octet-stream"
        }
    }
}
