// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app.storage

import android.content.ContentResolver
import android.content.ContentUris
import android.content.ContentValues
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.MediaStore
import android.webkit.MimeTypeMap
import java.io.IOException

/** An IS_PENDING row in MediaStore Downloads, and the descriptor to write it through. */
class PendingDownload(val uri: Uri, val displayName: String, val mime: String, val fd: Int)

/** Creates, publishes and deletes Downloads items through MediaStore (API 29+, no storage permission). */
open class DownloadsStore(private val resolver: ContentResolver) {
    /**
     * Inserts a pending item and opens it for writing. The returned [PendingDownload.fd]
     * is detached: the caller (the core) owns and closes it.
     */
    open fun create(name: String): PendingDownload {
        val display = TreeCopyPaths.sanitizeName(name) ?: "sp2p-download"
        val mime = mimeFor(display)
        val values = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, display)
            put(MediaStore.Downloads.MIME_TYPE, mime)
            put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
            put(MediaStore.Downloads.IS_PENDING, 1)
        }
        var uri: Uri? = null
        var pfd: android.os.ParcelFileDescriptor? = null
        try {
            // insert() can throw more than IOException: IllegalStateException ("Failed to build unique
            // file"), IllegalArgumentException (volume not found), SecurityException.
            uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                ?: throw IOException("MediaStore insert returned null")
            pfd = resolver.openFileDescriptor(uri, "w") ?: throw IOException("openFileDescriptor returned null")
            // MediaStore may rename on a name clash ("name (1).pdf"); show the real one.
            val actual = resolver.query(uri, arrayOf(MediaStore.Downloads.DISPLAY_NAME), null, null, null)?.use {
                if (it.moveToFirst()) it.getString(0) else null
            } ?: display
            return PendingDownload(uri, actual, mime, pfd.detachFd())
        } catch (e: Exception) {
            try {
                pfd?.close() // a detached pfd is already closed, so this only matters on the failure paths
            } catch (_: IOException) {
            }
            uri?.let(::discard)
            throw if (e is IOException) e else IOException(e.message ?: e.javaClass.simpleName, e)
        }
    }

    /**
     * Deletes this app's leftover pending items (a process death mid-receive
     * leaves them). Only call before any receive of this process starts.
     */
    @Suppress("DEPRECATION")
    open fun purgePending() {
        val base = MediaStore.Downloads.EXTERNAL_CONTENT_URI
        val cursor = if (Build.VERSION.SDK_INT >= 30) {
            val args = Bundle().apply {
                putInt(MediaStore.QUERY_ARG_MATCH_PENDING, MediaStore.MATCH_ONLY)
            }
            resolver.query(base, arrayOf(MediaStore.Downloads._ID), args, null)
        } else {
            resolver.query(
                MediaStore.setIncludePending(base), arrayOf(MediaStore.Downloads._ID),
                "${MediaStore.Downloads.IS_PENDING}=1", null, null,
            )
        }
        val ids = cursor?.use { c -> generateSequence { if (c.moveToNext()) c.getLong(0) else null }.toList() }.orEmpty()
        ids.forEach { discard(ContentUris.withAppendedId(base, it)) }
    }

    /** Clears IS_PENDING so the file becomes visible. */
    open fun publish(uri: Uri) {
        val values = ContentValues().apply { put(MediaStore.Downloads.IS_PENDING, 0) }
        if (resolver.update(uri, values, null, null) < 1) throw IOException("MediaStore update failed")
    }

    /** Deletes the row and its file. Never throws: it runs on failure paths. */
    open fun discard(uri: Uri) {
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
