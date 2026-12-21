// SPDX-License-Identifier: MIT

package io.zyno.sp2p.core

import android.content.ContentResolver
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import java.io.IOException
import java.util.concurrent.atomic.AtomicInteger

/**
 * One item to send. [openFd] is called by the core at most once, lazily, and
 * hands over a detached descriptor that the core then owns and closes.
 * [release] closes the descriptor if the core never asked for it (cancelled
 * before the entry was read); it is a no-op after [openFd].
 */
class Sp2pSendEntry(
    val name: String,
    val size: Long,
    val modifiedUnix: Long,
    private val openFd: () -> Int,
    private val closeUnopened: () -> Unit = {},
) {
    // One state, one winner: only the side that wins the CAS touches the descriptor.
    private val state = AtomicInteger(NEW)

    internal fun open(): Long {
        if (!state.compareAndSet(NEW, OPENED)) throw IOException("entry already consumed")
        return openFd().toLong()
    }

    fun release() {
        if (state.compareAndSet(NEW, RELEASED)) closeUnopened()
    }

    companion object {
        private const val NEW = 0
        private const val OPENED = 1
        private const val RELEASED = 2

        /**
         * Opens [uri] now, so the grant is used while the app is in the
         * foreground, and keeps the descriptor until the core takes it.
         * Throws [Sp2pException] (`invalid_request`) if it cannot be read or
         * its exact size is unknown.
         */
        fun fromUri(resolver: ContentResolver, uri: Uri): Sp2pSendEntry {
            val fail = { why: String, cause: Throwable? ->
                Sp2pException("invalid_request", "Couldn't read that file.", "$why: ${cause?.message ?: uri.scheme}")
            }
            val pfd = try {
                resolver.openFileDescriptor(uri, "r")
            } catch (e: Exception) {
                throw fail("open", e)
            } ?: throw fail("open", null)

            var display: String? = null
            var querySize = -1L
            var modifiedMs = 0L
            try {
                resolver.query(uri, null, null, null, null)?.use { c ->
                    if (c.moveToFirst()) {
                        c.getColumnIndex(OpenableColumns.DISPLAY_NAME).takeIf { it >= 0 }?.let { display = c.getString(it) }
                        c.getColumnIndex(OpenableColumns.SIZE).takeIf { it >= 0 && !c.isNull(it) }
                            ?.let { querySize = c.getLong(it) }
                        c.getColumnIndex(DocumentsContract.Document.COLUMN_LAST_MODIFIED)
                            .takeIf { it >= 0 && !c.isNull(it) }?.let { modifiedMs = c.getLong(it) }
                    }
                }
            } catch (_: Exception) {
                // Name and size fall back below.
            }
            // statSize is exact for regular files; a pipe or a provider that
            // streams reports -1 and the core needs an exact size.
            val size = pfd.statSize.takeIf { it >= 0 } ?: querySize
            if (size < 0) {
                pfd.closeQuietly()
                throw fail("unknown size", null)
            }
            val name = sanitizeName(display ?: uri.lastPathSegment, "file")
            return Sp2pSendEntry(
                name = name,
                size = size,
                modifiedUnix = if (modifiedMs > 0) modifiedMs / 1000 else 0,
                openFd = { pfd.detachFd() },
                closeUnopened = { pfd.closeQuietly() },
            )
        }

        /** A file name safe to hand to the core: no separators or control characters, never empty or dotty. */
        fun sanitizeName(raw: String?, fallback: String): String {
            val cleaned = (raw ?: "")
                .substringAfterLast('/')
                .substringAfterLast('\\')
                .filter { it >= ' ' && it != '\u007f' }
                .trim()
            return if (cleaned.isEmpty() || cleaned == "." || cleaned == "..") fallback else cleaned
        }

        /** Makes names unique by adding " (2)", " (3)" before the extension, case-insensitively. */
        fun uniqueNames(names: List<String>): List<String> {
            val seen = HashSet<String>()
            return names.map { n ->
                var candidate = n
                var i = 2
                while (!seen.add(candidate.lowercase())) {
                    val dot = n.lastIndexOf('.')
                    candidate = if (dot > 0) "${n.substring(0, dot)} ($i)${n.substring(dot)}" else "$n ($i)"
                    i++
                }
                candidate
            }
        }

        private fun ParcelFileDescriptor.closeQuietly() {
            try {
                close()
            } catch (_: IOException) {
            }
        }
    }
}
