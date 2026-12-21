// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app.storage

import android.content.ContentResolver
import android.net.Uri
import android.provider.DocumentsContract
import kotlinx.coroutines.ensureActive
import java.io.File
import java.io.IOException
import kotlin.coroutines.coroutineContext

/** Copies a received folder into a tree the user picked with OpenDocumentTree. */
class TreeExporter(private val resolver: ContentResolver) {
    /**
     * Copies [source] into [tree] as a new folder named after it. [onProgress]
     * gets (bytesDone, bytesTotal), at most about 4 times a second. Throws
     * [IOException] naming the file that failed; cancellation propagates.
     * Returns the name the provider gave the new folder.
     */
    suspend fun export(tree: Uri, source: File, onProgress: (Long, Long) -> Unit): String {
        val entries = TreeCopyPaths.plan(source)
        val total = entries.sumOf { it.size }
        val rootDoc = DocumentsContract.buildDocumentUriUsingTree(tree, DocumentsContract.getTreeDocumentId(tree))
        // Source directory path -> document URI of the directory created for it.
        val dirs = HashMap<String, Uri>()
        var done = 0L
        var lastReport = 0L
        val buf = ByteArray(64 * 1024)
        var rootName = ""
        for (e in entries) {
            coroutineContext.ensureActive()
            val parent = if (e.segments.size == 1) rootDoc else dirs[e.source.parentFile?.path]
                ?: throw IOException("Missing folder for ${e.segments.joinToString("/")}")
            val name = e.segments.last()
            if (e.isDir) {
                val doc = create(parent, DocumentsContract.Document.MIME_TYPE_DIR, name)
                dirs[e.source.path] = doc.first
                if (e.segments.size == 1) rootName = doc.second
                continue
            }
            val (dest, _) = create(parent, DownloadsStore.mimeFor(name), name)
            try {
                val out = resolver.openOutputStream(dest) ?: throw IOException("Can't open $name for writing")
                out.use { o ->
                    e.source.inputStream().use { input ->
                        while (true) {
                            coroutineContext.ensureActive()
                            val n = input.read(buf)
                            if (n < 0) break
                            o.write(buf, 0, n)
                            done += n
                            val now = System.nanoTime()
                            if (now - lastReport > 250_000_000L) {
                                lastReport = now
                                onProgress(done, total)
                            }
                        }
                    }
                }
            } catch (ex: IOException) {
                throw IOException("Couldn't copy ${e.segments.joinToString("/")}: ${ex.message}", ex)
            }
        }
        onProgress(total, total)
        return rootName
    }

    /** Creates one document; returns its URI and the display name the provider actually used. */
    private fun create(parent: Uri, mime: String, name: String): Pair<Uri, String> {
        val uri = try {
            DocumentsContract.createDocument(resolver, parent, mime, name)
        } catch (e: Exception) {
            throw IOException("Couldn't create $name: ${e.message}", e)
        } ?: throw IOException("Couldn't create $name")
        val actual = resolver.query(uri, arrayOf(DocumentsContract.Document.COLUMN_DISPLAY_NAME), null, null, null)?.use {
            if (it.moveToFirst()) it.getString(0) else null
        } ?: name
        return uri to actual
    }
}
