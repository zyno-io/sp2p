// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app.storage

import java.io.File

/** One file or directory to copy: [segments] are sanitized path components below the exported folder's parent. */
class TreeEntry(val source: File, val segments: List<String>, val isDir: Boolean, val size: Long)

/** Path mapping for copying a received folder into a user-picked tree. No `..`, no separators, no reserved characters. */
object TreeCopyPaths {
    private const val MAX_NAME = 200
    private val reserved = Regex("""[\\/:*?"<>|\u0000-\u001f\u007f]""")

    /** A safe display name for one path component, or null when nothing usable is left (`.`, `..`, empty). */
    fun sanitizeName(name: String): String? {
        val cleaned = reserved.replace(name, "_").trim().trimEnd('.', ' ')
        if (cleaned.isEmpty()) return null
        return cleaned.take(MAX_NAME)
    }

    /**
     * The sanitized components of [relative] ("a/b\\c"), or null if the path
     * is absolute, has a `..` or `.` component, or a component that sanitizes away.
     */
    fun segmentsOf(relative: String): List<String>? {
        if (relative.startsWith("/") || relative.startsWith("\\")) return null
        val parts = relative.split('/', '\\').filter { it.isNotEmpty() }
        if (parts.isEmpty()) return null
        return parts.map { sanitizeName(it) ?: return null }
    }

    /**
     * Lists [root] and everything below it, sanitized, parents before children.
     * The root itself is the first entry. Symlinks are skipped, never followed,
     * and anything that resolves outside [root] is dropped.
     */
    fun plan(root: File): List<TreeEntry> {
        val rootPath = root.toPath().toAbsolutePath().normalize()
        val rootName = sanitizeName(root.name) ?: "received"
        val out = mutableListOf(TreeEntry(root, listOf(rootName), true, 0))
        fun walk(dir: File, prefix: List<String>) {
            val children = dir.listFiles()?.sortedBy { it.name } ?: return
            for (child in children) {
                val path = child.toPath().toAbsolutePath().normalize()
                if (!path.startsWith(rootPath) || java.nio.file.Files.isSymbolicLink(child.toPath())) continue
                val name = sanitizeName(child.name) ?: continue
                val segs = prefix + name
                if (child.isDirectory) {
                    out += TreeEntry(child, segs, true, 0)
                    walk(child, segs)
                } else if (child.isFile) {
                    out += TreeEntry(child, segs, false, child.length())
                }
            }
        }
        walk(root, listOf(rootName))
        return out
    }
}
