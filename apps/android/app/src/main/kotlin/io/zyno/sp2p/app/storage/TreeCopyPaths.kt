// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app.storage

import java.io.File

/** One file or directory to copy: [segments] are sanitized, per-parent-unique path components starting at the exported folder. */
class TreeEntry(val source: File, val segments: List<String>, val isDir: Boolean, val size: Long)

/** Path mapping for copying a received folder into a user-picked tree. No `..`, no separators, no reserved characters. */
object TreeCopyPaths {
    private const val MAX_NAME = 200
    /** [base] if free in [used] (compared case-insensitively, as on FAT), else "base (2)", "base (3)"... (before the extension: "a (2).txt") */
    internal fun unique(base: String, used: MutableSet<String>): String {
        var name = base
        var n = 2
        val dot = base.lastIndexOf('.')
        while (!used.add(name.lowercase())) {
            name = if (dot > 0) "${base.substring(0, dot)} (${n++})${base.substring(dot)}" else "$base (${n++})"
        }
        return name
    }

    private val reserved = Regex("""[\\/:*?"<>|\u0000-\u001f\u007f]""")

    /** A safe display name for one path component, or null when nothing usable is left (`.`, `..`, empty). */
    fun sanitizeName(name: String): String? {
        val cleaned = reserved.replace(name, "_").trim().trimEnd('.', ' ')
        if (cleaned.isEmpty()) return null
        if (cleaned.length <= MAX_NAME) return cleaned
        // Never cut between the halves of a surrogate pair.
        val end = if (Character.isHighSurrogate(cleaned[MAX_NAME - 1])) MAX_NAME - 1 else MAX_NAME
        return cleaned.substring(0, end)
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
            val used = HashSet<String>()
            for (child in children) {
                val path = child.toPath().toAbsolutePath().normalize()
                if (!path.startsWith(rootPath) || java.nio.file.Files.isSymbolicLink(child.toPath())) continue
                val name = unique(sanitizeName(child.name) ?: continue, used)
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
