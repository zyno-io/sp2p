// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app

import io.zyno.sp2p.app.storage.TreeCopyPaths
import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class TreeCopyPathsTest {
    @Test
    fun namesAreSanitized() {
        assertEquals("a_b", TreeCopyPaths.sanitizeName("a?b"))
        assertEquals("b_c", TreeCopyPaths.sanitizeName("b:c"))
        assertEquals("tab_", TreeCopyPaths.sanitizeName("tab\t"))
        assertEquals("up_x", TreeCopyPaths.sanitizeName("up/x"))
        // Dot names and empty names can't escape or name anything.
        assertNull(TreeCopyPaths.sanitizeName(".."))
        assertNull(TreeCopyPaths.sanitizeName("."))
        assertNull(TreeCopyPaths.sanitizeName("  "))
        assertEquals(200, TreeCopyPaths.sanitizeName("x".repeat(500))!!.length)
    }

    @Test
    fun truncationNeverSplitsASurrogatePair() {
        val name = TreeCopyPaths.sanitizeName("\uD83D\uDE00".repeat(150))!!
        assertEquals(true, name.length <= 200)
        assertEquals(false, Character.isHighSurrogate(name.last()))
        assertEquals(0, name.length % 2)
    }

    @Test
    fun collidingSanitizedNamesGetUniqueSuffixes() {
        val dir = Files.createTempDirectory("sp2p-dup").toFile()
        try {
            val root = File(dir, "r").also { it.mkdirs() }
            File(root, "a:b").writeText("1")
            File(root, "a_b").writeText("2")
            File(root, "x.txt").writeText("3")
            File(root, "x.txt.").writeText("4")
            val names = TreeCopyPaths.plan(root).drop(1).map { it.segments.last() }
            assertEquals(4, names.size)
            assertEquals(4, names.map { it.lowercase() }.toSet().size)
            assertEquals(true, names.containsAll(listOf("a_b", "x.txt")))
            assertEquals(true, names.any { it == "a_b (2)" } && names.any { it == "x (2).txt" })
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun uniqueIsCaseInsensitive() {
        val used = HashSet<String>()
        assertEquals("Y", TreeCopyPaths.unique("Y", used))
        assertEquals("y (2)", TreeCopyPaths.unique("y", used))
        assertEquals("y (3)", TreeCopyPaths.unique("y", used))
        // The counter goes before the extension.
        assertEquals("a.txt", TreeCopyPaths.unique("a.txt", used))
        assertEquals("a (2).txt", TreeCopyPaths.unique("a.txt", used))
        assertEquals(".hidden", TreeCopyPaths.unique(".hidden", used))
        assertEquals(".hidden (2)", TreeCopyPaths.unique(".hidden", used))
    }

    @Test
    fun planMapsATreeParentsFirstAndSkipsSymlinks() {
        val dir = Files.createTempDirectory("sp2p-tree").toFile()
        try {
            val root = File(dir, "proj").also { it.mkdirs() }
            File(root, "sub/deep").mkdirs()
            File(root, "a.txt").writeText("hello")
            File(root, "sub/b:x.txt").writeText("hi")
            File(root, "sub/deep/c.bin").writeBytes(ByteArray(10))
            val outside = File(dir, "secret.txt").also { it.writeText("nope") }
            Files.createSymbolicLink(File(root, "link.txt").toPath(), outside.toPath())

            val plan = TreeCopyPaths.plan(root)
            assertEquals(
                listOf(
                    listOf("proj"), listOf("proj", "a.txt"), listOf("proj", "sub"), listOf("proj", "sub", "b_x.txt"),
                    listOf("proj", "sub", "deep"), listOf("proj", "sub", "deep", "c.bin"),
                ).toSet(),
                plan.map { it.segments }.toSet(),
            )
            assertEquals(plan.size, plan.map { it.segments }.toSet().size)
            // A parent always precedes its children.
            plan.forEachIndexed { i, e ->
                if (e.segments.size > 1) assertEquals(true, plan.take(i).any { it.isDir && it.segments == e.segments.dropLast(1) })
            }
            assertEquals(17L, plan.sumOf { it.size })
        } finally {
            dir.deleteRecursively()
        }
    }
}
