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
    fun parentEscapesAndAbsolutePathsAreRejected() {
        assertNull(TreeCopyPaths.segmentsOf("../etc/passwd"))
        assertNull(TreeCopyPaths.segmentsOf("a/../../b"))
        assertNull(TreeCopyPaths.segmentsOf("a\\..\\b"))
        assertNull(TreeCopyPaths.segmentsOf("/etc/passwd"))
        assertNull(TreeCopyPaths.segmentsOf("a/./b"))
        assertNull(TreeCopyPaths.segmentsOf(""))
    }

    @Test
    fun namesAreSanitized() {
        assertEquals(listOf("a", "b_c", "d.txt"), TreeCopyPaths.segmentsOf("a//b:c/d.txt"))
        assertEquals("a_b", TreeCopyPaths.sanitizeName("a?b"))
        assertEquals("tab_", TreeCopyPaths.sanitizeName("tab\t"))
        assertNull(TreeCopyPaths.sanitizeName(".."))
        assertNull(TreeCopyPaths.sanitizeName("  "))
        assertEquals(200, TreeCopyPaths.sanitizeName("x".repeat(500))!!.length)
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
