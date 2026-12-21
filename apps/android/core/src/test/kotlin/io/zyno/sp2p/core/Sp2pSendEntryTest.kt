// SPDX-License-Identifier: MIT

package io.zyno.sp2p.core

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class Sp2pSendEntryTest {
    @Test
    fun sanitizeNameStripsPathsAndControlCharacters() {
        assertEquals("a.txt", Sp2pSendEntry.sanitizeName("../../etc/a.txt", "file"))
        assertEquals("b.txt", Sp2pSendEntry.sanitizeName("C:\\tmp\\b.txt", "file"))
        assertEquals("ab", Sp2pSendEntry.sanitizeName("a\u0000b\n", "file"))
        assertEquals("file", Sp2pSendEntry.sanitizeName("..", "file"))
        assertEquals("file", Sp2pSendEntry.sanitizeName(null, "file"))
        assertEquals("file", Sp2pSendEntry.sanitizeName("  ", "file"))
    }

    @Test
    fun uniqueNamesAddsSuffixBeforeExtension() {
        assertEquals(
            listOf("a.jpg", "a (2).jpg", "A (3).jpg", "b", "b (2)"),
            Sp2pSendEntry.uniqueNames(listOf("a.jpg", "a.jpg", "A.jpg", "b", "b")),
        )
    }

    @Test
    fun descriptorIsHandedOverOnceAndNotClosedAfterwards() {
        var closed = 0
        val e = Sp2pSendEntry("a", 1, 0, openFd = { 42 }, closeUnopened = { closed++ })
        assertEquals(42L, e.open())
        assertFailsWith<java.io.IOException> { e.open() }
        e.release()
        assertEquals(0, closed)
    }

    @Test
    fun unopenedDescriptorIsClosedOnceOnRelease() {
        var closed = 0
        val e = Sp2pSendEntry("a", 1, 0, openFd = { 42 }, closeUnopened = { closed++ })
        e.release()
        e.release()
        assertEquals(1, closed)
        assertFalse(runCatching { e.open() }.isSuccess)
        assertTrue(closed == 1)
    }

    @Test
    fun openAfterReleaseFailsAndReleaseAfterOpenDoesNotClose() {
        var closed = 0
        var opened = 0
        val a = Sp2pSendEntry("a", 1, 0, openFd = { opened++; 1 }, closeUnopened = { closed++ })
        a.release()
        assertFailsWith<java.io.IOException> { a.open() }
        assertEquals(0, opened)
        assertEquals(1, closed)

        val b = Sp2pSendEntry("b", 1, 0, openFd = { opened++; 2 }, closeUnopened = { closed++ })
        b.open()
        b.release()
        assertEquals(1, opened)
        assertEquals(1, closed)
    }
}
