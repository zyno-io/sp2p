// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app

import io.zyno.sp2p.app.ui.FakeData
import io.zyno.sp2p.app.ui.describe
import io.zyno.sp2p.app.ui.formatDuration
import io.zyno.sp2p.app.ui.formatExpiry
import io.zyno.sp2p.app.ui.formatSize
import io.zyno.sp2p.app.ui.percent
import java.time.ZoneOffset
import java.util.Locale
import kotlin.test.Test
import kotlin.test.assertEquals

class FormatTest {
    @Test
    fun sizes() {
        assertEquals("unknown size", formatSize(-1))
        assertEquals("512 B", formatSize(512))
        assertEquals("1.0 KiB", formatSize(1024))
        assertEquals("412 MiB", formatSize(412L * 1024 * 1024))
        assertEquals("1.5 GiB", formatSize(1536L * 1024 * 1024))
    }

    @Test
    fun describeAndPercentAndDuration() {
        assertEquals("2.4 MiB", describe((2.4 * 1024 * 1024).toLong(), false, 1))
        assertEquals("24 files", describe(-1, true, 24))
        assertEquals(41, percent(640, 1536))
        assertEquals(0, percent(1, 0))
        assertEquals("52s", formatDuration(52_000))
        assertEquals("1m 05s", formatDuration(65_000))
    }

    @Test
    fun expiry() {
        val now = FakeData.NOW_MS
        val at = { ms: Long -> formatExpiry(now + ms, now, ZoneOffset.UTC, Locale.US) }
        assertEquals("today at 3:00 PM", at(3 * 3_600_000L))
        assertEquals("tomorrow at 11:59 AM", at(24 * 3_600_000L - 60_000))
        assertEquals("Sat at 12:00 PM", at(3 * 24 * 3_600_000L))
        assertEquals("", formatExpiry(0, now, ZoneOffset.UTC, Locale.US))
        assertEquals("", formatExpiry(now - 1, now, ZoneOffset.UTC, Locale.US))
    }
}
