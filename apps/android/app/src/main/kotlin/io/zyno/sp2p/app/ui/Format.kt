// SPDX-License-Identifier: MIT

package io.zyno.sp2p.app.ui

import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import java.util.Locale

private val UNITS = listOf("KiB", "MiB", "GiB", "TiB")

/** Renders a byte count; a negative size means "unknown". Same rules as the desktop app. */
fun formatSize(bytes: Long): String {
    if (bytes < 0) return "unknown size"
    if (bytes < 1024) return "$bytes B"
    var v = bytes / 1024.0
    var i = 0
    while (v >= 1024 && i < UNITS.size - 1) {
        v /= 1024
        i++
    }
    val text = if (v >= 100) String.format(Locale.US, "%.0f", v) else String.format(Locale.US, "%.1f", v)
    return "$text ${UNITS[i]}"
}

fun formatSpeed(bytesPerSecond: Double): String = "${formatSize(bytesPerSecond.toLong())}/s"

fun percent(done: Long, total: Long): Int =
    if (total <= 0) 0 else ((done.toDouble() / total) * 100).toInt().coerceIn(0, 100)

fun formatDuration(ms: Long): String {
    val s = Math.round(ms / 1000.0).coerceAtLeast(0)
    if (s < 60) return "${s}s"
    val m = s / 60
    if (m < 60) return "${m}m ${(s % 60).toString().padStart(2, '0')}s"
    return "${m / 60}h ${(m % 60).toString().padStart(2, '0')}m"
}

fun plural(n: Long, one: String, many: String): String = "$n ${if (n == 1L) one else many}"

/** Summarizes a payload: "12.4 MiB · 3 files". */
fun describe(size: Long, isFolder: Boolean, fileCount: Long): String {
    val parts = mutableListOf<String>()
    if (size >= 0) parts += formatSize(size)
    if (isFolder || fileCount > 1) parts += plural(fileCount, "file", "files")
    return parts.joinToString(" · ")
}

/**
 * Says when a link expires as a clock time: "today at 3:45 PM", "tomorrow at
 * 9:10 AM" or "Fri at 9:10 AM". Empty for an unknown (0) or past deadline.
 * [zone] and [locale] are parameters so screenshots are deterministic.
 */
fun formatExpiry(
    expiresMs: Long,
    nowMs: Long,
    zone: ZoneId = ZoneId.systemDefault(),
    locale: Locale = Locale.getDefault(),
): String {
    if (expiresMs <= 0 || expiresMs - nowMs <= 0) return ""
    val at = Instant.ofEpochMilli(expiresMs).atZone(zone)
    val now = Instant.ofEpochMilli(nowMs).atZone(zone)
    // Newer ICU puts a narrow no-break space before AM/PM; plain fonts may lack it.
    val time = DateTimeFormatter.ofLocalizedTime(FormatStyle.SHORT).withLocale(locale).format(at)
        .replace('\u202f', ' ')
    val days = java.time.temporal.ChronoUnit.DAYS.between(now.toLocalDate(), at.toLocalDate())
    return when (days) {
        0L -> "today at $time"
        1L -> "tomorrow at $time"
        else -> "${DateTimeFormatter.ofPattern("EEE", locale).format(at)} at $time"
    }
}
