// SPDX-License-Identifier: MIT

import Foundation

/// The clock and calendar the UI formats against. Fake mode pins all three so
/// screenshots are deterministic.
struct AppClock {
    var now: () -> Date
    var timeZone: TimeZone
    var locale: Locale

    static let live = AppClock(now: Date.init, timeZone: .current, locale: .current)

    /// 2026-12-16 12:00 UTC, as in the desktop's fake build.
    static let fixed = AppClock(
        now: { Date(timeIntervalSince1970: 1_797_422_400) },
        timeZone: TimeZone(identifier: "UTC")!,
        locale: Locale(identifier: "en_US")
    )
}

enum Format {
    static func size(_ bytes: Int64) -> String {
        if bytes < 0 { return "unknown size" }
        if bytes < 1024 { return "\(bytes) B" }
        let units = ["KiB", "MiB", "GiB", "TiB"]
        var v = Double(bytes) / 1024
        var i = 0
        while v >= 1024 && i < units.count - 1 {
            v /= 1024
            i += 1
        }
        return String(format: v >= 100 ? "%.0f %@" : "%.1f %@", v, units[i])
    }

    static func speed(_ bytesPerSecond: Double) -> String {
        "\(size(Int64(bytesPerSecond)))/s"
    }

    static func percent(_ done: Int64, _ total: Int64) -> Int {
        guard total > 0 else { return 0 }
        return max(0, min(100, Int(Double(done) / Double(total) * 100)))
    }

    static func duration(ms: Int64) -> String {
        let s = max(0, Int((Double(ms) / 1000).rounded()))
        if s < 60 { return "\(s)s" }
        let m = s / 60
        if m < 60 { return String(format: "%dm %02ds", m, s % 60) }
        return String(format: "%dh %02dm", m / 60, m % 60)
    }

    static func describe(size: Int64, isFolder: Bool, fileCount: Int64) -> String {
        var parts: [String] = []
        if size >= 0 { parts.append(Format.size(size)) }
        if isFolder || fileCount > 1 { parts.append("\(fileCount) \(fileCount == 1 ? "file" : "files")") }
        return parts.joined(separator: " · ")
    }

    /// "today at 3:45 PM", "tomorrow at 9:10 AM" or "Fri at 9:10 AM"; "" when unknown or past.
    static func expiry(_ at: Date?, clock: AppClock) -> String {
        guard let at, at > clock.now() else { return "" }
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = clock.timeZone
        let time = DateFormatter()
        time.locale = clock.locale
        time.timeZone = clock.timeZone
        time.dateStyle = .none
        time.timeStyle = .short
        let t = time.string(from: at)
        let days = cal.dateComponents(
            [.day], from: cal.startOfDay(for: clock.now()), to: cal.startOfDay(for: at)
        ).day ?? 0
        if days == 0 { return "today at \(t)" }
        if days == 1 { return "tomorrow at \(t)" }
        let day = DateFormatter()
        day.locale = clock.locale
        day.timeZone = clock.timeZone
        day.setLocalizedDateFormatFromTemplate("EEE")
        return "\(day.string(from: at)) at \(t)"
    }
}
