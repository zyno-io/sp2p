// SPDX-License-Identifier: MIT

import UIKit
import UserNotifications

/// The slice of `UIApplication` that background handling needs, so tests can
/// fake it.
@MainActor
protocol BackgroundTaskHost: AnyObject {
    /// True only when the app is fully backgrounded (not merely inactive).
    var isInBackground: Bool { get }
    func beginGrace(name: String, expiration: @escaping @MainActor () -> Void) -> UIBackgroundTaskIdentifier
    func endGrace(_ id: UIBackgroundTaskIdentifier)
}

extension UIApplication: BackgroundTaskHost {
    var isInBackground: Bool { applicationState == .background }

    func beginGrace(name: String, expiration: @escaping @MainActor () -> Void) -> UIBackgroundTaskIdentifier {
        beginBackgroundTask(withName: name) { MainActor.assumeIsolated { expiration() } }
    }

    func endGrace(_ id: UIBackgroundTaskIdentifier) {
        endBackgroundTask(id)
    }
}

/// A local notification the app may post while backgrounded.
enum BackgroundNotice: Equatable {
    case paused
    case finished(TransferState.Kind)
    case failed(TransferState.Kind)

    var identifier: String {
        switch self {
        case .paused: return "sp2p.paused"
        case .finished, .failed: return "sp2p.finished"
        }
    }

    var title: String {
        switch self {
        case .paused: return "Transfer paused"
        case .finished(.send): return "Transfer sent"
        case .finished(.receive): return "Transfer received"
        case .failed: return "Transfer failed"
        }
    }

    var body: String {
        switch self {
        case .paused: return "Open SP2P to finish. It can't continue in the background and will fail if SP2P isn't reopened."
        case .finished(.send): return "Your files were sent."
        case .finished(.receive): return "Your files were received. Open SP2P to see them."
        case .failed: return "Open SP2P for details."
        }
    }
}

@MainActor
protocol TransferNotifier: AnyObject {
    /// Asks for permission only if the user has not been asked yet.
    func requestAuthorizationIfNeeded()
    func post(_ notice: BackgroundNotice)
    /// Removes delivered notices (the app is back in front).
    func clear()
}

@MainActor
final class SystemNotifier: TransferNotifier {
    private var center: UNUserNotificationCenter { .current() }

    func requestAuthorizationIfNeeded() {
        let center = center
        Task {
            let settings = await center.notificationSettings()
            guard settings.authorizationStatus == .notDetermined else { return }
            _ = try? await center.requestAuthorization(options: [.alert, .sound])
        }
    }

    func post(_ notice: BackgroundNotice) {
        let content = UNMutableNotificationContent()
        content.title = notice.title
        content.body = notice.body
        content.sound = .default
        // Fires immediately; replaces an earlier notice with the same identifier.
        center.add(UNNotificationRequest(identifier: notice.identifier, content: content, trigger: nil))
    }

    func clear() {
        center.removeDeliveredNotifications(withIdentifiers: ["sp2p.paused", "sp2p.finished"])
    }
}

/// Keeps the app running for the short grace period iOS allows after it is
/// backgrounded, while a transfer is connecting or moving data. There is no
/// mid-transfer resume, so when the grace ends with the transfer still going
/// the user is told it will fail unless they reopen the app.
@MainActor
final class BackgroundGrace {
    /// Statuses that hold a background task. Waiting for a receiver does not:
    /// the link survives suspension (the core re-arms it), nothing is lost.
    nonisolated static func holds(_ screen: Screen) -> Bool {
        guard case .transfer(let t) = screen else { return false }
        switch t.status {
        case .connecting, .approval, .relay, .transferring: return true
        case .preparing: return t.kind == .send
        case .waiting, .done, .failed, .cancelled: return false
        }
    }

    private let host: BackgroundTaskHost
    private let notifier: TransferNotifier
    private var taskID: UIBackgroundTaskIdentifier = .invalid
    private var wanted = false
    private var expired = false
    private var asked = false

    /// True while a `BGContinuedProcessingTask` keeps the app alive: the grace
    /// period then ending is not a pause.
    var continuedActive = false

    var isHolding: Bool { taskID != .invalid }

    init(host: BackgroundTaskHost, notifier: TransferNotifier) {
        self.host = host
        self.notifier = notifier
    }

    /// Call on every screen change.
    func update(from old: Screen, to new: Screen) {
        wanted = Self.holds(new)
        if wanted {
            if !asked {
                asked = true
                notifier.requestAuthorizationIfNeeded()
            }
            if !expired { begin() }
        } else {
            end()
            expired = false
        }
        if host.isInBackground, case .transfer(let o) = old, o.isActive, case .transfer(let t) = new {
            if t.status == .done { notifier.post(.finished(t.kind)) }
            if t.status == .failed { notifier.post(.failed(t.kind)) }
        }
    }

    /// The app is in front again: clear notices and allow a new grace period.
    func didBecomeActive() {
        expired = false
        notifier.clear()
        if wanted { begin() }
    }

    func begin() {
        guard taskID == .invalid else { return }
        taskID = host.beginGrace(name: "sp2p.transfer") { [weak self] in self?.handleExpiration() }
    }

    func end() {
        guard taskID != .invalid else { return }
        let id = taskID
        taskID = .invalid
        host.endGrace(id)
    }

    private func handleExpiration() {
        guard taskID != .invalid else { return }
        expired = true
        if !continuedActive { notifier.post(.paused) }
        end()
    }
}
