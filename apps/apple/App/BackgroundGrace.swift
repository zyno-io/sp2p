// SPDX-License-Identifier: MIT

import UIKit
import UserNotifications

/// The slice of `UIApplication` that background handling needs, so tests can
/// fake it.
@MainActor
protocol BackgroundTaskHost: AnyObject {
    /// True only when the app is fully backgrounded (not merely inactive).
    var isInBackground: Bool { get }
    /// Seconds left of the current grace period (large while in front).
    var graceTimeRemaining: TimeInterval { get }
    func beginGrace(name: String, expiration: @escaping @MainActor () -> Void) -> UIBackgroundTaskIdentifier
    func endGrace(_ id: UIBackgroundTaskIdentifier)
}

extension UIApplication {
    var isInBackground: Bool { applicationState == .background }
}

/// The live host. It looks up `UIApplication.shared` on every call, never at
/// construction: the app model is created in the `App` struct's initializer,
/// before UIKit has created the application object, and `UIApplication.shared`
/// is nil there (despite its non-optional type). Holding that nil crashed the
/// first send (TestFlight build 1003).
@MainActor
final class LiveBackgroundTaskHost: BackgroundTaskHost {
    private var app: UIApplication { UIApplication.shared }

    var isInBackground: Bool { app.isInBackground }
    var graceTimeRemaining: TimeInterval { app.backgroundTimeRemaining }

    func beginGrace(name: String, expiration: @escaping @MainActor () -> Void) -> UIBackgroundTaskIdentifier {
        app.beginBackgroundTask(withName: name) { MainActor.assumeIsolated { expiration() } }
    }

    func endGrace(_ id: UIBackgroundTaskIdentifier) {
        app.endBackgroundTask(id)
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
    /// Posts now; `completion` runs once the system has accepted it.
    func post(_ notice: BackgroundNotice, completion: @escaping @MainActor () -> Void)
    /// Delivers the notice after a delay, even if the app is suspended by then.
    func schedule(_ notice: BackgroundNotice, after delay: TimeInterval)
    func cancelScheduled(_ notice: BackgroundNotice)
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

    private func request(_ notice: BackgroundNotice, trigger: UNNotificationTrigger?) -> UNNotificationRequest {
        let content = UNMutableNotificationContent()
        content.title = notice.title
        content.body = notice.body
        content.sound = .default
        // Replaces an earlier notice with the same identifier.
        return UNNotificationRequest(identifier: notice.identifier, content: content, trigger: trigger)
    }

    func post(_ notice: BackgroundNotice, completion: @escaping @MainActor () -> Void) {
        center.add(request(notice, trigger: nil)) { _ in
            Task { @MainActor in completion() }
        }
    }

    func schedule(_ notice: BackgroundNotice, after delay: TimeInterval) {
        center.add(request(notice, trigger: UNTimeIntervalNotificationTrigger(timeInterval: max(1, delay), repeats: false)))
    }

    func cancelScheduled(_ notice: BackgroundNotice) {
        center.removePendingNotificationRequests(withIdentifiers: [notice.identifier])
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
    private var pausedScheduled = false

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
        var notice: BackgroundNotice?
        if host.isInBackground, case .transfer(let o) = old, o.isActive, case .transfer(let t) = new {
            if t.status == .done { notice = .finished(t.kind) }
            if t.status == .failed { notice = .failed(t.kind) }
        }
        if wanted {
            if !asked {
                asked = true
                notifier.requestAuthorizationIfNeeded()
            }
            if !expired { begin() }
            if host.isInBackground { schedulePausedIfNeeded() }
        } else {
            cancelPaused()
            expired = false
            // Post first, then release the task so the system can deliver it.
            if let notice, isHolding {
                notifier.post(notice) { [weak self] in self?.end() }
                Task { @MainActor [weak self] in
                    try? await Task.sleep(for: .seconds(2))
                    self?.end()
                }
                return
            }
            end()
        }
        if let notice { notifier.post(notice) {} }
    }

    /// The scene entered the background with the grace period running: queue
    /// the pause notice for just before it ends, because the app may be
    /// suspended before the expiration handler gets to run.
    func didEnterBackground() {
        if wanted { schedulePausedIfNeeded() }
    }

    /// The app is in front again: clear notices and allow a new grace period.
    func didBecomeActive() {
        expired = false
        cancelPaused()
        notifier.clear()
        if wanted { begin() }
    }

    /// The continued task expired with the transfer still running.
    func continuedExpired() {
        continuedActive = false
        if wanted, host.isInBackground { notifier.post(.paused) {} }
    }

    private func schedulePausedIfNeeded() {
        guard wanted, isHolding, !continuedActive, !pausedScheduled else { return }
        pausedScheduled = true
        notifier.schedule(.paused, after: max(1, host.graceTimeRemaining - 5))
    }

    private func cancelPaused() {
        guard pausedScheduled else { return }
        pausedScheduled = false
        notifier.cancelScheduled(.paused)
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

    /// Only releases the task: the pause notice is already scheduled.
    private func handleExpiration() {
        guard taskID != .invalid else { return }
        expired = true
        end()
    }
}
