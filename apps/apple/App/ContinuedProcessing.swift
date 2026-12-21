// SPDX-License-Identifier: MIT

import BackgroundTasks
import Foundation

/// A running system task (a `BGContinuedProcessingTask`, or a fake in tests).
@MainActor
protocol ContinuedTaskHandle: AnyObject {
    var progress: Progress { get }
    /// Set by the owner; called on the main actor when the system expires the task.
    var onExpire: (@MainActor () -> Void)? { get set }
    func complete(success: Bool)
}

/// Registers and submits a continued task. `launch` runs on the main actor
/// when the system starts it. Returns false when it could not be submitted.
@MainActor
protocol ContinuedTaskScheduler: AnyObject {
    func submit(
        identifier: String, title: String, subtitle: String,
        launch: @escaping @MainActor (ContinuedTaskHandle) -> Void
    ) -> Bool
}

/// Optional iOS 26+ `BGContinuedProcessingTask`: lets a transfer the user
/// started keep running after the app is backgrounded, with a system progress
/// UI. The system scheduler only exists on iOS 26+ (and does nothing useful in
/// the simulator); elsewhere `BackgroundGrace` is the only fallback.
///
/// CI builds with Xcode 26.3, whose iOS 26 SDK has these APIs; do not use
/// anything newer in `SystemContinuedScheduler`. The identifier prefix must
/// stay in sync with `BGTaskSchedulerPermittedIdentifiers` in project.yml.
///
/// TODO: unverified on a device. Check on hardware that the task starts and
/// survives backgrounding, and that the system does not expire it as stalled.
@MainActor
final class ContinuedProcessing {
    nonisolated static let identifierPrefix = "io.zyno.sp2p.transfer"

    /// Called when the system expires the task while the transfer still runs.
    var onExpire: (() -> Void)?
    private(set) var isRunning = false

    private let scheduler: ContinuedTaskScheduler?
    private var session: Session?

    private final class Session {
        var ended = false
        var handle: ContinuedTaskHandle?
        var fraction = 0.0
    }

    /// `scheduler` is for tests; the app uses the system one (iOS 26+ only).
    init(scheduler: ContinuedTaskScheduler? = nil) {
        self.scheduler = scheduler ?? Self.systemScheduler()
    }

    static func systemScheduler() -> ContinuedTaskScheduler? {
        if #available(iOS 26, *) { return SystemContinuedScheduler() }
        return nil
    }

    /// Connected or moving data: the only statuses worth a system task. Never
    /// preparing or waiting (a link can wait for hours and would look stalled).
    nonisolated static func isEligible(_ screen: Screen) -> Bool {
        guard case .transfer(let t) = screen, BackgroundGrace.holds(screen) else { return false }
        return t.status != .preparing
    }

    /// How a task ends once the screen is no longer eligible. Only a failed
    /// transfer reports failure. A re-arm back to waiting, completion and a
    /// user cancel are not system failures (a cancel is the user's choice).
    nonisolated static func releaseSuccess(_ screen: Screen) -> Bool {
        if case .transfer(let t) = screen { return t.status != .failed }
        return true
    }

    /// Generic text for the system UI: no file names (it shows on the lock screen).
    nonisolated static func subtitle(_ t: TransferState) -> String {
        let d = Format.describe(size: t.size, isFolder: t.isFolder, fileCount: t.fileCount)
        return d.isEmpty ? "Transfer in progress" : d
    }

    /// Call on every screen change. Submits only from the foreground (the
    /// request must come from a user-initiated, foregrounded app).
    func sync(_ screen: Screen, inBackground: Bool) {
        if Self.isEligible(screen), case .transfer(let t) = screen {
            if session == nil, !inBackground {
                start(
                    title: t.kind == .send ? "Sending with SP2P" : "Receiving with SP2P",
                    subtitle: Self.subtitle(t))
            }
            if t.total > 0 { update(fraction: Double(t.done) / Double(t.total)) }
        } else if session != nil {
            end(success: Self.releaseSuccess(screen))
        }
    }

    private func start(title: String, subtitle: String) {
        guard let scheduler, session == nil else { return }
        let s = Session()
        session = s
        let id = "\(Self.identifierPrefix).\(UUID().uuidString)"
        let ok = scheduler.submit(identifier: id, title: title, subtitle: subtitle) { [weak self] handle in
            // The session is captured strongly: a task launched after `end`
            // must still be completed, or its system UI hangs.
            guard let self, !s.ended else {
                handle.complete(success: false)
                return
            }
            s.handle = handle
            self.isRunning = true
            handle.progress.totalUnitCount = 1000
            handle.progress.completedUnitCount = Self.units(s.fraction)
            handle.onExpire = { [weak self] in self?.expired(s) }
        }
        if !ok { session = nil }
    }

    private static func units(_ fraction: Double) -> Int64 { max(1, Int64(min(max(fraction, 0), 1) * 1000)) }

    private func update(fraction: Double) {
        guard let s = session else { return }
        s.fraction = fraction
        s.handle?.progress.completedUnitCount = Self.units(fraction)
    }

    private func end(success: Bool) {
        guard let s = session else { return }
        s.ended = true
        s.handle?.complete(success: success)
        s.handle = nil
        session = nil
        isRunning = false
    }

    private func expired(_ s: Session) {
        guard session === s else { return }
        end(success: false)
        onExpire?()
    }
}

@available(iOS 26.0, *)
@MainActor
private final class SystemContinuedScheduler: ContinuedTaskScheduler {
    func submit(
        identifier: String, title: String, subtitle: String,
        launch: @escaping @MainActor (ContinuedTaskHandle) -> Void
    ) -> Bool {
        let registered = BGTaskScheduler.shared.register(forTaskWithIdentifier: identifier, using: .main) { task in
            guard let task = task as? BGContinuedProcessingTask else { return }
            DispatchQueue.main.async {
                MainActor.assumeIsolated { launch(SystemTaskHandle(task)) }
            }
        }
        guard registered else { return false }
        let request = BGContinuedProcessingTaskRequest(identifier: identifier, title: title, subtitle: subtitle)
        request.strategy = .fail
        // Not eligible (load, user setting): the grace period still applies.
        return (try? BGTaskScheduler.shared.submit(request)) != nil
    }
}

@available(iOS 26.0, *)
@MainActor
private final class SystemTaskHandle: ContinuedTaskHandle {
    private let task: BGContinuedProcessingTask
    var onExpire: (@MainActor () -> Void)?
    var progress: Progress { task.progress }

    init(_ task: BGContinuedProcessingTask) {
        self.task = task
        // The queue this runs on is undocumented: hop to main explicitly.
        task.expirationHandler = { [weak self] in
            DispatchQueue.main.async { MainActor.assumeIsolated { self?.onExpire?() } }
        }
    }

    func complete(success: Bool) { task.setTaskCompleted(success: success) }
}
