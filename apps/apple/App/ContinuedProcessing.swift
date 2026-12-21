// SPDX-License-Identifier: MIT

import BackgroundTasks
import Foundation

/// Optional iOS 26+ `BGContinuedProcessingTask`: lets a transfer the user
/// started keep running after the app is backgrounded, with a system progress
/// UI. Everything is behind `#available(iOS 26, *)`; on older systems (and the
/// simulator, where it is not reliable) `start` does nothing and the
/// `BackgroundGrace` fallback applies.
///
/// CI builds with Xcode 26.3, whose iOS 26 SDK has these APIs; do not use
/// anything newer here. The identifier prefix must stay in sync with
/// `BGTaskSchedulerPermittedIdentifiers` in project.yml.
///
/// TODO: unverified on a device (the simulator cannot run it). Check on
/// hardware that the task starts and survives backgrounding, and that the
/// system does not expire it as stalled during slow transfers.
@MainActor
final class ContinuedProcessing {
    nonisolated static let identifierPrefix = "io.zyno.sp2p.transfer"

    /// Called when the system expires the task while the transfer still runs.
    var onExpire: (() -> Void)?
    private(set) var isRunning = false
    private var session: Any?

    /// Submit from the foreground, on a user-initiated start.
    func start(title: String, subtitle: String) {
        guard #available(iOS 26, *) else { return }
        guard session == nil else { return }
        let s = Session(title: title, subtitle: subtitle, owner: self)
        session = s
        s.submit()
    }

    /// `fraction` in 0...1, or nil when unknown.
    func update(fraction: Double?) {
        guard #available(iOS 26, *), let s = session as? Session else { return }
        s.update(fraction: fraction)
    }

    func end(success: Bool) {
        guard #available(iOS 26, *), let s = session as? Session else { return }
        s.finish(success: success)
        session = nil
        isRunning = false
    }

    fileprivate func expired() {
        onExpire?()
        end(success: false)
    }

    @available(iOS 26.0, *)
    @MainActor
    private final class Session {
        let id = "\(ContinuedProcessing.identifierPrefix).\(UUID().uuidString)"
        let title: String
        let subtitle: String
        weak var owner: ContinuedProcessing?
        var task: BGContinuedProcessingTask?
        var fraction: Double = 0
        var ended = false

        init(title: String, subtitle: String, owner: ContinuedProcessing) {
            self.title = title
            self.subtitle = subtitle
            self.owner = owner
        }

        func submit() {
            let registered = BGTaskScheduler.shared.register(forTaskWithIdentifier: id, using: .main) { [weak self] task in
                guard let task = task as? BGContinuedProcessingTask else { return }
                MainActor.assumeIsolated { self?.began(task) }
            }
            guard registered else { return }
            let request = BGContinuedProcessingTaskRequest(identifier: id, title: title, subtitle: subtitle)
            request.strategy = .fail
            do {
                try BGTaskScheduler.shared.submit(request)
            } catch {
                // Not eligible (load, user setting, background launch): the grace period still applies.
            }
        }

        func began(_ task: BGContinuedProcessingTask) {
            if ended {
                task.setTaskCompleted(success: true)
                return
            }
            self.task = task
            owner?.isRunning = true
            task.progress.totalUnitCount = 1000
            task.progress.completedUnitCount = Int64(fraction * 1000)
            task.expirationHandler = { [weak self] in
                MainActor.assumeIsolated {
                    self?.owner?.expired()
                }
            }
        }

        func update(fraction: Double?) {
            guard let f = fraction else { return }
            self.fraction = f
            task?.progress.completedUnitCount = Int64(f * 1000)
        }

        func finish(success: Bool) {
            ended = true
            task?.setTaskCompleted(success: success)
            task = nil
        }
    }
}
