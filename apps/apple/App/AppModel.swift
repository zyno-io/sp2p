// SPDX-License-Identifier: MIT

import Observation
import OSLog
import PhotosUI
import SP2PKit
import SwiftUI
import UIKit

/// The single screen's state and the actions that drive it. In fake mode
/// (`-SP2PFakeState`) it shows fixed data and never touches the network.
@MainActor
@Observable
final class AppModel {
    private(set) var screen: Screen = .home {
        didSet {
            updateIdleTimer()
            syncBackground(from: oldValue)
        }
    }
    /// A transient message shown above the current screen.
    var notice: String?
    private(set) var updateAvailable: String?
    let clock: AppClock
    let isFake: Bool
    /// The fake state shown, for the UI tests' accessibility identifier.
    let fakeName: String?

    private let client: SP2PClient
    private var link: SP2PLink?
    private var preview: SP2PPreview?
    private var previewTask: Task<Void, Never>?
    private var transfer: SP2PTransfer?
    private var eventTask: Task<Void, Never>?
    private var loadTask: Task<Void, Never>?
    /// The staging dir of the photo send in progress; deleted when it ends.
    private var stagingDir: URL?
    /// Background grace period and notices; nil in fake mode.
    private let grace: BackgroundGrace?
    private let continued = ContinuedProcessing()

    init(fakeState: String? = nil) {
        var config = SP2PConfiguration()
        // Dev/test override for a local server (see apps/apple/README.md).
        if let s = UserDefaults.standard.string(forKey: "SP2PServer"), !s.isEmpty { config.serverURL = s }
        client = SP2PClient(configuration: config)
        let fake = fakeState.flatMap { FakeData.screen(named: $0) } != nil
        let grace = fake ? nil : BackgroundGrace(host: LiveBackgroundTaskHost(), notifier: SystemNotifier())
        self.grace = grace
        if UserDefaults.standard.string(forKey: "SP2PFakeState") == nil { SendStaging.purgeStale() }
        if let fakeState, let s = FakeData.screen(named: fakeState) {
            isFake = true
            fakeName = fakeState
            clock = .fixed
            screen = s
        } else {
            isFake = false
            fakeName = nil
            clock = .live
        }
        continued.onExpire = { [weak grace] in grace?.continuedExpired() }
    }

    /// The scene went to the foreground: clear stale notices, allow a new grace period.
    func didBecomeActive() {
        grace?.didBecomeActive()
    }

    var serverURL: String { client.configuration.serverURL }

    /// Where received files are saved: Documents/Received (visible in Files).
    static var receivedDir: URL {
        FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Received", isDirectory: true)
    }

    // MARK: Opening a link

    private static let linkLog = Logger(subsystem: "io.zyno.sp2p", category: "links")
    /// The last link opened and when, so one link delivered twice (as a URL
    /// and as a Universal Link activity) opens once.
    private var lastLink: (input: String, at: Date)?

    func openLink(_ input: String, now: Date = .now) {
        guard !isFake else { return }
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        // Never log the link itself: its fragment is the transfer code.
        let scheme = URL(string: trimmed)?.scheme ?? "?"
        if let last = lastLink, last.input == trimmed, now.timeIntervalSince(last.at) < 3 {
            Self.linkLog.debug("duplicate \(scheme, privacy: .public) link ignored")
            return
        }
        lastLink = (trimmed, now)
        switch screen {
        case .home:
            break
        case .transfer(let t) where t.isActive:
            Self.linkLog.info("\(scheme, privacy: .public) link refused: transfer active")
            notice = "Finish or cancel the current transfer first."
            return
        case .link, .transfer:
            // A preview not yet accepted, or a finished transfer: the new
            // link replaces it.
            dismiss()
        }
        Self.linkLog.info("opening \(scheme, privacy: .public) link")
        notice = nil
        let parsed: SP2PLink
        do {
            parsed = try SP2PLink.parse(trimmed, defaultServer: serverURL)
        } catch {
            notice = SP2PError(code: "invalid_link", message: (error as? SP2PError)?.message).message
            return
        }
        link = parsed
        preview = nil
        screen = .link(
            LinkState(
                status: .loading, host: parsed.host,
                defaultServer: parsed.isDefaultServer(serverURL), postQuantum: parsed.postQuantum))
        fetchPreview()
    }

    private func fetchPreview() {
        guard let link else { return }
        previewTask?.cancel()
        previewTask = Task { [client] in
            do {
                let p = try await client.fetchPreview(link: link)
                if Task.isCancelled { return }
                self.preview = p
                self.updateLink {
                    $0.status = .ready
                    $0.name = p.name
                    $0.size = p.size
                    $0.isFolder = p.isFolder
                    $0.fileCount = p.fileCount
                    $0.error = nil
                }
            } catch {
                if Task.isCancelled { return }
                let e = error as? SP2PError ?? SP2PError(code: "internal")
                self.updateLink {
                    $0.status = e.isSoftPreviewFailure ? .unavailable : .failed
                    $0.error = ErrorInfo(e)
                }
            }
        }
    }

    private func updateLink(_ f: (inout LinkState) -> Void) {
        guard case .link(var l) = screen else { return }
        f(&l)
        screen = .link(l)
    }

    func retryPreview() {
        updateLink {
            $0.status = .loading
            $0.error = nil
        }
        fetchPreview()
    }

    func accept() {
        guard let link, case .link(let l) = screen, l.status == .ready || l.status == .unavailable else { return }
        var t = TransferState(kind: .receive, status: .connecting)
        t.host = l.host
        t.name = l.name
        t.size = l.size
        t.isFolder = l.isFolder
        t.fileCount = l.fileCount
        do {
            let tr = try client.startReceive(
                link: link, approvedPreview: l.status == .ready ? preview : nil,
                outputDir: Self.receivedDir, maxBytes: Self.freeSpace)
            screen = .transfer(t)
            consume(tr)
        } catch {
            fail(error, kind: .receive, base: t)
        }
    }

    func decline() {
        previewTask?.cancel()
        link = nil
        preview = nil
        screen = .home
    }

    // MARK: Sending

    func startSend(urls: [URL]) {
        guard !isFake, !urls.isEmpty else { return }
        // A link may have arrived while the picker was open.
        guard case .home = screen else { return }
        notice = nil
        var t = TransferState(kind: .send, status: .preparing)
        t.name = urls.count == 1 ? urls[0].lastPathComponent : "\(urls.count) items"
        t.fileCount = Int64(urls.count)
        t.size = Self.totalSize(urls)
        do {
            let tr = try client.startSend(urls: urls)
            screen = .transfer(t)
            consume(tr)
        } catch {
            endStaging()
            fail(error, kind: .send, base: t)
        }
    }

    /// Sends photos and videos from the picker: each original is copied into a
    /// staging dir (the picker's temp file is only valid while it loads), then
    /// the usual send runs over the staged files.
    func startPhotoSend(items: [PhotosPickerItem]) {
        guard !isFake, !items.isEmpty else { return }
        guard case .home = screen else { return }
        notice = nil
        var t = TransferState(kind: .send, status: .preparing)
        t.name = items.count == 1 ? "1 photo or video" : "\(items.count) photos and videos"
        t.fileCount = Int64(items.count)
        t.copying = true
        let dir: URL
        do {
            dir = try SendStaging.begin()
        } catch {
            notice = "Couldn't prepare the selection. Check free space and try again."
            return
        }
        stagingDir = dir
        screen = .transfer(t)
        loadTask?.cancel()
        loadTask = Task {
            var urls: [URL] = []
            for (i, item) in items.enumerated() {
                var picked: PickedFile?
                var failure: Error?
                do { picked = try await item.loadTransferable(type: PickedFile.self) } catch { failure = error }
                // A cancelled or superseded load may still have copied a file
                // (into this or a newer selection's dir): delete it.
                if Task.isCancelled || self.stagingDir != dir {
                    if let p = picked { try? FileManager.default.removeItem(at: p.url) }
                    return
                }
                guard let picked, picked.url.deletingLastPathComponent().standardizedFileURL == dir.standardizedFileURL else {
                    if let picked { try? FileManager.default.removeItem(at: picked.url) }
                    self.abortPhotoSend(SendStaging.loadFailureMessage(failure, index: i + 1, count: items.count))
                    return
                }
                urls.append(picked.url)
                self.updateTransfer { $0.prepDone = Int64(i + 1) }
            }
            self.loadTask = nil
            self.beginStagedSend(urls: urls)
        }
    }

    private func abortPhotoSend(_ message: String) {
        loadTask = nil
        endStaging()
        screen = .home
        notice = message
    }

    private func beginStagedSend(urls: [URL]) {
        guard case .transfer(var t) = screen, t.status == .preparing else { return }
        t.name = urls.count == 1 ? urls[0].lastPathComponent : "\(urls.count) items"
        t.copying = false
        t.size = Self.totalSize(urls)
        do {
            let tr = try client.startSend(urls: urls)
            screen = .transfer(t)
            consume(tr)
        } catch {
            endStaging()
            fail(error, kind: .send, base: t)
        }
    }

    private func endStaging() {
        SendStaging.end(stagingDir)
        stagingDir = nil
    }

    // MARK: Transfer control

    func cancel() {
        if loadTask != nil {
            loadTask?.cancel()
            loadTask = nil
            endStaging()
            screen = .home
            return
        }
        transfer?.cancel()
    }

    func approve(_ allow: Bool) {
        transfer?.approve(allow)
        // Accepting has no close event from the core; a decline ends the
        // transfer with an error that replaces the card.
        if allow { updateTransfer { $0.approvalAccepted() } }
    }

    func answerRelay(_ allow: Bool) {
        transfer?.answerRelay(allow)
        updateTransfer { $0.restoreAfterRelay() }
    }

    private func updateTransfer(_ f: (inout TransferState) -> Void) {
        guard case .transfer(var t) = screen else { return }
        f(&t)
        screen = .transfer(t)
    }

    #if DEBUG
    /// Tests only: puts the model on a given screen.
    func setScreenForTesting(_ s: Screen) { screen = s }
    #endif

    /// Leaves a finished or failed screen (and abandons a running transfer).
    func dismiss() {
        loadTask?.cancel()
        loadTask = nil
        endStaging()
        transfer?.cancel()
        eventTask?.cancel()
        transfer = nil
        link = nil
        preview = nil
        screen = .home
    }

    private func fail(_ error: Error, kind: TransferState.Kind, base: TransferState) {
        var t = base
        t.kind = kind
        let e = error as? SP2PError ?? SP2PError(code: "internal")
        t.error = ErrorInfo(e)
        t.status = e.isCancelled ? .cancelled : .failed
        screen = .transfer(t)
    }

    private func consume(_ tr: SP2PTransfer) {
        transfer = tr
        eventTask?.cancel()
        eventTask = Task {
            for await event in tr.events {
                if case .updateAvailable(let v) = event {
                    if SP2PClient.isNewer(v, than: updateAvailable ?? SP2PConfiguration.bundleVersion) {
                        updateAvailable = v
                    }
                    continue
                }
                guard case .transfer(var t) = screen else { continue }
                t.apply(event)
                screen = .transfer(t)
            }
            // The send is over (done, failed or cancelled): the staged copies can go.
            if tr === self.transfer { self.endStaging() }
        }
    }

    // MARK: Helpers

    /// The size of the picked files, or -1 when it isn't cheap to know (a folder).
    static func totalSize(_ urls: [URL]) -> Int64 {
        var total: Int64 = 0
        for url in urls {
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            guard let v = try? url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey]),
                v.isRegularFile == true, let size = v.fileSize
            else { return -1 }
            total += Int64(size)
        }
        return total
    }

    private static var freeSpace: Int64 {
        let v = try? FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
            .resourceValues(forKeys: [.volumeAvailableCapacityForImportantUsageKey])
        return v?.volumeAvailableCapacityForImportantUsage ?? 0
    }

    /// Starts, updates and ends the background grace period (and the optional
    /// iOS 26 continued task) as the screen changes.
    private func syncBackground(from old: Screen) {
        guard let grace, !isFake else { return }
        grace.continuedActive = continued.isRunning
        grace.update(from: old, to: screen)
        continued.sync(screen, inBackground: UIApplication.shared.isInBackground)
        grace.continuedActive = continued.isRunning
    }

    func didEnterBackground() {
        grace?.didEnterBackground()
    }

    /// Keep the screen on only while a transfer needs the app open.
    private func updateIdleTimer() {
        guard !isFake else { return }
        var busy = false
        if case .transfer(let t) = screen { busy = t.isActive }
        UIApplication.shared.isIdleTimerDisabled = busy
    }
}
