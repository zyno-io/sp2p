// SPDX-License-Identifier: MIT

import SwiftUI
import UniformTypeIdentifiers

/// Every transfer state, send or receive.
struct TransferCard: View {
    @Environment(AppModel.self) private var model
    var transfer: TransferState

    private var send: Bool { transfer.kind == .send }
    private var kicker: String { send ? "Sending" : "Receiving" }
    private var meta: String {
        Format.describe(size: transfer.size, isFolder: transfer.isFolder, fileCount: transfer.fileCount)
    }

    var body: some View {
        switch transfer.status {
        case .preparing:
            Card(kicker: kicker, title: "Preparing…", subtitle: transfer.name) {
                if send && transfer.fileCount > 0 {
                    ProgressView(value: Double(transfer.prepDone), total: Double(transfer.fileCount))
                    Text("Copying \(min(transfer.prepDone + 1, transfer.fileCount)) of \(transfer.fileCount)…")
                        .font(.subheadline.monospacedDigit()).foregroundStyle(.secondary)
                }
                cancelButton("Cancel")
            }
        case .waiting:
            WaitingCard(transfer: transfer, meta: meta)
        case .connecting:
            Card(kicker: kicker, title: transfer.name.isEmpty ? connectingText : transfer.name,
                 subtitle: [connectingText, meta].filter { !$0.isEmpty }.joined(separator: " · ")) {
                if !transfer.verifyCode.isEmpty { VerifyBlock(code: transfer.verifyCode) }
                cancelButton("Cancel")
            }
        case .approval:
            let a = transfer.approval
            Card(kicker: "Incoming transfer", title: a?.name ?? transfer.name,
                 subtitle: a.map { Format.describe(size: $0.size, isFolder: $0.isFolder, fileCount: $0.fileCount) }) {
                Text("Do you want to accept this transfer?")
                if !transfer.verifyCode.isEmpty { VerifyBlock(code: transfer.verifyCode) }
                ActionRow {
                    Button("Accept") { model.approve(true) }.primaryAction()
                    Button("Decline") { model.approve(false) }
                }
            }
        case .relay:
            Card(kicker: kicker, title: transfer.name, subtitle: meta) {
                Banner(text: "No direct connection. Send through the relay? Data stays end-to-end encrypted.")
                ActionRow {
                    Button("Use relay") { model.answerRelay(true) }.primaryAction()
                    Button("Don't") { model.answerRelay(false) }
                }
            }
        case .transferring:
            progress
        case .done:
            doneCard
        case .failed, .cancelled:
            Card(kicker: kicker, title: transfer.name.isEmpty ? (send ? "Send" : "Receive") : transfer.name, subtitle: meta) {
                if transfer.status == .cancelled && transfer.error == nil {
                    Text("Cancelled.")
                } else if let e = transfer.error, transfer.status == .failed {
                    ErrorBlock(error: e)
                } else {
                    Text("Cancelled.")
                }
                ActionRow { Button("Dismiss") { model.dismiss() } }
            }
        }
    }

    private var connectingText: String {
        transfer.peerType.isEmpty ? "Connecting…" : "Connected to \(transfer.peerType)"
    }

    private func cancelButton(_ label: String) -> some View {
        Button(label) { model.cancel() }.buttonStyle(FillButtonStyle())
    }

    private var progress: some View {
        let total = transfer.total > 0 ? transfer.total : transfer.size
        let pct = Format.percent(transfer.done, total)
        return Card(kicker: kicker, title: transfer.name, subtitle: meta) {
            HStack(spacing: 8) {
                if let m = methodLabel { Badge(text: m) }
                if transfer.relayed { Badge(text: "Relayed", warning: true) }
            }
            ProgressView(value: Double(pct), total: 100)
            Text(total > 0
                 ? "\(Format.size(transfer.done)) of \(Format.size(total)) · \(pct)%"
                 : Format.size(transfer.done))
                .font(.subheadline.monospacedDigit()).foregroundStyle(.secondary)
            if !transfer.verifyCode.isEmpty { VerifyBlock(code: transfer.verifyCode) }
            cancelButton("Cancel")
        }
    }

    private var methodLabel: String? {
        switch transfer.method {
        case "tcp": return "Direct TCP"
        case "webrtc": return "WebRTC"
        default: return nil
        }
    }

    private var doneCard: some View {
        Card {
            VStack(spacing: 8) {
                Image(systemName: "checkmark.circle.fill").font(.system(size: 44)).foregroundStyle(.green)
                if send {
                    let detail = [
                        transfer.size >= 0 ? Format.size(transfer.size) : "",
                        transfer.durationMs > 0 ? "in \(Format.duration(ms: transfer.durationMs))" : "",
                    ].filter { !$0.isEmpty }.joined(separator: " ")
                    Text("Sent \(transfer.name)").font(.title3.weight(.semibold)).multilineTextAlignment(.center)
                    if !detail.isEmpty { Text("(\(detail))").foregroundStyle(.secondary) }
                } else {
                    Text("Saved \(transfer.name)").font(.title3.weight(.semibold)).multilineTextAlignment(.center)
                    Text(transfer.isFolder
                         ? "The folder is in SP2P › Received in the Files app"
                         : "SP2P › Received in the Files app")
                        .font(.subheadline).foregroundStyle(.secondary)
                    if !meta.isEmpty { Text(meta).font(.footnote).foregroundStyle(.secondary) }
                }
            }
            .frame(maxWidth: .infinity)
            if !send && !transfer.savedPath.isEmpty {
                SaveActions(transfer: transfer)
            }
            ActionRow {
                if !send && !transfer.savedPath.isEmpty {
                    ShareLink(item: URL(fileURLWithPath: transfer.savedPath)) {
                        Label("Share…", systemImage: "square.and.arrow.up").frame(maxWidth: .infinity)
                    }
                }
                Button("Done") { model.dismiss() }.primaryAction()
            }
        }
    }
}

struct Badge: View {
    var text: String
    var warning = false
    var body: some View {
        Text(text).font(.caption.weight(.medium))
            .padding(.horizontal, 8).padding(.vertical, 3)
            .background((warning ? Color.orange : Color.accentColor).opacity(0.15), in: Capsule())
    }
}

/// A send waiting for a receiver: QR, link, expiry, copy and share.
struct WaitingCard: View {
    @Environment(AppModel.self) private var model
    var transfer: TransferState
    var meta: String
    @State private var copied = false

    var body: some View {
        Card(kicker: "Sharing", title: transfer.name, subtitle: meta) {
            if !transfer.signaling.isEmpty {
                Banner(text: transfer.signaling == "reconnecting"
                       ? "Reconnecting to the server. The link may not work until it is back."
                       : "Server connection: \(transfer.signaling)")
            }
            QRView(text: transfer.shareURL).frame(maxWidth: 240).frame(maxWidth: .infinity)
            Text(transfer.shareURL)
                .font(.footnote.monospaced())
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
            Text("Waiting for the receiver. Keep SP2P open.").foregroundStyle(.secondary)
            let expires = Format.expiry(transfer.expiresAt, clock: model.clock)
            if !expires.isEmpty { Text("The link expires \(expires).").foregroundStyle(.secondary) }
            if let r = transfer.rearm {
                Banner(text: "A receiver failed to connect; the link still works (\(r.attempt)/\(r.max)).")
            }
            ActionRow {
                if let url = URL(string: transfer.shareURL) {
                    ShareLink(item: url) {
                        Label("Share link…", systemImage: "square.and.arrow.up").frame(maxWidth: .infinity)
                    }
                    .primaryAction()
                }
                Button(copied ? "Copied" : "Copy link") {
                    // The link is a secret: let the pasteboard drop it when the link expires.
                    var options: [UIPasteboard.OptionsKey: Any] = [:]
                    if let e = transfer.expiresAt { options[.expirationDate] = e }
                    UIPasteboard.general.setItems([[UTType.plainText.identifier: transfer.shareURL]], options: options)
                    copied = true
                }
                Button("Stop sharing", role: .destructive) { model.cancel() }
            }
        }
    }
}

/// Save a received file to Photos (a single image or video) or to Files.
struct SaveActions: View {
    var transfer: TransferState
    @Environment(\.openURL) private var openURL
    @State private var photoResult: PhotoSaver.Outcome?
    @State private var savingPhoto = false
    @State private var exporting = false
    @State private var exported = false

    private var url: URL { URL(fileURLWithPath: transfer.savedPath) }
    private var media: ReceivedMedia.Kind? {
        ReceivedMedia.kind(path: transfer.savedPath, isFolder: transfer.isFolder, fileCount: transfer.fileCount)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            ActionRow {
                if let media {
                    Button {
                        savingPhoto = true
                        Task {
                            photoResult = await PhotoSaver.save(url, kind: media)
                            savingPhoto = false
                        }
                    } label: {
                        Label(media == .photo ? "Save to Photos" : "Save video to Photos", systemImage: "photo.badge.plus")
                            .frame(maxWidth: .infinity)
                    }
                    .primaryAction()
                    .disabled(savingPhoto || photoResult == .saved)
                }
                if !transfer.isFolder {
                    Button {
                        exporting = true
                    } label: {
                        Label("Save to Files…", systemImage: "folder.badge.plus").frame(maxWidth: .infinity)
                    }
                    .buttonStyle(FillButtonStyle())
                }
            }
            switch photoResult {
            case .saved:
                Text("Saved to Photos.").font(.subheadline).foregroundStyle(.green)
            case .denied:
                VStack(alignment: .leading, spacing: 4) {
                    Text("SP2P can't add to Photos. Allow it in Settings › SP2P › Photos.")
                        .font(.subheadline).foregroundStyle(.red)
                    Button("Open Settings") {
                        if let s = URL(string: UIApplication.openSettingsURLString) { openURL(s) }
                    }
                    .font(.subheadline)
                }
            case .failed(let m):
                Text("Couldn't save to Photos: \(m)").font(.subheadline).foregroundStyle(.red)
            case nil:
                EmptyView()
            }
            if exported { Text("Saved to Files.").font(.subheadline).foregroundStyle(.green) }
        }
        .sheet(isPresented: $exporting) {
            FileExporter(url: url) { ok in
                exporting = false
                if ok { exported = true }
            }
            .ignoresSafeArea()
        }
    }
}
