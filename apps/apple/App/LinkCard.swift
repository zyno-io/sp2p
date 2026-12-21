// SPDX-License-Identifier: MIT

import SwiftUI

/// An incoming link before accepting: preview, warnings, Accept / Decline.
struct LinkCard: View {
    @Environment(AppModel.self) private var model
    var link: LinkState

    var body: some View {
        switch link.status {
        case .loading:
            Card(kicker: "Incoming link", title: "Fetching details…", subtitle: link.host) {
                ProgressView()
                Button("Decline") { model.decline() }.buttonStyle(FillButtonStyle())
            }
        case .ready:
            Card(
                kicker: "Ready to receive", title: link.name,
                subtitle: sub
            ) {
                warnings
                Text("Saves to SP2P › Received in the Files app.").font(.footnote).foregroundStyle(.secondary)
                ActionRow {
                    Button("Accept") { model.accept() }.primaryAction()
                    Button("Decline") { model.decline() }
                }
            }
        case .unavailable:
            Card(kicker: "Incoming link", title: "Details unavailable", subtitle: link.host) {
                if let e = link.error { ErrorBlock(error: e) }
                warnings
                ActionRow {
                    Button("Accept anyway") { model.accept() }.primaryAction()
                    Button("Retry") { model.retryPreview() }
                    Button("Decline") { model.decline() }
                }
            }
        case .failed:
            Card(kicker: "Incoming link", title: "Can't open this link", subtitle: link.host) {
                if let e = link.error { ErrorBlock(error: e) }
                ActionRow { Button("Dismiss") { model.decline() } }
            }
        }
    }

    private var sub: String {
        let meta = Format.describe(size: link.size, isFolder: link.isFolder, fileCount: link.fileCount)
        return (meta.isEmpty ? "" : meta + " · ") + "from \(link.host)"
    }

    @ViewBuilder private var warnings: some View {
        if !link.defaultServer {
            Banner(text: "This link uses another server: \(link.host). Only continue if you trust it.")
        }
        if !link.postQuantum {
            Banner(text: "This sender uses legacy encryption without post-quantum protection.")
        }
    }
}
