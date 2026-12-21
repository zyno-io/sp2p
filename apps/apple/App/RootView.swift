// SPDX-License-Identifier: MIT

import SwiftUI

struct RootView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                    if let notice = model.notice {
                        NoticeBanner(text: notice) { model.notice = nil }
                    }
                    if let v = model.updateAvailable {
                        Banner(text: "SP2P \(v) is available.")
                    }
                    switch model.screen {
                    case .home:
                        HomeView()
                    case .link(let l):
                        LinkCard(link: l)
                    case .transfer(let t):
                        TransferCard(transfer: t)
                    }
                }
                .padding()
                .accessibilityElement(children: .contain)
                .accessibilityIdentifier(model.fakeName.map { "fake-\($0)" } ?? "root")
            }
            .scrollBounceBehavior(.basedOnSize)
            .background(Color(.systemGroupedBackground))
            .navigationTitle("SP2P")
            .navigationBarTitleDisplayMode(.inline)
        }
    }
}
