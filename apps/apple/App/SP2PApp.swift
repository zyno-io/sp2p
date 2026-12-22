// SPDX-License-Identifier: MIT

import SwiftUI

@main
struct SP2PApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @State private var model = AppModel(fakeState: UserDefaults.standard.string(forKey: "SP2PFakeState"))

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(model)
                // sp2p://host/r#code and Universal Links (https://sp2p.io/r#code), from
                // Camera, Safari, Messages or another app. SwiftUI delivers both here.
                .onOpenURL { model.openLink($0.absoluteString) }
                // Universal Links can also arrive as a browsing activity;
                // openLink drops the duplicate when both paths deliver it.
                .onContinueUserActivity(NSUserActivityTypeBrowsingWeb) { activity in
                    if let url = activity.webpageURL { model.openLink(url.absoluteString) }
                }
                .onChange(of: scenePhase) { _, phase in
                    if phase == .active { model.didBecomeActive() }
                    if phase == .background { model.didEnterBackground() }
                }
        }
    }
}
