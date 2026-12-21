// SPDX-License-Identifier: MIT

import SwiftUI

@main
struct SP2PApp: App {
    @State private var model = AppModel(fakeState: UserDefaults.standard.string(forKey: "SP2PFakeState"))

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(model)
                // sp2p://host/r#code, from Camera, Safari or another app.
                .onOpenURL { model.openLink($0.absoluteString) }
        }
    }
}
