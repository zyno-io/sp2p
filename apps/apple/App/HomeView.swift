// SPDX-License-Identifier: MIT

import PhotosUI
import SwiftUI
import UniformTypeIdentifiers

struct HomeView: View {
    @Environment(AppModel.self) private var model
    @State private var importing = false
    @State private var pickedItems: [PhotosPickerItem] = []
    @State private var text = ""
    @FocusState private var focused: Bool

    var body: some View {
        VStack(spacing: 16) {
            Card(kicker: "Send", title: "Share files", subtitle: "End-to-end encrypted. Straight to the other device.") {
                Button {
                    importing = true
                } label: {
                    Label("Choose files…", systemImage: "doc.badge.plus").frame(maxWidth: .infinity)
                }
                .primaryAction()
                // Out-of-process picker: no Photos read permission is needed.
                // `.current` sends the original (HEIC/HEVC) without transcoding.
                PhotosPicker(
                    selection: $pickedItems, maxSelectionCount: nil,
                    matching: .any(of: [.images, .videos]), preferredItemEncoding: .current
                ) {
                    Label("Choose photos…", systemImage: "photo.on.rectangle").frame(maxWidth: .infinity)
                }
                .buttonStyle(FillButtonStyle())
            }
            Card(kicker: "Receive", title: "Open a link or code") {
                VStack(spacing: 10) {
                    TextField("Paste a link or code", text: $text)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .submitLabel(.go)
                        .focused($focused)
                        .padding(12)
                        .background(Color(.tertiarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 10))
                        .onSubmit(receive)
                    HStack(spacing: 10) {
                        PasteButton(payloadType: String.self) { strings in
                            if let s = strings.first { text = s }
                        }
                        .buttonBorderShape(.capsule)
                        Button("Receive", action: receive)
                            .buttonStyle(.borderedProminent)
                            .buttonBorderShape(.capsule)
                            .disabled(text.trimmingCharacters(in: .whitespaces).isEmpty)
                        Spacer(minLength: 0)
                    }
                    .controlSize(.large)
                }
                Text("Received files are saved to SP2P › Received in the Files app.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
        }
        .onChange(of: pickedItems) { _, items in
            guard !items.isEmpty else { return }
            pickedItems = []
            model.startPhotoSend(items: items)
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.item, .folder], allowsMultipleSelection: true) { result in
            if case .success(let urls) = result { model.startSend(urls: urls) }
        }
    }

    private func receive() {
        focused = false
        model.openLink(text)
        text = ""
    }
}
