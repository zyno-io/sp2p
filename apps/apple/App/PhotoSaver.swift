// SPDX-License-Identifier: MIT

import Photos
import SwiftUI
import UIKit

/// Saves a received image or video to the Photos library (add-only access).
enum PhotoSaver {
    enum Outcome: Equatable {
        case saved
        case denied
        case failed(String)
    }

    static func save(_ url: URL, kind: ReceivedMedia.Kind) async -> Outcome {
        var status = PHPhotoLibrary.authorizationStatus(for: .addOnly)
        if status == .notDetermined {
            status = await PHPhotoLibrary.requestAuthorization(for: .addOnly)
        }
        guard status == .authorized || status == .limited else { return .denied }
        do {
            try await PHPhotoLibrary.shared().performChanges {
                let request = PHAssetCreationRequest.forAsset()
                let options = PHAssetResourceCreationOptions()
                options.originalFilename = url.lastPathComponent
                request.addResource(with: kind == .photo ? .photo : .video, fileURL: url, options: options)
            }
            return .saved
        } catch {
            return .failed(error.localizedDescription)
        }
    }
}

/// Exports a copy of a file through the system Files picker.
struct FileExporter: UIViewControllerRepresentable {
    var url: URL
    var onDone: (Bool) -> Void

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let p = UIDocumentPickerViewController(forExporting: [url], asCopy: true)
        p.delegate = context.coordinator
        return p
    }

    func updateUIViewController(_ vc: UIDocumentPickerViewController, context: Context) {}

    func makeCoordinator() -> Coordinator { Coordinator(onDone: onDone) }

    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        let onDone: (Bool) -> Void
        init(onDone: @escaping (Bool) -> Void) { self.onDone = onDone }
        func documentPicker(_ c: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) { onDone(true) }
        func documentPickerWasCancelled(_ c: UIDocumentPickerViewController) { onDone(false) }
    }
}
