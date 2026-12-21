// SPDX-License-Identifier: MIT

import CoreTransferable
import Foundation
import UIKit
import UniformTypeIdentifiers

/// Per-send staging directories under the app's tmp dir. The Photos picker
/// hands out temp files that are only valid inside the load callback, so each
/// item is copied here, sent from here, and the directory is deleted when the
/// send ends (and on launch, for dirs a crash or kill left behind).
enum SendStaging {
    static var root: URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("SP2PSend", isDirectory: true)
    }

    private static let lock = NSLock()
    nonisolated(unsafe) private static var active: URL?

    /// Creates an empty staging dir and makes it the target of `PickedFile` imports.
    static func begin(in root: URL = SendStaging.root) throws -> URL {
        let dir = root.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        lock.lock()
        active = dir
        lock.unlock()
        return dir
    }

    static func end(_ dir: URL?) {
        guard let dir else { return }
        lock.lock()
        if active == dir { active = nil }
        lock.unlock()
        try? FileManager.default.removeItem(at: dir)
    }

    /// Deletes every staging dir under `root`. Call at launch, before any send.
    static func purgeStale(in root: URL = SendStaging.root) {
        try? FileManager.default.removeItem(at: root)
    }

    /// Copies `source` into the active staging dir, keeping its name (made unique).
    /// The caller checks the result is inside the dir it started the load for.
    static func copyIn(_ source: URL) throws -> URL {
        lock.lock()
        let dir = active
        lock.unlock()
        guard let dir else { throw CocoaError(.fileWriteUnknown) }
        return try copy(source, into: dir)
    }

    /// True when the error (or one it wraps) is "no space left".
    static func isOutOfSpace(_ error: Error?) -> Bool {
        var e = error as NSError?
        while let cur = e {
            if cur.domain == NSCocoaErrorDomain, cur.code == NSFileWriteOutOfSpaceError { return true }
            if cur.domain == NSPOSIXErrorDomain, cur.code == Int(ENOSPC) { return true }
            e = cur.userInfo[NSUnderlyingErrorKey] as? NSError
        }
        return false
    }

    /// The notice for a photo or video that couldn't be staged.
    static func loadFailureMessage(_ error: Error?, index: Int, count: Int) -> String {
        if isOutOfSpace(error) {
            return "Not enough free space on this device to prepare your selection. Free up some space and try again. Nothing was sent."
        }
        return "Couldn't load item \(index) of \(count) from your library. It may be in iCloud and unavailable offline. Nothing was sent."
    }

    static func copy(_ source: URL, into dir: URL) throws -> URL {
        let fm = FileManager.default
        let base = source.deletingPathExtension().lastPathComponent
        let ext = source.pathExtension
        var n = 1
        while true {
            let name = n == 1 ? source.lastPathComponent : (ext.isEmpty ? "\(base) \(n)" : "\(base) \(n).\(ext)")
            let dest = dir.appendingPathComponent(name)
            n += 1
            if fm.fileExists(atPath: dest.path) { continue }
            do {
                try fm.copyItem(at: source, to: dest)
                return dest
            } catch let e as CocoaError where e.code == .fileWriteFileExists {
                continue  // lost a race for the name
            }
        }
    }
}

/// A picked photo or video, already copied into the staging dir. The closure
/// runs while the picker's temp file is still valid.
struct PickedFile: Transferable {
    let url: URL

    static var transferRepresentation: some TransferRepresentation {
        // Explicit types, images first: a Live Photo is then imported as its
        // original image, never as the com.apple.live-photo-bundle directory.
        FileRepresentation(importedContentType: .image) { received in
            PickedFile(url: try SendStaging.copyIn(received.file))
        }
        FileRepresentation(importedContentType: .movie) { received in
            PickedFile(url: try SendStaging.copyIn(received.file))
        }
    }
}

/// Whether a received file can go to the Photos library.
enum ReceivedMedia {
    enum Kind: Equatable { case photo, video }

    /// `.photo` or `.video` for a single image or video file, else nil.
    /// Decided by the file's UTType (its extension when the file isn't readable).
    static func kind(path: String, isFolder: Bool, fileCount: Int64) -> Kind? {
        guard !isFolder, fileCount <= 1, !path.isEmpty else { return nil }
        let url = URL(fileURLWithPath: path)
        var isDir: ObjCBool = false
        if FileManager.default.fileExists(atPath: path, isDirectory: &isDir), isDir.boolValue { return nil }
        let type = (try? url.resourceValues(forKeys: [.contentTypeKey]))?.contentType
            ?? UTType(filenameExtension: url.pathExtension)
        guard let type else { return nil }
        if photoTypes.contains(where: { type.conforms(to: $0) }) { return .photo }
        if type.conforms(to: .movie), videoCompatible(path) { return .video }
        return nil
    }

    /// Image formats the Photos library imports.
    static let photoTypes: [UTType] = [.jpeg, .heic, .heif, .png, .gif, .tiff, .webP, .rawImage]

    private static func videoCompatible(_ path: String) -> Bool {
        // The fake states' paths don't exist; accept them by type only.
        guard FileManager.default.fileExists(atPath: path) else { return true }
        return UIVideoAtPathIsCompatibleWithSavedPhotosAlbum(path)
    }
}
