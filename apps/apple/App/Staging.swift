// SPDX-License-Identifier: MIT

import CoreTransferable
import Foundation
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
    static func copyIn(_ source: URL) throws -> URL {
        lock.lock()
        let dir = active
        lock.unlock()
        guard let dir else { throw CocoaError(.fileWriteUnknown) }
        return try copy(source, into: dir)
    }

    static func copy(_ source: URL, into dir: URL) throws -> URL {
        let fm = FileManager.default
        let base = source.deletingPathExtension().lastPathComponent
        let ext = source.pathExtension
        var dest = dir.appendingPathComponent(source.lastPathComponent)
        var n = 2
        while fm.fileExists(atPath: dest.path) {
            let name = ext.isEmpty ? "\(base) \(n)" : "\(base) \(n).\(ext)"
            dest = dir.appendingPathComponent(name)
            n += 1
        }
        try fm.copyItem(at: source, to: dest)
        return dest
    }
}

/// A picked photo or video, already copied into the staging dir. The closure
/// runs while the picker's temp file is still valid.
struct PickedFile: Transferable {
    let url: URL

    static var transferRepresentation: some TransferRepresentation {
        FileRepresentation(importedContentType: .item) { received in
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
        if type.conforms(to: .image) { return .photo }
        if type.conforms(to: .movie) { return .video }
        return nil
    }
}
