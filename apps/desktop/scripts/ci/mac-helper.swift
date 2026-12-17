// SPDX-License-Identifier: MIT
//
// CI helper for the macOS launch tests (compiled with `swiftc -O`).
//
//   mac-helper url-handler <url>          print the app LaunchServices picks for the URL
//   mac-helper file-handlers <file> <dir> print every app that can open the file and the dir
//   mac-helper window-id <pid>            print the CGWindowID of the pid's main window
//
// Output is one path (or id) per line, prefixed "file:" / "dir:" for
// file-handlers. Exit 1 when nothing matches, 2 on usage errors.
import AppKit
import CoreGraphics
import Foundation

func fail(_ message: String, code: Int32) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(code)
}

let args = CommandLine.arguments
guard args.count >= 2 else {
    fail("usage: mac-helper url-handler <url> | file-handlers <file> <dir> | window-id <pid>", code: 2)
}

switch args[1] {
case "url-handler":
    guard args.count == 3, let url = URL(string: args[2]) else {
        fail("usage: mac-helper url-handler <url>", code: 2)
    }
    guard let app = NSWorkspace.shared.urlForApplication(toOpen: url) else {
        fail("no handler for \(url.scheme ?? "url")", code: 1)
    }
    print(app.path)

case "file-handlers":
    guard args.count == 4 else {
        fail("usage: mac-helper file-handlers <file> <dir>", code: 2)
    }
    var found = false
    for (label, path) in [("file", args[2]), ("dir", args[3])] {
        let url = URL(fileURLWithPath: path)
        for app in NSWorkspace.shared.urlsForApplications(toOpen: url) {
            print("\(label): \(app.path)")
            found = true
        }
    }
    if !found { exit(1) }

case "window-id":
    guard args.count == 3, let pid = Int32(args[2]) else {
        fail("usage: mac-helper window-id <pid>", code: 2)
    }
    let options: CGWindowListOption = [.optionOnScreenOnly, .excludeDesktopElements]
    guard let list = CGWindowListCopyWindowInfo(options, kCGNullWindowID) as? [[String: Any]] else {
        fail("CGWindowListCopyWindowInfo failed", code: 1)
    }
    var best: (id: Int, area: Double)?
    for window in list {
        guard let owner = window[kCGWindowOwnerPID as String] as? Int32, owner == pid,
              let layer = window[kCGWindowLayer as String] as? Int, layer == 0,
              let number = window[kCGWindowNumber as String] as? Int,
              let bounds = window[kCGWindowBounds as String] as? [String: Any],
              let width = bounds["Width"] as? Double, let height = bounds["Height"] as? Double,
              width >= 100, height >= 100 else { continue }
        if best == nil || width * height > best!.area {
            best = (number, width * height)
        }
    }
    guard let found = best else { fail("no on-screen window for pid \(pid)", code: 1) }
    print(found.id)

default:
    fail("unknown subcommand \(args[1])", code: 2)
}
