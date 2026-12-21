// SPDX-License-Identifier: MIT

@preconcurrency import Appcore
import Foundation

/// A parsed transfer link. Parsing is local; nothing touches the network.
public struct SP2PLink: @unchecked Sendable {
    let raw: AppcoreLink

    /// Parses a full link (`https://host/r#code`, `sp2p://host/r#code`) or a bare `id-seed` code.
    public static func parse(_ input: String, defaultServer: String = SP2PConfiguration.defaultServerURL) throws -> SP2PLink {
        var err: NSError?
        guard let raw = AppcoreParseLink(input.trimmingCharacters(in: .whitespacesAndNewlines), defaultServer, &err) else {
            throw err.map { SP2PError($0) } ?? SP2PError(code: "invalid_link")
        }
        return SP2PLink(raw: raw)
    }

    /// Host with any explicit port, for display.
    public var host: String { raw.host() }
    public var serverURL: String { raw.serverURL() }
    /// The session identifier (not secret).
    public var sessionID: String { raw.sessionID() }
    /// False for a legacy link without the hybrid post-quantum suite.
    public var postQuantum: Bool { raw.postQuantum() }
    /// The full https link, including the secret code.
    public var shareURL: String { raw.shareURL() }

    public func isDefaultServer(_ defaultServer: String = SP2PConfiguration.defaultServerURL) -> Bool {
        raw.isDefaultServer(defaultServer)
    }
}

/// What the sender is sharing, as the sender described it.
public struct SP2PPreview: @unchecked Sendable {
    let raw: AppcorePreview

    public var name: String { raw.name }
    public var size: Int64 { raw.size }
    public var isFolder: Bool { raw.isFolder }
    public var fileCount: Int64 { raw.fileCount }
}

public struct SP2PConfiguration: Sendable {
    public static let defaultServerURL = "https://sp2p.io"

    public var serverURL: String
    public var clientApp: String
    public var clientVersion: String
    /// Use a TURN relay without prompting.
    public var allowRelay: Bool

    public init(
        serverURL: String = SP2PConfiguration.defaultServerURL,
        clientApp: String = "ios",
        clientVersion: String = SP2PConfiguration.bundleVersion,
        allowRelay: Bool = false
    ) {
        self.serverURL = serverURL
        self.clientApp = clientApp
        self.clientVersion = clientVersion
        self.allowRelay = allowRelay
    }

    public static var bundleVersion: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
    }

    func makeOptions() -> AppcoreOptions {
        let o = AppcoreNewOptions()!
        o.serverURL = serverURL
        o.clientApp = clientApp
        o.clientVersion = clientVersion
        o.allowRelay = allowRelay
        o.cacheDir = FileManager.default.temporaryDirectory.path
        return o
    }
}
