// swift-tools-version: 5.9
// SPDX-License-Identifier: MIT

import PackageDescription

// Appcore.xcframework is built by apps/apple/scripts/build.sh (gomobile) and
// copied here; it is gitignored.
let package = Package(
    name: "SP2PKit",
    platforms: [.iOS(.v17)],
    products: [
        .library(name: "SP2PKit", targets: ["SP2PKit"])
    ],
    targets: [
        .binaryTarget(name: "Appcore", path: "Appcore.xcframework"),
        .target(
            name: "SP2PKit",
            dependencies: ["Appcore"],
            linkerSettings: [.linkedLibrary("resolv")]
        ),
    ]
)
