// swift-tools-version: 5.9
// SPDX-License-Identifier: MPL-2.0

import PackageDescription

// Gives default Swift CodeQL autobuild a project to discover. The macOS
// distribution and bundling entry point remains packaging/macos/build-dmg.sh.
let package = Package(
    name: "RustleSyncMacOSTools",
    platforms: [.macOS(.v11)],
    targets: [
        .executableTarget(
            name: "RustleSyncApp",
            path: "packaging/macos",
            exclude: ["Info.plist.template", "build-dmg.sh", "make-icon.swift"],
            sources: ["RustleSyncApp.swift"]
        ),
        .executableTarget(
            name: "MakeRustleSyncIcon",
            path: "packaging/macos",
            exclude: ["Info.plist.template", "build-dmg.sh", "RustleSyncApp.swift"],
            sources: ["make-icon.swift"]
        ),
    ]
)
