// swift-tools-version:5.9
// The Burrow macOS app: a SwiftUI front end that runs `burrow http --json` for each
// tunnel. Build and install it with ../install.sh.

import PackageDescription

let package = Package(
    name: "Burrow",
    platforms: [.macOS(.v13)],
    targets: [
        .executableTarget(name: "Burrow", path: "Sources/Burrow")
    ]
)
