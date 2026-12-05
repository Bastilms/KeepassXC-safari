// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "KeePassXCKit",
    platforms: [.macOS(.v15)],
    products: [
        .library(name: "KeePassXCKit", targets: ["KeePassXCKit"]),
    ],
    targets: [
        .target(
            name: "KeePassXCKit",
            resources: [
                .copy("Resources/nacl.min.js"),
                .copy("Resources/nacl-util.min.js"),
            ]
        ),
        .testTarget(
            name: "KeePassXCKitTests",
            dependencies: ["KeePassXCKit"]
        ),
    ]
)
