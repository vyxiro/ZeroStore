// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "RepoCore",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
    ],
    products: [
        .library(name: "RepoCore", targets: ["RepoCore"]),
    ],
    targets: [
        .target(name: "RepoCore"),
        .testTarget(name: "RepoCoreTests", dependencies: ["RepoCore"]),
    ]
)
