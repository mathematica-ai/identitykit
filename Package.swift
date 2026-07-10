// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "IdentityKit",
    platforms: [.macOS(.v12), .iOS(.v15), .tvOS(.v15), .visionOS(.v1)],
    products: [
        .library(name: "IdentityKit", targets: ["IdentityKit"]),
    ],
    targets: [
        .target(name: "IdentityKit"),
        .testTarget(name: "IdentityKitTests", dependencies: ["IdentityKit"]),
    ]
)
