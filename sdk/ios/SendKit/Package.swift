// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "SendKit",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "SendKit",
            targets: ["SendKit"]
        ),
    ],
    targets: [
        .binaryTarget(
            name: "SendCryptoFfiFFI",
            path: "SendCryptoFfi.xcframework"
        ),
        .target(
            name: "SendKit",
            dependencies: ["SendCryptoFfiFFI"],
            path: "Sources/SendKit"
        ),
        .testTarget(
            name: "SendKitTests",
            dependencies: ["SendKit"],
            path: "Tests/SendKitTests"
        ),
    ]
)
