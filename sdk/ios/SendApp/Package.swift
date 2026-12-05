// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "SendApp",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
    ],
    dependencies: [
        .package(path: "../SendKit"),
    ],
    targets: [
        .executableTarget(
            name: "SendApp",
            dependencies: ["SendKit"],
            path: "Sources/SendApp"
        ),
        .testTarget(
            name: "SendAppTests",
            dependencies: ["SendApp"]
        ),
    ]
)
