// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "NumbatBar",
    platforms: [.macOS(.v14)],
    products: [
        .executable(name: "NumbatBar", targets: ["NumbatBar"]),
    ],
    targets: [
        .target(name: "NumbatBarCore", resources: [.copy("Resources/rule-catalog.json")]),
        .executableTarget(
            name: "NumbatBar",
            dependencies: ["NumbatBarCore"]
        ),
        .testTarget(
            name: "NumbatBarCoreTests",
            dependencies: ["NumbatBarCore"]
        ),
    ]
)
