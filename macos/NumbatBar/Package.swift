// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "NumbatBar",
    platforms: [.macOS(.v14)],
    products: [
        .executable(name: "NumbatBar", targets: ["NumbatBar"]),
        .executable(name: "NumbatBarSnapshots", targets: ["NumbatBarSnapshots"]),
    ],
    targets: [
        .target(name: "NumbatBarCore", resources: [.copy("Resources/rule-catalog.json")]),
        .target(name: "NumbatBarUI", dependencies: ["NumbatBarCore"]),
        .executableTarget(
            name: "NumbatBar",
            dependencies: ["NumbatBarCore", "NumbatBarUI"]
        ),
        .executableTarget(
            name: "NumbatBarSnapshots",
            dependencies: ["NumbatBarCore", "NumbatBarUI"]
        ),
        .testTarget(
            name: "NumbatBarCoreTests",
            dependencies: ["NumbatBarCore"]
        ),
    ]
)
