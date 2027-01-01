// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "InjectManager",
    platforms: [.iOS(.v15), .macOS(.v13)],
    products: [.library(name: "InjectManager", targets: ["InjectManager"])],
    targets: [
        .systemLibrary(name: "CSQLite", path: "Sources/Infrastructure/Persistence/CSQLite"),
        .target(name: "InjectManagerRuntimeBridgeC", path: "Bridges/RuntimeBridgeC", publicHeadersPath: "include"),
        .target(name: "InjectManagerArchiveBridgeC", path: "Bridges/ArchiveBridgeC", publicHeadersPath: "include", linkerSettings: [.linkedLibrary("z"), .linkedLibrary("bz2"), .linkedLibrary("lzma"), .linkedLibrary("zstd"), .unsafeFlags(["-L", "Bridges/ArchiveBridgeC/vendor-static"], .when(platforms: [.iOS]))]),
        .target(name: "InjectManager", dependencies: ["CSQLite", "InjectManagerRuntimeBridgeC", "InjectManagerArchiveBridgeC"], path: "Sources"),
        .testTarget(name: "InjectManagerTests", dependencies: ["InjectManager", "CSQLite"], path: "Tests/InjectManagerTests", exclude: ["Fixtures"])
    ],
    swiftLanguageVersions: [.v5]
)
