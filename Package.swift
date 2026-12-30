// swift-tools-version:5.10
// The Swift side of the nimbus core for the macOS and iOS apps
// (ADR-0047). The apps, their Network Extension targets, signing and
// entitlements live in the app's repository; this package gives them:
//
//   NimbusTunnelKit  runs the core in a packet tunnel provider
//   NimbusAPI        the agent's local API v1 (ADR-0046), for the app
//   NimbusDoctor     the connection check, run in the app (ADR-0054)
//
// NimbusCore is the Go core as an XCFramework. A tagged release points at
// its zipped release asset (ADR-0059), so the app can depend on a version;
// a local checkout with 'make apple-lib' run uses its own build instead.
import Foundation
import PackageDescription

// Set by the release workflow for the tag; empty between releases.
let coreVersion = "v0.1.4-fix2"
let coreChecksum = "a9f106d50e908f0711615db054c7450267f790fa830b228160132c7d01eebefb"

let localCore = "apple/build/NimbusCore.xcframework"
let packageDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent().path
let core: Target = coreVersion.isEmpty || FileManager.default.fileExists(atPath: packageDir + "/" + localCore)
    ? .binaryTarget(name: "NimbusCore", path: localCore)
    : .binaryTarget(
        name: "NimbusCore",
        url: "https://github.com/keans/nimbus/releases/download/\(coreVersion)/NimbusCore.xcframework.zip",
        checksum: coreChecksum
    )

let package = Package(
    name: "Nimbus",
    platforms: [.macOS(.v14), .iOS(.v17)],
    products: [
        .library(name: "NimbusAPI", targets: ["NimbusAPI"]),
        .library(name: "NimbusTunnelKit", targets: ["NimbusTunnelKit"]),
        .library(name: "NimbusDoctor", targets: ["NimbusDoctor"]),
    ],
    targets: [
        core,
        .target(name: "NimbusAPI", path: "apple/Sources/NimbusAPI"),
        .target(
            name: "NimbusTunnelKit",
            dependencies: ["NimbusCore", "NimbusAPI"],
            path: "apple/Sources/NimbusTunnelKit",
            linkerSettings: [
                // What the Go runtime needs on Apple platforms.
                .linkedFramework("CoreFoundation"),
                .linkedFramework("Security"),
                .linkedLibrary("resolv"),
                .linkedFramework("NetworkExtension"),
            ]
        ),
        .target(
            name: "NimbusDoctor",
            dependencies: ["NimbusCore", "NimbusAPI"],
            path: "apple/Sources/NimbusDoctor",
            linkerSettings: [
                .linkedFramework("CoreFoundation"),
                .linkedFramework("Security"),
                .linkedLibrary("resolv"),
            ]
        ),
        .testTarget(name: "NimbusDoctorTests", dependencies: ["NimbusDoctor"], path: "apple/Tests/NimbusDoctorTests"),
        .testTarget(name: "NimbusAPITests", dependencies: ["NimbusAPI"], path: "apple/Tests/NimbusAPITests"),
        .testTarget(name: "NimbusTunnelKitTests", dependencies: ["NimbusTunnelKit"], path: "apple/Tests/NimbusTunnelKitTests"),
    ]
)
