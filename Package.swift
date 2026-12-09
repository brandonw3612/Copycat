// swift-tools-version: 5.9
import Foundation
import PackageDescription

// Automatically updated by .github/workflows/release.yml when publishing a release.
let releaseURL = "https://github.com/ProjectCirrus/Copycat/releases/download/v0.1.0/CopycatCore.xcframework.zip"
let releaseChecksum = ""

let useLocalBinary =
    ProcessInfo.processInfo.environment["COPYCAT_LOCAL_BINARY"] == "1" || releaseChecksum.isEmpty

let copycatCoreTarget: Target =
    useLocalBinary
    ? .binaryTarget(
        name: "CopycatCore",
        path: "build/CopycatCore.xcframework"
    )
    : .binaryTarget(
        name: "CopycatCore",
        url: releaseURL,
        checksum: releaseChecksum
    )

let package = Package(
    name: "Copycat",
    platforms: [
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "Copycat",
            targets: ["Copycat"]
        ),
    ],
    targets: [
        copycatCoreTarget,
        .target(
            name: "Copycat",
            dependencies: ["CopycatCore"],
            path: "src/copycat-swift/Sources/Copycat",
            linkerSettings: [
                .linkedFramework("Security"),
                .linkedFramework("CoreFoundation"),
                .linkedLibrary("resolv"),
            ]
        ),
        .testTarget(
            name: "CopycatTests",
            dependencies: ["Copycat"],
            path: "src/copycat-swift/Tests/CopycatTests"
        ),
    ]
)
