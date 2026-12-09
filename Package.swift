// swift-tools-version: 5.9
import Foundation
import PackageDescription

// Automatically updated by .github/workflows/release.yml when publishing a release.
let releaseURL = "https://github.com/brandonw3612/Copycat/releases/download/v1.0.0/CCopycat.xcframework.zip"
let releaseChecksum = "fb416995ba9b9541b77f3e38151847dc65d4e32899282046b42dc10fd9639515"

let useLocalBinary =
    ProcessInfo.processInfo.environment["COPYCAT_LOCAL_BINARY"] == "1" || releaseChecksum.isEmpty

let cCopycatTarget: Target =
    useLocalBinary
    ? .binaryTarget(
        name: "CCopycat",
        path: "build/CCopycat.xcframework"
    )
    : .binaryTarget(
        name: "CCopycat",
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
        cCopycatTarget,
        .target(
            name: "Copycat",
            dependencies: ["CCopycat"],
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
