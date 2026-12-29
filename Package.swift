// swift-tools-version: 5.9
import Foundation
import PackageDescription

// Automatically updated by .github/workflows/release.yml when publishing a release.
let releaseURL = "https://github.com/brandonw3612/Copycat/releases/download/v2.0.0/CopycatHelper.xcframework.zip"
let releaseChecksum = "8855b56a6e5277c419571b1d59162795f34efcdf5c82e6ee6a751dceb569c76b"

let useLocalBinary =
    ProcessInfo.processInfo.environment["COPYCAT_LOCAL_BINARY"] == "1" || releaseChecksum.isEmpty

let copycatHelperTarget: Target =
    useLocalBinary
    ? .binaryTarget(
        name: "CopycatHelper",
        path: "build/CopycatHelper.xcframework"
    )
    : .binaryTarget(
        name: "CopycatHelper",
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
        copycatHelperTarget,
        .target(
            name: "Copycat",
            dependencies: ["CopycatHelper"],
            path: "src/copycat-swift/Sources/Copycat"
        ),
        .testTarget(
            name: "CopycatTests",
            dependencies: ["Copycat"],
            path: "src/copycat-swift/Tests/CopycatTests"
        ),
    ]
)
