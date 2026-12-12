// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "Capivara",
    platforms: [.macOS(.v14)],
    targets: [
        .executableTarget(
            name: "Capivara",
            path: "Sources/Capivara",
            linkerSettings: [.linkedFramework("Security"), .linkedFramework("CoreServices")]
        )
    ]
)
