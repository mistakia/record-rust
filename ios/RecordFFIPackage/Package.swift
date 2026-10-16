// swift-tools-version:6.0
import PackageDescription

let package = Package(
    name: "RecordFFI",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [.library(name: "RecordFFI", targets: ["RecordFFI"])],
    targets: [
        .binaryTarget(name: "record_ffiFFI", path: "../RecordFFI.xcframework"),
        .target(name: "RecordFFI", dependencies: ["record_ffiFFI"]),
        .testTarget(name: "RecordFFITests", dependencies: ["RecordFFI"]),
    ]
)
