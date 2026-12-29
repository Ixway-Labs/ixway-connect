// swift-tools-version: 6.0
import PackageDescription

let package = Package(
  name: "IxwayConnect",
  platforms: [.macOS(.v14)],
  products: [
    .library(name: "ConnectServiceCore", targets: ["ConnectServiceCore"]),
    .executable(name: "ixway-connect-service", targets: ["ConnectService"]),
  ],
  targets: [
    .target(name: "ConnectPreview"),
    .testTarget(name: "ConnectPreviewTests", dependencies: ["ConnectPreview"]),
    .target(name: "ConnectServiceCore"),
    .executableTarget(name: "ConnectService", dependencies: ["ConnectServiceCore"]),
    .testTarget(name: "ConnectServiceCoreTests", dependencies: ["ConnectServiceCore"]),
  ],
  swiftLanguageModes: [.v6]
)
