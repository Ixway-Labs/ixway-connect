// swift-tools-version: 6.0
import PackageDescription

let package = Package(
  name: "IxwayConnect",
  platforms: [.macOS(.v14)],
  products: [
    .library(name: "ConnectProxy", targets: ["ConnectProxy"]),
    .library(name: "ConnectServiceCore", targets: ["ConnectServiceCore"]),
    .executable(name: "ixway-connect-service", targets: ["ConnectService"]),
  ],
  targets: [
    .target(name: "ConnectWire"),
    .target(name: "ConnectReport", dependencies: ["ConnectPreview", "ConnectWire"]),
    .testTarget(
      name: "ConnectReportTests", dependencies: ["ConnectReport", "ConnectPreview", "ConnectWire"]),
    .target(name: "ConnectPreview"),
    .testTarget(name: "ConnectPreviewTests", dependencies: ["ConnectPreview"]),
    .target(name: "ConnectServiceCore"),
    .target(name: "ConnectProxy", dependencies: ["ConnectServiceCore", "ConnectWire"]),
    .testTarget(name: "ConnectProxyTests", dependencies: ["ConnectProxy", "ConnectServiceCore"]),
    .executableTarget(name: "ConnectService", dependencies: ["ConnectServiceCore"]),
    .testTarget(name: "ConnectServiceCoreTests", dependencies: ["ConnectServiceCore"]),
  ],
  swiftLanguageModes: [.v6]
)
