// swift-tools-version: 6.0
import PackageDescription

let package = Package(
  name: "IxwayConnect",
  platforms: [.macOS(.v14)],
  products: [
    .library(name: "ConnectWorkerPipe", targets: ["ConnectWorkerPipe"]),
    .executable(name: "ixway-connect-device", targets: ["ConnectDevice"]),
    .library(name: "ConnectDeviceControl", targets: ["ConnectDeviceControl"]),
    .executable(name: "ixway-connect-release", targets: ["ConnectRelease"]),
    .library(name: "ConnectUpdates", targets: ["ConnectUpdates"]),
    .executable(name: "ixway-connect-attachment", targets: ["ConnectAttachment"]),
    .library(name: "ConnectProxy", targets: ["ConnectProxy"]),
    .library(name: "ConnectServiceCore", targets: ["ConnectServiceCore"]),
    .executable(name: "ixway-connect", targets: ["ConnectApp"]),
    .executable(name: "ixway-connect-service", targets: ["ConnectService"]),
  ],
  targets: [
    .target(name: "ConnectWorkerPipe", dependencies: ["ConnectWire"]),
    .testTarget(
      name: "ConnectWorkerPipeTests", dependencies: ["ConnectWorkerPipe", "ConnectWire"]),
    .target(
      name: "ConnectDeviceControl",
      dependencies: ["ConnectPreview", "ConnectReport", "ConnectWire", "ConnectWorkerPipe"]),
    .executableTarget(
      name: "ConnectDevice",
      dependencies: ["ConnectDeviceControl", "ConnectReport", "ConnectPreview"]),
    .testTarget(
      name: "ConnectDeviceTests",
      dependencies: ["ConnectDeviceControl", "ConnectReport", "ConnectPreview", "ConnectWire"]),
    .executableTarget(name: "ConnectAttachment"),
    .testTarget(name: "ConnectAttachmentTests", dependencies: ["ConnectAttachment"]),
    .target(name: "ConnectWire"),
    .target(name: "ConnectUpdates", dependencies: ["ConnectWire"]),
    .executableTarget(name: "ConnectRelease", dependencies: ["ConnectWire", "ConnectUpdates"]),
    .testTarget(name: "ConnectUpdatesTests", dependencies: ["ConnectUpdates"]),
    .target(name: "ConnectUI", dependencies: ["ConnectServiceCore", "ConnectPreview"]),
    .testTarget(name: "ConnectUITests", dependencies: ["ConnectUI", "ConnectServiceCore"]),
    .executableTarget(name: "ConnectApp", dependencies: ["ConnectUI"]),
    .target(name: "ConnectReport", dependencies: ["ConnectPreview", "ConnectWire"]),
    .testTarget(
      name: "ConnectReportTests", dependencies: ["ConnectReport", "ConnectPreview", "ConnectWire"]),
    .target(name: "ConnectPreview"),
    .testTarget(name: "ConnectPreviewTests", dependencies: ["ConnectPreview"]),
    .target(name: "ConnectServiceCore"),
    .target(name: "ConnectProxy", dependencies: ["ConnectServiceCore", "ConnectWire"]),
    .testTarget(name: "ConnectProxyTests", dependencies: ["ConnectProxy", "ConnectServiceCore"]),
    .target(
      name: "ConnectAccess", dependencies: ["ConnectServiceCore", "ConnectProxy", "ConnectWire"]),
    .testTarget(
      name: "ConnectAccessTests",
      dependencies: ["ConnectServiceCore", "ConnectProxy", "ConnectWire", "ConnectAccess"]),
    .executableTarget(
      name: "ConnectService", dependencies: ["ConnectServiceCore", "ConnectAccess"]),
    .testTarget(name: "ConnectServiceCoreTests", dependencies: ["ConnectServiceCore"]),
  ],
  swiftLanguageModes: [.v6]
)
