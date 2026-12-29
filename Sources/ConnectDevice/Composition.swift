import ConnectDeviceControl

/// Only a reviewed release can supply a site profile. Missing or invalid
/// pins leave the standalone device app in offline preview mode.
@MainActor enum Composition {
  private static let approvedSite: InstalledSite? = nil

  static func makeController() -> DeviceController {
    approvedSite?.controller() ?? DeviceController(trust: nil, link: nil)
  }
}
