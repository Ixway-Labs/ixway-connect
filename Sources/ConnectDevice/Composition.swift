import ConnectDeviceControl

/// This is the sole binding to a trusted issuer and worker. The standalone
/// experimental build supports offline inspection only. No implicit CA,
/// executable search, command-line override, local port or first-use trust.
@MainActor enum Composition {
  static func makeController() -> DeviceController {
    DeviceController(trust: nil, link: nil)
  }
}
