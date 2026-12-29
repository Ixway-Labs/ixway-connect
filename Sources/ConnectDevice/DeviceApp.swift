import AppKit
import ConnectDeviceControl
import SwiftUI

@main
struct IxwayConnectDevice: App {
  @ViewState private var controller = Composition.makeController()

  var body: some Scene {
    Window("Ixway Connect Device", id: "device") {
      DeviceWindow(model: controller)
        .frame(minWidth: 380, idealWidth: 560, minHeight: 450, idealHeight: 720)
        .onDisappear { controller.stop() }
        .onReceive(
          NotificationCenter.default.publisher(for: NSApplication.willTerminateNotification)
        ) { _ in
          controller.stop()
        }
    }
    .defaultSize(width: 560, height: 720)
    .windowResizability(.contentMinSize)
  }
}
