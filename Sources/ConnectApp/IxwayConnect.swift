import ConnectUI
import SwiftUI

@main
struct IxwayConnect: App {
  var body: some Scene {
    Window("Ixway Connect", id: "connect") {
      ConnectWindow()
        .frame(minWidth: 400, idealWidth: 560, minHeight: 420, idealHeight: 696)
    }
    .defaultSize(width: 560, height: 696)
    .windowResizability(.contentMinSize)
  }
}
