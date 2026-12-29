import Foundation
import Testing

@testable import ConnectAccess
@testable import ConnectServiceCore

@Test func commandsUseTheSignedLocalInterface() throws {
  let listener = NSXPCListener.anonymous()
  let host = ServiceHost(
    listener: listener,
    handler: { command in
      guard case .diagnose = command else { return AccessView(issue: .busy) }
      return AccessView()
    }, state: { .stopped })
  host.start()
  defer { host.stop() }
  func send(_ command: AccessCommand) throws -> AccessView {
    try ServiceClient.send(command, over: NSXPCConnection(listenerEndpoint: listener.endpoint))
  }
  #expect(try send(.diagnose).issue == nil)
  #expect(try send(.inspect).issue == .busy)
  #expect(throws: ServiceError.incompatible) {
    try send(.signIn(String(repeating: "X", count: 2049)))
  }
  #expect(throws: ServiceError.untrustedIdentity) { try ServiceClient.perform(.inspect) }
}
