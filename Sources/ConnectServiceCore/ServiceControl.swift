import Foundation

/// The local control port exposes a bounded health read. No bearer material,
/// tool settings, arbitrary command or worker operation crosses this interface.
@objc protocol ServiceControl {
  func status(withReply reply: @escaping (Int, Int) -> Void)
}

public enum AccessState: Int, Sendable {
  case stopped, signedOut, ready, offline
}

private final class Health: NSObject, ServiceControl {
  let state: @Sendable () -> AccessState

  init(state: @escaping @Sendable () -> AccessState) { self.state = state }

  func status(withReply reply: @escaping (Int, Int) -> Void) {
    reply(1, state().rawValue)
  }
}

/// Hold the instance while the agent runs. There is no public unchecked
/// listener or service name provided by the client.
public final class ServiceHost: NSObject, NSXPCListenerDelegate {
  private let listener: NSXPCListener
  private let health: Health

  public convenience init(state: @escaping @Sendable () -> AccessState) throws {
    let team = try ServiceIdentity.currentTeam(for: ServiceIdentity.service)
    let listener = NSXPCListener(machServiceName: ServiceIdentity.service)
    listener.setConnectionCodeSigningRequirement(
      try ServiceIdentity.requirement(for: ServiceIdentity.app, team: team))
    self.init(listener: listener, state: state)
  }

  init(listener: NSXPCListener, state: @escaping @Sendable () -> AccessState) {
    self.listener = listener
    self.health = Health(state: state)
    super.init()
    listener.delegate = self
  }

  /// Exercise an anonymous endpoint with no registration or credential read.
  package static func checkLocalChannel() throws -> ServiceHost {
    let listener = NSXPCListener.anonymous()
    let host = ServiceHost(listener: listener, state: { .stopped })
    host.start()
    do {
      let status = try ServiceClient.read(NSXPCConnection(listenerEndpoint: listener.endpoint))
      guard status == .stopped else { throw ServiceError.incompatible }
      return host
    } catch {
      host.stop()
      throw error
    }
  }

  public func start() { listener.resume() }
  public func stop() { listener.invalidate() }

  public func listener(
    _ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection
  ) -> Bool {
    guard listener === self.listener, connection.effectiveUserIdentifier == geteuid(),
      geteuid() != 0
    else { return false }
    connection.exportedInterface = NSXPCInterface(with: ServiceControl.self)
    connection.exportedObject = health
    connection.resume()
    return true
  }
}

public enum ServiceClient {
  /// A bounded, synchronous status check for use off the UI thread.
  public static func status() throws -> AccessState {
    let team = try ServiceIdentity.currentTeam(for: ServiceIdentity.app)
    let connection = NSXPCConnection(machServiceName: ServiceIdentity.service)
    connection.setCodeSigningRequirement(
      try ServiceIdentity.requirement(for: ServiceIdentity.service, team: team))
    return try read(connection)
  }

  static func read(_ connection: NSXPCConnection) throws -> AccessState {
    connection.remoteObjectInterface = NSXPCInterface(with: ServiceControl.self)
    connection.resume()
    defer { connection.invalidate() }
    let reply = Reply()
    guard
      let service = connection.remoteObjectProxyWithErrorHandler({ _ in
        reply.finish(.failure(.unavailable))
      }) as? ServiceControl
    else { throw ServiceError.unavailable }
    service.status { version, code in
      guard version == 1, let state = AccessState(rawValue: code) else {
        reply.finish(.failure(.incompatible))
        return
      }
      reply.finish(.success(state))
    }
    return try reply.wait()
  }

  // A timeout, XPC failure and response may race. Keep the first resolution.
  private final class Reply: @unchecked Sendable {
    private let lock = NSLock()
    private let ready = DispatchSemaphore(value: 0)
    private var result: Result<AccessState, ServiceError>?

    func finish(_ result: Result<AccessState, ServiceError>) {
      lock.withLock {
        if self.result == nil {
          self.result = result
          ready.signal()
        }
      }
    }

    func wait() throws -> AccessState {
      guard ready.wait(timeout: .now() + 2) == .success else { throw ServiceError.unavailable }
      return try lock.withLock {
        guard let result else { throw ServiceError.unavailable }
        return try result.get()
      }
    }
  }
}
