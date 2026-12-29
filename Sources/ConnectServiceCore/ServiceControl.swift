import Foundation

/// Local health and approved lifecycle commands only. No bearer material,
/// settings file contents, arbitrary paths or worker commands cross this interface.
@objc protocol ServiceControl {
  func status(withReply reply: @escaping (Int, Int) -> Void)
  func perform(_ request: Data, withReply reply: @escaping @Sendable (Data) -> Void)
}

public enum AccessState: Int, Codable, Sendable {
  case stopped, signedOut, ready, offline
}

public typealias AccessHandler = @Sendable (AccessCommand) async -> AccessView

private final class Health: NSObject, ServiceControl {
  let state: @Sendable () -> AccessState

  let handle: AccessHandler

  init(state: @escaping @Sendable () -> AccessState, handle: @escaping AccessHandler) {
    self.state = state
    self.handle = handle
  }

  func perform(_ request: Data, withReply reply: @escaping @Sendable (Data) -> Void) {
    guard request.count <= 2048,
      let command = try? JSONDecoder().decode(AccessCommand.self, from: request)
    else {
      reply(Data())
      return
    }
    Task { [handle] in
      let response = await handle(command)
      guard let data = try? JSONEncoder().encode(response), data.count <= 32768 else {
        reply(Data())
        return
      }
      reply(data)
    }
  }

  func status(withReply reply: @escaping (Int, Int) -> Void) {
    reply(1, state().rawValue)
  }
}

/// Hold the instance while the agent runs. There is no public unchecked
/// listener or service name provided by the client.
public final class ServiceHost: NSObject, NSXPCListenerDelegate {
  private let listener: NSXPCListener
  private let health: Health

  public convenience init(
    handler: @escaping AccessHandler = { _ in AccessView(issue: .service) },
    state: @escaping @Sendable () -> AccessState
  ) throws {
    let team = try ServiceIdentity.currentTeam(for: ServiceIdentity.service)
    let listener = NSXPCListener(machServiceName: ServiceIdentity.service)
    listener.setConnectionCodeSigningRequirement(
      try ServiceIdentity.requirement(for: ServiceIdentity.app, team: team))
    self.init(listener: listener, handler: handler, state: state)
  }

  init(
    listener: NSXPCListener,
    handler: @escaping AccessHandler = { _ in AccessView(issue: .service) },
    state: @escaping @Sendable () -> AccessState
  ) {
    self.listener = listener
    self.health = Health(state: state, handle: handler)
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
  private static func signedConnection() throws -> NSXPCConnection {
    let team = try ServiceIdentity.currentTeam(for: ServiceIdentity.app)
    let connection = NSXPCConnection(machServiceName: ServiceIdentity.service)
    connection.setCodeSigningRequirement(
      try ServiceIdentity.requirement(for: ServiceIdentity.service, team: team))
    return connection
  }

  public static func status() throws -> AccessState { try read(signedConnection()) }

  public static func perform(_ command: AccessCommand) throws -> AccessView {
    try send(command, over: signedConnection())
  }

  static func send(_ command: AccessCommand, over connection: NSXPCConnection) throws -> AccessView
  {
    let payload = try JSONEncoder().encode(command)
    guard payload.count <= 2048 else { throw ServiceError.incompatible }
    connection.remoteObjectInterface = NSXPCInterface(with: ServiceControl.self)
    connection.resume()
    defer { connection.invalidate() }
    let reply = Reply<AccessView>()
    guard
      let service = connection.remoteObjectProxyWithErrorHandler({ _ in
        reply.finish(.failure(.unavailable))
      }) as? ServiceControl
    else { throw ServiceError.unavailable }
    service.perform(payload) { bytes in
      guard bytes.count <= 32768,
        let view = try? JSONDecoder().decode(AccessView.self, from: bytes)
      else {
        reply.finish(.failure(.incompatible))
        return
      }
      reply.finish(.success(view))
    }
    return try reply.wait(seconds: 40)
  }

  static func read(_ connection: NSXPCConnection) throws -> AccessState {
    connection.remoteObjectInterface = NSXPCInterface(with: ServiceControl.self)
    connection.resume()
    defer { connection.invalidate() }
    let reply = Reply<AccessState>()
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
  private final class Reply<Value: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private let ready = DispatchSemaphore(value: 0)
    private var result: Result<Value, ServiceError>?

    func finish(_ result: Result<Value, ServiceError>) {
      lock.withLock {
        if self.result == nil {
          self.result = result
          ready.signal()
        }
      }
    }

    func wait(seconds: Int = 2) throws -> Value {
      guard ready.wait(timeout: .now() + .seconds(seconds)) == .success else {
        throw ServiceError.unavailable
      }
      return try lock.withLock {
        guard let result else { throw ServiceError.unavailable }
        return try result.get()
      }
    }
  }
}
