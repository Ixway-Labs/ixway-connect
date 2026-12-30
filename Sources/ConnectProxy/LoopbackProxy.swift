import ConnectServiceCore
import Foundation
import Network

/// One listener per signed-in service. Start and stop from its control queue.
/// A saved port must be reclaimed exactly before reusing a tool configuration.
public final class LoopbackProxy: @unchecked Sendable {
  let identity: LocalIdentity
  private let issuer: any ProxyIssuer
  private let lock = NSLock()
  private var listener: Listener?

  public init(identity: LocalIdentity, issuer: any ProxyIssuer) {
    self.identity = identity
    self.issuer = issuer
  }

  public var port: UInt16? { observation.port }
  public var state: AccessState { observation.state }

  /// Read all three values from one listener. Binding a port alone cannot
  /// establish gateway reachability after a failed check or restart.
  package var observation:
    (
      port: UInt16?, state: AccessState, responseAt: ContinuousClock.Instant?
    )
  {
    lock.withLock { listener?.status() ?? (nil, .stopped, nil) }
  }

  /// Zero requests a new ephemeral port. A conflicting saved port is an error.
  @discardableResult public func start(port: UInt16 = 0) throws -> UInt16 {
    try lock.withLock {
      if let active = listener?.status().port {
        guard port == 0 || port == active else { throw ProxyError.portUnavailable }
        return active
      }
      listener?.stop()
      listener = nil
      let candidate = try Listener(port: port, identity: identity, issuer: issuer)
      let bound = try candidate.start()
      listener = candidate
      return bound
    }
  }

  /// Cancel outstanding exchanges without retry, restoring files or revoking the grant.
  public func stop() {
    lock.withLock {
      listener?.stop()
      listener = nil
    }
  }

  deinit { stop() }
}

/// The listener queue owns membership and health. Each bounded exchange has
/// a separate queue so a blocked tool never serializes the other connections.
private final class Listener: @unchecked Sendable {
  private let listener: NWListener
  private let queue = DispatchQueue(label: "ai.ixway.connect.proxy")
  private let ready = DispatchSemaphore(value: 0)
  private let cancelled = DispatchSemaphore(value: 0)
  private let identity: LocalIdentity
  private let issuer: any ProxyIssuer
  private var exchanges: [UUID: Exchange] = [:]
  private var port: UInt16?
  private var state = AccessState.stopped
  private var responseAt: ContinuousClock.Instant?
  private var stopping = false

  init(port: UInt16, identity: LocalIdentity, issuer: any ProxyIssuer) throws {
    self.identity = identity
    self.issuer = issuer
    let parameters = NWParameters.tcp
    parameters.requiredInterfaceType = .loopback
    parameters.requiredLocalEndpoint = .hostPort(
      host: .ipv4(.loopback), port: .init(rawValue: port)!)
    parameters.allowLocalEndpointReuse = false
    do {
      listener = try NWListener(using: parameters)
    } catch {
      throw ProxyError.portUnavailable
    }
  }

  func status() -> (port: UInt16?, state: AccessState, responseAt: ContinuousClock.Instant?) {
    queue.sync { (port, state, responseAt) }
  }

  func start() throws -> UInt16 {
    listener.newConnectionHandler = { [weak self] connection in
      guard let self else {
        connection.cancel()
        return
      }
      self.accept(connection)
    }
    listener.stateUpdateHandler = { [weak self] update in
      guard let self else { return }
      switch update {
      case .ready:
        if !self.stopping {
          self.port = self.listener.port?.rawValue
          self.state = .ready
        }
        self.ready.signal()
      case .waiting, .failed:
        self.close()
        self.ready.signal()
      case .cancelled:
        self.cancelled.signal()
      default:
        break
      }
    }
    listener.start(queue: queue)
    guard ready.wait(timeout: .now() + 3) == .success, let port = status().port else {
      stop()
      throw ProxyError.portUnavailable
    }
    return port
  }

  func stop() {
    queue.sync { close() }
    _ = cancelled.wait(timeout: .now() + 2)
  }

  private func close() {
    guard !stopping else { return }
    stopping = true
    state = .stopped
    port = nil
    listener.cancel()
    for exchange in exchanges.values { exchange.stop() }
    exchanges.removeAll()
  }

  private func accept(_ connection: NWConnection) {
    guard let port, exchanges.count < 8,
      case .hostPort(.ipv4(let host), _) = connection.endpoint,
      host.rawValue == IPv4Address.loopback.rawValue
    else {
      connection.cancel()
      return
    }
    let id = UUID()
    let exchange = Exchange(connection, port: port, identity: identity, issuer: issuer) {
      [weak self] health, finished in
      // Timestamp receipt before queuing the callback. An older response
      // delivered late must not clear a newer failed Doctor result.
      let observed = ContinuousClock.now
      self?.queue.async { [weak self] in
        guard let self, self.exchanges[id] != nil else { return }
        if let health { self.state = health }
        if health == .ready { self.responseAt = observed }
        if finished { self.exchanges.removeValue(forKey: id) }
      }
    }
    exchanges[id] = exchange
    exchange.start()
  }
}
