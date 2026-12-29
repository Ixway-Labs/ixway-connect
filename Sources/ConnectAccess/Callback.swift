import ConnectServiceCore
import Foundation
import Network

/// All mutation is on the listener queue. A browser callback is accepted
/// once, on the exact bound loopback interface and port.
final class Callback: @unchecked Sendable {
  typealias Completion = @Sendable (BrowserGrant.Result?, UInt16) -> Void
  private let listener: NWListener
  private let queue = DispatchQueue(label: "ai.ixway.connect.browser")
  private let ready = DispatchSemaphore(value: 0)
  private let pending: BrowserGrant
  private let complete: Completion
  private var port: UInt16?
  private var closed = false
  private var active: [UUID: NWConnection] = [:]

  init(_ pending: BrowserGrant, completion: @escaping Completion) throws {
    self.pending = pending
    self.complete = completion
    let params = NWParameters.tcp
    params.requiredInterfaceType = .loopback
    params.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)
    params.allowLocalEndpointReuse = false
    self.listener = try NWListener(using: params)
  }

  func start() throws -> URL {
    listener.newConnectionHandler = { [weak self] connection in
      guard let self else {
        connection.cancel()
        return
      }
      self.accept(connection)
    }
    listener.stateUpdateHandler = { [weak self] state in
      guard let self else { return }
      switch state {
      case .ready:
        port = listener.port?.rawValue
        ready.signal()
      case .waiting, .failed:
        end(nil)
        ready.signal()
      default: break
      }
    }
    listener.start(queue: queue)
    queue.asyncAfter(deadline: .now() + 300) { [weak self] in self?.end(nil) }
    guard ready.wait(timeout: .now() + 3) == .success, let port = queue.sync(execute: { self.port })
    else {
      stop()
      throw ConnectionIssue.listener
    }
    return try pending.authorizationURL(port: port)
  }

  func stop() { queue.sync { self.end(nil) } }

  private func end(_ result: BrowserGrant.Result?, except request: UUID? = nil) {
    guard !closed else { return }
    closed = true
    listener.cancel()
    for (id, connection) in active where id != request { connection.cancel() }
    active.removeAll()
    if let port { complete(result, port) }
    self.port = nil
  }

  private func accept(_ connection: NWConnection) {
    guard !closed, active.count < 4,
      case .hostPort(.ipv4(let host), _) = connection.endpoint,
      host.rawValue == IPv4Address.loopback.rawValue
    else {
      connection.cancel()
      return
    }
    let id = UUID()
    active[id] = connection
    connection.start(queue: queue)
    queue.asyncAfter(deadline: .now() + 4) { [weak self] in
      self?.active.removeValue(forKey: id)?.cancel()
    }
    collect(id, Data())
  }

  private func collect(_ id: UUID, _ saved: Data) {
    active[id]?.receive(minimumIncompleteLength: 1, maximumLength: 8193 - saved.count) {
      [weak self] data, _, completed, error in
      guard let self, let connection = self.active[id], let port = self.port else { return }
      let request = saved + (data ?? Data())
      if !completed, error == nil, !request.isEmpty, request.count <= 8192,
        request.range(of: Data("\r\n\r\n".utf8)) == nil
      {
        self.collect(id, request)
        return
      }
      let result = self.pending.callback(request, port: port)
      let text: String
      switch result {
      case .denied: text = "You declined access. Return to Ixway Connect."
      case .success: text = "Response received. Return to Ixway Connect to check your connection."
      case nil: text = "This response did not match the pending sign-in."
      }
      let status = result == nil ? "400 Bad Request" : "200 OK"
      let bytes = Data(
        ("HTTP/1.1 \(status)\r\nContent-Type: text/plain; charset=utf-8\r\n"
          + "Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n"
          + "Content-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\n"
          + "Content-Length: \(text.utf8.count)\r\nConnection: close\r\n\r\n\(text)").utf8)
      connection.send(
        content: bytes, contentContext: .finalMessage, isComplete: true,
        completion: .contentProcessed { _ in connection.cancel() })
      self.active.removeValue(forKey: id)
      if let result { self.end(result) }
    }
  }
}
