import ConnectServiceCore
import ConnectWire
import Foundation
import Network

/// A single request with a single upstream owner. The socket callbacks,
/// cancellation and URLSession delegates run on this exchange's serial queue.
final class Exchange: NSObject, URLSessionDataDelegate, @unchecked Sendable {
  private let started = ContinuousClock.now
  private let socket: NWConnection
  private let port: UInt16
  private let identity: LocalIdentity
  private let issuer: any ProxyIssuer
  private let queue = DispatchQueue(label: "ai.ixway.connect.exchange")
  private let update: @Sendable (AccessState?, Bool) -> Void
  private var buffer = Data()
  private var request: ProxyRequest?
  private var lookup: Task<Void, Never>?
  private var upstream: URLSession?
  private var pending = 0
  private var sending = false
  private var queued = Data()
  private var expected: Int64 = -1
  private var received: Int64 = 0
  private var lengthMatches: Bool { expected < 0 || received == expected }
  private var responseTool: ProxyTool?
  private var stream: StreamObservation?
  private var completed = false
  private var committed = false
  private var ending = false
  private var closed = false

  init(
    _ socket: NWConnection, port: UInt16, identity: LocalIdentity, issuer: any ProxyIssuer,
    update: @escaping @Sendable (AccessState?, Bool) -> Void
  ) {
    self.socket = socket
    self.port = port
    self.identity = identity
    self.issuer = issuer
    self.update = update
  }

  func start() {
    queue.async { [self] in
      socket.stateUpdateHandler = { [weak self] state in
        switch state {
        case .failed, .cancelled, .waiting: self?.close()
        default: break
        }
      }
      socket.start(queue: queue)
      receive()
      queue.asyncAfter(deadline: .now() + 15) { [weak self] in
        if self?.lookup == nil { self?.close() }
      }
      queue.asyncAfter(deadline: .now() + 30) { [weak self] in
        if self?.upstream == nil { self?.reject(.unavailable) }
      }
      queue.asyncAfter(deadline: .now() + 300) { [weak self] in self?.close() }
    }
  }

  func stop() { queue.sync { close() } }

  private func close() {
    guard !closed else { return }
    closed = true
    stream = nil
    lookup?.cancel()
    upstream?.invalidateAndCancel()
    upstream = nil
    socket.cancel()
    update(nil, true)
  }

  private func receive() {
    socket.receive(minimumIncompleteLength: 1, maximumLength: 32_768) {
      [weak self] data, _, complete, error in
      guard let self, !self.closed else { return }
      guard error == nil, !complete, let data, !data.isEmpty else {
        self.close()
        return
      }
      do { try self.consume(data) } catch let error as ProxyRequest.Refusal {
        self.reject(error)
      } catch { self.reject(.malformed) }
    }
  }

  private func consume(_ data: Data) throws {
    buffer.append(data)
    if request == nil {
      guard let split = buffer.range(of: ProxyRequest.boundary) else {
        guard buffer.count <= ProxyRequest.headLimit else { throw ProxyRequest.Refusal.tooLarge }
        receive()
        return
      }
      request = try ProxyRequest(head: buffer[..<split.lowerBound], port: port, identity: identity)
      buffer = Data(buffer[split.upperBound...])
    }
    guard let request, buffer.count <= request.length else { throw ProxyRequest.Refusal.malformed }
    guard buffer.count == request.length else {
      receive()
      return
    }
    let draft = try request.prepare(body: buffer, scope: identity.scope)
    buffer = Data()
    // A FIN, error or another request cancels the exchange even while the
    // issuer or gateway is silent. This listener does not pipeline requests.
    socket.receive(minimumIncompleteLength: 1, maximumLength: 1) {
      [weak self] data, _, complete, error in
      guard let self, !self.closed else { return }
      // Some tools disconnect on the terminal event. This records only an
      // observed gateway reply, never delivery to the tool.
      let disconnected = (complete && error == nil) || error == .posix(.ECONNRESET)
      if disconnected, data?.isEmpty ?? true, self.lengthMatches,
        self.stream?.acceptsClientClose == true
      {
        self.observeReply()
      }
      self.close()
    }
    resolve(draft, tool: request.tool)
  }

  private func resolve(_ draft: URLRequest, tool: ProxyTool) {
    lookup = Task { [weak self, issuer, identity] in
      do {
        let credential = try await issuer.credential(for: tool)
        try Task.checkCancellation()
        let key = try credential.checked(for: tool, scope: identity.scope)
        self?.queue.async { [weak self] in self?.send(draft, key: key) }
      } catch {
        let offline = error as? ProxyError == .offline
        self?.queue.async { [weak self] in
          self?.update(offline ? .offline : .signedOut, false)
          self?.reject(offline ? .unavailable : .unauthorized)
        }
      }
    }
  }

  private func send(_ draft: URLRequest, key: String) {
    guard !ending, !closed else { return }
    let config = Gateway.configuration()
    config.timeoutIntervalForRequest = 90
    config.timeoutIntervalForResource = 300
    let callbacks = OperationQueue()
    callbacks.maxConcurrentOperationCount = 1
    callbacks.underlyingQueue = queue
    let session = URLSession(configuration: config, delegate: self, delegateQueue: callbacks)
    upstream = session
    var outgoing = draft
    outgoing.setValue(key, forHTTPHeaderField: "x-ixway-key")
    session.dataTask(with: outgoing).resume()
  }

  func urlSession(
    _ session: URLSession, task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
    completionHandler: @escaping @Sendable (URLRequest?) -> Void
  ) {
    completionHandler(nil)
  }

  func urlSession(
    _ session: URLSession, task: URLSessionTask,
    didReceive challenge: URLAuthenticationChallenge,
    completionHandler:
      @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
  ) {
    Gateway.evaluate(
      challenge, anchor: issuer.approvedTrustAnchor, completionHandler: completionHandler)
  }

  func urlSession(
    _ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
    completionHandler: @escaping @Sendable (URLSession.ResponseDisposition) -> Void
  ) {
    guard !closed, !ending, !committed, let http = response as? HTTPURLResponse,
      http.url == dataTask.originalRequest?.url, let header = Self.responseHead(http)
    else {
      completionHandler(.cancel)
      reject(.badGateway)
      return
    }
    committed = true
    expected = http.expectedContentLength
    if let request, request.method == "POST", !request.path.contains("count_tokens"),
      (200..<300).contains(http.statusCode)
    {
      responseTool = request.tool
      if http.mimeType?.lowercased() == "text/event-stream" {
        stream = StreamObservation(tool: request.tool)
      }
    }
    update(http.statusCode == 401 ? .signedOut : .ready, false)
    socket.send(
      content: header,
      completion: .contentProcessed { [weak self] error in
        guard let self, error == nil, !self.closed else {
          completionHandler(.cancel)
          self?.close()
          return
        }
        completionHandler(.allow)
        if http.statusCode == 204 { self.close() }
      })
  }

  private static func responseHead(_ response: HTTPURLResponse) -> Data? {
    let code = response.statusCode
    guard (200...299).contains(code) || (400...599).contains(code),
      (response.value(forHTTPHeaderField: "Content-Encoding") ?? "identity").lowercased()
        == "identity"
    else { return nil }
    var head = "HTTP/1.1 \(code) Response\r\n"
    head += "Connection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
    if code != 204 { head += "Transfer-Encoding: chunked\r\n" }
    // Retrying with the same credential cannot fix a 401. Preserve an explicit
    // gateway refusal (such as spent quota), never instructions to retry.
    if code == 401 || response.value(forHTTPHeaderField: "X-Should-Retry") == "false" {
      head += "X-Should-Retry: false\r\n"
    }
    let allowed = [
      "content-type", "request-id", "x-request-id", "retry-after", "openai-version",
      "openai-processing-ms", "anthropic-version", "x-codex-turn-state",
    ]
    for (key, raw) in response.allHeaderFields {
      guard let name = (key as? String)?.lowercased(), let value = raw as? String,
        allowed.contains(name) || name.hasPrefix("x-ratelimit-")
          || name.hasPrefix("anthropic-ratelimit-"),
        name.utf8.allSatisfy({ (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }),
        value.utf8.allSatisfy({ (32...126).contains($0) }), !value.contains("ixk_connect_")
      else { continue }
      head += name + ": " + value + "\r\n"
    }
    guard head.utf8.count <= ProxyRequest.headLimit else { return nil }
    return Data((head + "\r\n").utf8)
  }

  func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
    guard !ending, !closed, !data.isEmpty else { return }
    guard committed, pending + data.count <= 8 * 1024 * 1024 else {
      close()
      return
    }
    received += Int64(data.count)
    // An interruption can complete a truncated frame before its error arrives.
    // Forward immediately, but leave the observation provisional.
    _ = stream?.receive(data)
    pending += data.count
    queued.append(data)
    drain()
  }

  /// Allow only one write in flight. Do not suspend and restart a POST.
  /// A slow consumer exceeding the bounded backlog is disconnected.
  private func drain() {
    guard !sending, !ending, !closed else { return }
    guard !queued.isEmpty else {
      if completed { finish(Data("0\r\n\r\n".utf8)) }
      return
    }
    sending = true
    let data = queued
    queued = Data()
    var chunk = Data((String(data.count, radix: 16) + "\r\n").utf8)
    chunk.append(data)
    chunk.append(contentsOf: [13, 10])
    socket.send(
      content: chunk,
      completion: .contentProcessed { [weak self] error in
        guard let self, !self.closed, error == nil else {
          self?.close()
          return
        }
        self.pending -= data.count
        self.sending = false
        self.drain()
      })
  }

  func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
    guard !ending, !closed else { return }
    guard error == nil, committed, lengthMatches else {
      update(.offline, false)
      // Never emit a second status line or a successful end after partial output.
      if committed { close() } else { reject(.badGateway) }
      return
    }
    if stream?.finish() ?? true { observeReply() }
    completed = true
    drain()
  }

  private func observeReply() {
    guard let tool = responseTool else { return }
    responseTool = nil
    stream = nil
    Task { [issuer, started] in await issuer.completed(tool, started: started) }
  }

  private func reject(_ reason: ProxyRequest.Refusal) {
    guard !closed, !ending else { return }
    if committed { close() } else { finish(reason.data) }
  }

  private func finish(_ data: Data) {
    ending = true
    socket.send(
      content: data, contentContext: .finalMessage, isComplete: true,
      completion: .contentProcessed { [weak self] _ in self?.close() })
  }
}
