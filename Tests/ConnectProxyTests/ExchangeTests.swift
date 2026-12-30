import CFNetwork
import ConnectServiceCore
import Foundation
import Network
import Testing

@testable import ConnectProxy

private func apiKey(_ byte: Character) -> String {
  "ixk_connect_" + String(repeating: byte, count: 43)
}

private actor StubIssuer: ProxyIssuer {
  let scope: ProxyScope
  var token = apiKey("a")
  var requests = 0
  var revoked = false
  var offline = false
  var observations: [ProxyTool] = []

  func waitForObservation() async throws {
    for _ in 0..<50 {
      if !observations.isEmpty { return }
      try await Task.sleep(for: .milliseconds(20))
    }
  }

  func completed(_ tool: ProxyTool, started: ContinuousClock.Instant) async {
    observations.append(tool)
  }

  func setOffline(_ value: Bool) { offline = value }

  init(_ scope: ProxyScope) { self.scope = scope }
  func rotate() { token = apiKey("b") }
  func revoke() { revoked = true }

  func credential(for tool: ProxyTool) throws -> ToolCredential {
    requests += 1
    guard !offline else { throw ProxyError.offline }
    guard !revoked else { throw ProxyError.signedOut }
    return ToolCredential(
      scope: scope, tool: tool, accessToken: token, expiresAt: Date().addingTimeInterval(60))
  }
}

private struct Received: Sendable {
  let line: String
  let fields: [String: String]
  let body: Data

  init?(_ input: Data) {
    guard let split = input.range(of: ProxyRequest.boundary),
      let head = String(data: input[..<split.lowerBound], encoding: .utf8)
    else { return nil }
    let lines = head.components(separatedBy: "\r\n")
    var fields: [String: String] = [:]
    for line in lines.dropFirst() {
      let pair = line.split(separator: ":", maxSplits: 1)
      if pair.count == 2 {
        fields[pair[0].lowercased()] = pair[1].trimmingCharacters(in: .whitespaces)
      }
    }
    let body = Data(input[split.upperBound...])
    guard body.count >= (Int(fields["content-length"] ?? "0") ?? -1) else { return nil }
    self.fields = fields
    self.body = body
    self.line = lines[0]
  }
}

/// A synthetic HTTP origin accepting only IPv4 loopback connections.
private final class Origin: @unchecked Sendable {
  enum Action: Sendable {
    case reply(Int, Data, headers: [String] = [])
    case events(Int, Data, holdOpen: Bool, length: Int? = nil)
    case waitForCancellation, interrupt, shortResponse, redirect
  }
  let listener: NWListener
  let queue = DispatchQueue(label: "test.ixway.upstream")
  let disconnected = DispatchSemaphore(value: 0)
  func sawDisconnect() async -> Bool {
    await withCheckedContinuation { completion in
      DispatchQueue.global().async { [disconnected] in
        completion.resume(returning: disconnected.wait(timeout: .now() + 3) == .success)
      }
    }
  }
  private var history: [Received] = []
  private var connections: [NWConnection] = []
  let action: Action
  var port: UInt16 { listener.port!.rawValue }
  var requests: [Received] { queue.sync { history } }

  init(_ action: Action) throws {
    self.action = action
    let params = NWParameters.tcp
    params.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)
    listener = try NWListener(using: params)
    let ready = DispatchSemaphore(value: 0)
    listener.stateUpdateHandler = { state in
      switch state {
      case .ready, .failed, .waiting: ready.signal()
      default: break
      }
    }
    listener.newConnectionHandler = { [weak self] connection in
      guard let self else {
        connection.cancel()
        return
      }
      self.connections.append(connection)
      connection.start(queue: self.queue)
      self.read(connection, Data())
    }
    listener.start(queue: queue)
    guard ready.wait(timeout: .now() + 3) == .success, listener.port != nil else {
      listener.cancel()
      throw ProxyError.portUnavailable
    }
  }

  func stop() {
    queue.sync {
      listener.cancel()
      for client in connections { client.cancel() }
    }
  }

  func finishEvents(_ suffix: Data) {
    queue.async { [self] in
      guard let client = connections.first else { return }
      client.send(
        content: suffix, contentContext: .finalMessage, isComplete: true,
        completion: .contentProcessed { _ in client.cancel() })
    }
  }

  private func read(_ client: NWConnection, _ partial: Data) {
    client.receive(minimumIncompleteLength: 1, maximumLength: 65536) {
      [weak self] data, _, done, error in
      guard let self, let data, !done, error == nil else {
        client.cancel()
        return
      }
      let all = partial + data
      guard let received = Received(all) else {
        self.read(client, all)
        return
      }
      self.history.append(received)
      self.reply(client)
    }
  }

  private func waitForDisconnect(_ client: NWConnection) {
    client.receive(minimumIncompleteLength: 1, maximumLength: 1) {
      [weak self] _, _, complete, error in
      if complete || error != nil { self?.disconnected.signal() }
    }
  }

  private func reply(_ client: NWConnection) {
    let response: Data
    switch action {
    case .reply(let code, let body, let headers):
      let head =
        "HTTP/1.1 \(code) Synthetic\r\nContent-Type: application/json\r\n"
        + "Connection: close\r\nContent-Length: \(body.count)\r\nSet-Cookie: discarded\r\n"
        + "X-Request-Id: example\r\nX-Private: withheld\r\n"
        + headers.map { $0 + "\r\n" }.joined() + "\r\n"
      response = Data(head.utf8) + body
    case .events(let code, let body, let holdOpen, let length):
      let head =
        "HTTP/1.1 \(code) Synthetic\r\nContent-Type: text/event-stream; charset=utf-8\r\n"
        + (length.map { "Content-Length: \($0)\r\n" } ?? "")
        + "Connection: close\r\n\r\n"
      response = Data(head.utf8) + body
      if holdOpen {
        client.send(
          content: response,
          completion: .contentProcessed { error in
            if error != nil { client.cancel() }
          })
        waitForDisconnect(client)
        return
      }
    case .redirect:
      response = Data("HTTP/1.1 307 Redirect\r\nLocation: /other\r\nContent-Length: 0\r\n\r\n".utf8)
    case .interrupt:
      response = Data(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 999\r\n\r\ndata: incomplete\n\n"
          .utf8)
    case .shortResponse:
      let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 999\r\n\r\n"
      response = Data((head + codexEnd).utf8)
    case .waitForCancellation:
      if history.count > 1 {
        let reply =
          "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}"
        client.send(
          content: Data(reply.utf8), contentContext: .finalMessage, isComplete: true,
          completion: .contentProcessed { _ in client.cancel() })
        return
      }
      let head =
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: "
      client.send(
        content: Data(head.utf8),
        completion: .contentProcessed { _ in
          client.send(
            content: Data("first\r\n\r\n".utf8),
            completion: .contentProcessed { error in
              if error != nil { client.cancel() }
            })
        })
      waitForDisconnect(client)
      return
    }
    client.send(
      content: response, contentContext: .finalMessage, isComplete: true,
      completion: .contentProcessed { _ in client.cancel() })
  }
}

private struct Harness {
  let origin: Origin
  let identity: LocalIdentity
  let issuer: StubIssuer
  let service: LoopbackProxy
  let port: UInt16
  let client: URLSession

  init(_ action: Origin.Action, rules: [ProxyTool: ToolRule] = testRules) throws {
    let origin = try Origin(action)
    let scope = try ProxyScope(testPort: origin.port, projectID: UUID(), tools: rules)
    self.origin = origin
    identity = try LocalIdentity(keyID: UUID(), scope: scope, store: TestStore(), create: true)
    issuer = StubIssuer(scope)
    service = LoopbackProxy(identity: identity, issuer: issuer)
    port = try service.start()
    let config = URLSessionConfiguration.ephemeral
    config.timeoutIntervalForResource = 5
    config.connectionProxyDictionary = [kCFNetworkProxiesHTTPEnable as String: false]
    client = URLSession(configuration: config)
  }

  func stop() {
    client.invalidateAndCancel()
    service.stop()
    origin.stop()
  }

  func request(_ tool: ProxyTool, _ path: String, _ data: Data? = nil) -> URLRequest {
    var req = URLRequest(url: URL(string: "http://127.0.0.1:\(port)" + path)!)
    req.httpMethod = data == nil ? "GET" : "POST"
    req.setValue(identity.token(tool), forHTTPHeaderField: "X-Ixway-Key")
    req.setValue(tool.rawValue, forHTTPHeaderField: "X-Ixway-Harness")
    req.setValue("Bearer provider-fixture", forHTTPHeaderField: "Authorization")
    req.setValue("local-cookie", forHTTPHeaderField: "Cookie")
    req.setValue("test-only", forHTTPHeaderField: "Anthropic-Beta")
    req.setValue("application/json", forHTTPHeaderField: "Content-Type")
    req.httpBody = data
    return req
  }

  func run(_ req: URLRequest) async throws -> (Data, HTTPURLResponse) {
    let (data, response) = try await client.data(for: req)
    return (data, try #require(response as? HTTPURLResponse))
  }
}

private let codexBody = Data(#"{ "model":"example-coding", "input":[] }"#.utf8)

@Test func loopbackUsesOneScopedCallPreservesBytesAndRotates() async throws {
  let responseData = Data("{\"demo\":\"☕\"}\n".utf8)
  let h = try Harness(.reply(201, responseData))
  defer { h.stop() }
  #expect(h.service.state == .ready)
  let codex = h.request(.codex, "/v1/responses", codexBody)
  let (data, response) = try await h.run(codex)
  #expect(response.statusCode == 201)
  #expect(response.value(forHTTPHeaderField: "X-Request-ID") == "example")
  #expect(response.value(forHTTPHeaderField: "X-Private") == nil)
  #expect(response.value(forHTTPHeaderField: "Set-Cookie") == nil)
  #expect(data == responseData)
  let first = try #require(h.origin.requests.first)
  #expect(first.body == codexBody)
  #expect(first.line == "POST /v1/responses HTTP/1.1")
  #expect(first.fields["x-ixway-key"] == apiKey("a"))
  #expect(first.fields["authorization"] == nil)
  #expect(first.fields["cookie"] == nil)
  #expect(!first.fields.values.contains(h.identity.token(.codex)))
  await h.issuer.rotate()
  let claude = Data(#"{ "model": "example-writing", "messages":[] }"#.utf8)
  for path in ["/v1/messages", "/v1/messages/count_tokens?beta=true"] {
    let (_, result) = try await h.run(h.request(.claudeCode, path, claude))
    #expect(result.statusCode == 201)
    let last = try #require(h.origin.requests.last)
    #expect(last.fields["authorization"] == "Bearer provider-fixture")
    #expect(last.fields["anthropic-beta"] == "test-only")
    #expect(last.fields["x-ixway-key"] == apiKey("b"))
    #expect(last.body == claude)
  }
  let (_, catalog) = try await h.run(h.request(.codex, "/v1/models"))
  #expect(catalog.statusCode == 201)
  #expect(h.origin.requests.count == 4)
  await h.issuer.revoke()
  let (_, denied) = try await h.run(codex)
  #expect(denied.statusCode == 401)
  #expect(denied.value(forHTTPHeaderField: "X-Should-Retry") == "false")
  #expect(h.service.state == .signedOut)
  #expect(h.origin.requests.count == 4)
}

@Test func preservesOnlyAnExplicitRetryRefusal() async throws {
  let body = Data(#"{"error":{"type":"rate_limit_error"}}"#.utf8)
  let cases: [(Int, [String], String?)] = [
    (429, ["X-Should-Retry: false"], "false"),
    (429, [], nil),
    (503, [], nil),
    (503, ["X-Should-Retry: true"], nil),
    (429, ["X-Should-Retry: false-ish"], nil),
    (429, ["X-Should-Retry: false, false"], nil),
    (429, ["X-Should-Retry: false", "x-should-retry: false"], nil),
    (429, ["X-Should-Retry: false", "x-should-retry: true"], nil),
  ]
  for (code, hints, expected) in cases {
    let h = try Harness(.reply(code, body, headers: hints + ["Retry-After: 5"]))
    defer { h.stop() }
    let (data, response) = try await h.run(h.request(.codex, "/v1/responses", codexBody))
    #expect(response.statusCode == code)
    #expect(data == body)
    #expect(response.value(forHTTPHeaderField: "X-Should-Retry") == expected, "\(hints)")
    #expect(response.value(forHTTPHeaderField: "Retry-After") == "5")
    #expect(response.value(forHTTPHeaderField: "X-Request-ID") == "example")
    #expect(response.value(forHTTPHeaderField: "X-Private") == nil)
    #expect(h.origin.requests.count == 1)
  }
}

@Test func upstreamUnauthorizedAlwaysDiscouragesRetries() async throws {
  let body = Data(#"{"error":{"type":"authentication_error"}}"#.utf8)
  let claude = Data(#"{"model":"example-writing","messages":[]}"#.utf8)
  for hints in [[], ["X-Should-Retry: true"], ["X-Should-Retry: false", "x-should-retry: true"]] {
    let h = try Harness(.reply(401, body, headers: hints))
    defer { h.stop() }
    let (data, response) = try await h.run(h.request(.claudeCode, "/v1/messages", claude))
    #expect(response.statusCode == 401)
    #expect(response.value(forHTTPHeaderField: "X-Should-Retry") == "false")
    #expect(data == body)
    #expect(h.service.state == .signedOut)
    #expect(h.origin.requests.count == 1)
    #expect(await h.issuer.observations.isEmpty)
  }
}

@Test func deniedRequestsNeverReachTheIssuerOrUpstream() async throws {
  let h = try Harness(.reply(200, Data()))
  defer { h.stop() }
  let correct = h.request(.codex, "/v1/responses", codexBody)
  for (name, value) in [
    ("Origin", "null"), ("X-Ixway-Key", "wrong"),
    ("X-Ixway-Key", h.identity.token(.claudeCode)),
  ] {
    var denied = correct
    denied.setValue(value, forHTTPHeaderField: name)
    let (_, response) = try await h.run(denied)
    #expect((400...499).contains(response.statusCode))
  }
  #expect(await h.issuer.requests == 0)
  #expect(h.origin.requests.isEmpty)
}

@Test func refusesRedirectAndNeverChangesDestination() async throws {
  let h = try Harness(.redirect)
  defer { h.stop() }
  let (_, response) = try await h.run(h.request(.codex, "/v1/responses", codexBody))
  #expect(response.statusCode == 502)
  #expect(h.origin.requests.count == 1)
}

@Test func streamsBeforeCompletionAndCancelsUpstreamOnClientLoss() async throws {
  let h = try Harness(.waitForCancellation)
  defer { h.stop() }
  let (bytes, response) = try await h.client.bytes(
    for: h.request(.codex, "/v1/responses", codexBody))
  #expect((response as? HTTPURLResponse)?.statusCode == 200)
  var body = Data()
  for try await byte in bytes {
    body.append(byte)
    if body.count == 15 { break }
  }
  #expect(body == Data("data: first\r\n\r\n".utf8))
  let (catalog, other) = try await h.run(h.request(.claudeCode, "/v1/models"))
  #expect(other.statusCode == 200)
  #expect(catalog == Data("{}".utf8))
  h.client.invalidateAndCancel()
  #expect(await h.origin.sawDisconnect())
  #expect(h.origin.requests.count == 2)
  #expect(await h.issuer.observations.isEmpty)
}

@Test func interruptionDoesNotReplayOrSynthesizeSuccess() async throws {
  for action in [Origin.Action.interrupt, .shortResponse] {
    let h = try Harness(action)
    defer { h.stop() }
    do {
      let (_, response) = try await h.run(h.request(.codex, "/v1/responses", codexBody))
      #expect(response.statusCode == 502)
    } catch {
      #expect(error is URLError)
    }
    #expect(h.origin.requests.count == 1)
    #expect(await h.issuer.observations.isEmpty)
  }
}

@Test func portConflictNeverFallsBackAndRestartReusesTheSamePort() async throws {
  let h = try Harness(.reply(200, Data("{}".utf8)))
  defer { h.stop() }
  let second = LoopbackProxy(identity: h.identity, issuer: h.issuer)
  defer { second.stop() }
  #expect(throws: ProxyError.portUnavailable) { try second.start(port: h.port) }
  #expect(second.state == .stopped)
  _ = try await h.run(h.request(.codex, "/v1/models"))
  h.service.stop()
  #expect(h.service.state == .stopped)
  #expect(h.service.port == nil)
  #expect(try h.service.start(port: h.port) == h.port)
  let (_, response) = try await h.run(h.request(.codex, "/v1/models"))
  #expect(response.statusCode == 200)
  #expect(h.origin.requests.count == 2)
}

@Test func offlineStopsBeforeDispatchAndANewRequestCanRecover() async throws {
  let h = try Harness(.reply(200, Data("{}".utf8)))
  defer { h.stop() }
  let req = h.request(.codex, "/v1/responses", codexBody)
  await h.issuer.setOffline(true)
  let (_, refused) = try await h.run(req)
  #expect(refused.statusCode == 503)
  #expect(refused.value(forHTTPHeaderField: "X-Should-Retry") == nil)
  #expect(h.service.state == .offline)
  #expect(h.origin.requests.isEmpty)
  await h.issuer.setOffline(false)
  let (_, permitted) = try await h.run(req)
  #expect(permitted.statusCode == 200)
  #expect(h.service.state == .ready)
  #expect(h.origin.requests.count == 1)
}

@Test func largeResponseFlushesBeforeFinalChunk() async throws {
  let large = Data(repeating: 97, count: 3 * 1024 * 1024)
  let h = try Harness(.reply(200, large))
  defer { h.stop() }
  let (response, metadata) = try await h.run(h.request(.codex, "/v1/responses", codexBody))
  #expect(metadata.statusCode == 200)
  #expect(response.count == large.count)
  #expect(response == large)
  #expect(h.origin.requests.count == 1)
  try await h.issuer.waitForObservation()
  #expect(await h.issuer.observations == [.codex])
}

@Test func codexCanOwnItsLoginWhileClaudeUsesOnlyGatewayAccess() async throws {
  let h = try Harness(
    .reply(200, Data("{}".utf8)),
    rules: [
      .codex: ToolRule(model: "example-coding", login: .client),
      .claudeCode: ToolRule(model: "example-writing", login: .gateway),
    ])
  defer { h.stop() }
  var codex = h.request(.codex, "/v1/responses", codexBody)
  codex.setValue("fixture-account", forHTTPHeaderField: "ChatGPT-Account-Id")
  _ = try await h.run(codex)
  let sent = try #require(h.origin.requests.first)
  #expect(sent.fields["authorization"] == "Bearer provider-fixture")
  #expect(sent.fields["chatgpt-account-id"] == "fixture-account")
  let data = Data(#"{"model": "example-writing", "messages":[]}"#.utf8)
  var claude = h.request(.claudeCode, "/v1/messages?beta=true", data)
  claude.setValue("Bearer " + h.identity.token(.claudeCode), forHTTPHeaderField: "Authorization")
  claude.setValue("synthetic", forHTTPHeaderField: "x-api-key")
  _ = try await h.run(claude)
  let gateway = try #require(h.origin.requests.last)
  #expect(gateway.fields["authorization"] == nil)
  #expect(gateway.fields["x-api-key"] == nil)
  #expect(gateway.fields["x-ixway-key"] == apiKey("a"))
  #expect(gateway.fields["x-ixway-harness"] == "claude-code")
  #expect(!gateway.fields.values.contains(h.identity.token(.claudeCode)))
  #expect(h.origin.requests.count == 2)
}

private let codexEnd =
  "event: response.completed\n"
  + #"data: {"response":{"status":"completed","output":[]},"sequence_number":4,"type":"response.completed"}"#
  + "\n\n"
private let claudeEnd = "event: message_stop\r\ndata: {\"type\":\"message_stop\"}\r\n\r\n"

@Test func terminalResponseSurvivesClientCloseBeforeHTTPEnd() async throws {
  for tool in [ProxyTool.codex, .claudeCode] {
    let event = Data((tool == .codex ? codexEnd : claudeEnd).utf8)
    let h = try Harness(.events(200, event, holdOpen: true))
    defer { h.stop() }
    let request =
      tool == .codex
      ? h.request(tool, "/v1/responses", codexBody)
      : h.request(tool, "/v1/messages", Data(#"{"model":"example-writing","messages":[]}"#.utf8))
    let (bytes, response) = try await h.client.bytes(for: request)
    #expect((response as? HTTPURLResponse)?.statusCode == 200)
    var body = Data()
    for try await byte in bytes {
      body.append(byte)
      if body.count == event.count { break }
    }
    #expect(body == event)
    h.client.invalidateAndCancel()
    #expect(await h.origin.sawDisconnect())
    #expect(h.origin.requests.count == 1)
    try await h.issuer.waitForObservation()
    #expect(await h.issuer.observations == [tool])
  }
}

@Test func observesOnlyACompleteMatchingEventAcrossAnySplit() {
  for tool in [ProxyTool.codex, .claudeCode] {
    let event = Data((tool == .codex ? codexEnd : claudeEnd).utf8)
    for split in 0..<event.count {
      var stream = StreamObservation(tool: tool)
      let early = stream.receive(event.prefix(split))
      #expect(!early)
      #expect(!stream.acceptsHTTPEnd)
      let observed = stream.receive(event.dropFirst(split))
      let repeated = stream.receive(event)
      #expect(observed)
      #expect(!repeated)
    }
    var bytes = StreamObservation(tool: tool)
    for byte in event.dropLast() {
      let tooSoon = bytes.receive(Data([byte]))
      #expect(!tooSoon)
    }
    let complete = bytes.receive(Data(event.suffix(1)))
    #expect(complete)
    var other = StreamObservation(tool: tool == .codex ? .claudeCode : .codex)
    let wrongDialect = other.receive(event)
    #expect(!wrongDialect)
    #expect(!other.acceptsHTTPEnd)
  }
}

@Test func ignoresLookalikesErrorsAndTruncatedEvents() {
  let name = "event: response.completed\ndata: "
  for invalid in [
    "data: {\"delta\":\"event: response.completed\"}\n\n",
    "event: response.output_text.delta\ndata: {\"type\":\"response.completed\"}\n\n",
    name + "{\"result\":{\"type\":\"response.completed\"}}\n\n",
    name + "{\"type\":\"response.failed\",\"response\":{\"status\":\"completed\"}}\n\n",
    name + "{\"type\":\"response.completed\",\"response\":{\"status\":\"failed\"}}\n\n",
    name
      + "{\"type\":\"response.failed\",\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n",
    name + "{\"type\":\"response.completed\"\n\n",
    "event: error\ndata: {\"type\":\"error\"}\n\n" + codexEnd,
    "event: response.failed\ndata: {}\n\n" + codexEnd,
    "event: response.incomplete\ndata: {}\n\n" + codexEnd,
    String(codexEnd.dropLast()),
  ] {
    var stream = StreamObservation(tool: .codex)
    let observed = stream.receive(Data(invalid.utf8))
    #expect(!observed)
    #expect(!stream.acceptsHTTPEnd)
  }
}

@Test func oversizedEventsNeedAFrameBoundaryAndCleanHTTPCompletion() async throws {
  let padding = String(repeating: "x", count: StreamObservation.limit)
  let large = Data(codexEnd.replacingOccurrences(of: "[]", with: "[\"\(padding)\"]").utf8)
  var stream = StreamObservation(tool: .codex)
  let prefix = stream.receive(large.dropLast())
  #expect(!prefix)
  #expect(!stream.acceptsHTTPEnd)
  let end = stream.receive(Data(large.suffix(1)))
  #expect(!end)
  #expect(stream.acceptsHTTPEnd)
  let failed = stream.receive(Data("event: error\ndata: {}\n\n".utf8))
  #expect(!failed)
  #expect(!stream.acceptsHTTPEnd)
  var clipped = StreamObservation(tool: .codex)
  let malformed = clipped.receive(Data(large.dropLast(5)) + Data("\n\n".utf8))
  #expect(!malformed)
  #expect(!clipped.acceptsHTTPEnd)
  let h = try Harness(.events(200, large, holdOpen: false))
  defer { h.stop() }
  let (body, _) = try await h.run(h.request(.codex, "/v1/responses", codexBody))
  #expect(body == large)
  try await h.issuer.waitForObservation()
  #expect(await h.issuer.observations == [.codex])
}

@Test func observationsRequireToolPostAndSuccessfulStatusAndFireOnce() async throws {
  let events = Data((claudeEnd + claudeEnd).utf8)
  let body = Data(#"{"model":"example-writing","messages":[]}"#.utf8)
  for status in [200, 403] {
    let h = try Harness(.events(status, events, holdOpen: false))
    defer { h.stop() }
    _ = try await h.run(h.request(.claudeCode, "/v1/models"))
    _ = try await h.run(h.request(.claudeCode, "/v1/messages/count_tokens", body))
    let (received, response) = try await h.run(h.request(.claudeCode, "/v1/messages", body))
    #expect(received == events)
    #expect(response.statusCode == status)
    #expect(h.origin.requests.count == 3)
    if status == 200 { try await h.issuer.waitForObservation() }
    #expect(await h.issuer.observations == (status == 200 ? [.claudeCode] : []))
  }
}

@Test func bareCRRepliesAreObservedOnlyOnCleanHTTPEnd() async throws {
  for tool in [ProxyTool.codex, .claudeCode] {
    let text = (tool == .codex ? codexEnd : claudeEnd)
      .replacingOccurrences(of: "\r\n", with: "\n")
      .replacingOccurrences(of: "\n", with: "\r")
    let event = Data(text.utf8)
    let h = try Harness(.events(200, event, holdOpen: false))
    defer { h.stop() }
    let request =
      tool == .codex
      ? h.request(tool, "/v1/responses", codexBody)
      : h.request(tool, "/v1/messages", Data(#"{"model":"example-writing","messages":[]}"#.utf8))
    let (body, response) = try await h.run(request)
    #expect(response.statusCode == 200)
    #expect(body == event)
    #expect(h.origin.requests.count == 1)
    try await h.issuer.waitForObservation()
    #expect(await h.issuer.observations == [tool])
  }
}

@Test func bareCRInDataSplitsTheLineEvenWhereJSONAllowsWhitespace() {
  let invalid = codexEnd.replacingOccurrences(of: #"{"response""#, with: "{\r\"response\"")
  var stream = StreamObservation(tool: .codex)
  let observed = stream.receive(Data(invalid.utf8))
  #expect(!observed)
  #expect(!stream.acceptsHTTPEnd)
}

@Test func mixedLineEndingsAtEverySplit() {
  let endings = ["\n", "\r\n", "\r"]
  for tool in [ProxyTool.codex, .claudeCode] {
    let fields = (tool == .codex ? codexEnd : claudeEnd).split(whereSeparator: \.isNewline)
    for name in endings {
      for data in endings {
        for boundary in endings {
          let event = Data("\(fields[0])\(name)\(fields[1])\(data)\(boundary)".utf8)
          // Adjacent CR and LF constitute just one line ending.
          let complete = !(data == "\r" && boundary == "\n")
          let immediate = complete && ![name, data, boundary].contains("\r")
          for split in 0..<event.count {
            var stream = StreamObservation(tool: tool)
            let early = stream.receive(event.prefix(split))
            let observed = stream.receive(event.dropFirst(split))
            let accepted = stream.finish()
            #expect(!early)
            #expect(observed == immediate)
            #expect(accepted == complete)
          }
          var stream = StreamObservation(tool: tool)
          var signals = 0
          for byte in event where stream.receive(Data([byte])) { signals += 1 }
          let accepted = stream.finish()
          #expect(signals == (immediate ? 1 : 0))
          #expect(accepted == complete)
        }
      }
    }
  }
}

@Test func bareCRCannotHideOrOutrunAnInterruption() {
  let end = codexEnd.replacingOccurrences(of: "\n", with: "\r")
  for name in ["error", "response.failed", "response.incomplete"] {
    let failed = "event: \(name)\rdata: {}\r\r"
    let appended = "\n\nevent: \(name)\ndata: {}\n\n"
    for text in [failed + codexEnd, end + failed, end + appended, end + codexEnd + failed] {
      let bytes = Data(text.utf8)
      for split in 0...bytes.count {
        var stream = StreamObservation(tool: .codex)
        let first = stream.receive(bytes.prefix(split))
        let second = stream.receive(bytes.dropFirst(split))
        let accepted = stream.finish()
        #expect(!first && !second && !accepted)
      }
    }
  }
}

@Test func bareCRRequiresAnIntactMatchingEventWithinTheObservationLimit() {
  let end = codexEnd.replacingOccurrences(of: "\n", with: "\r")
  let large = String(repeating: "x", count: StreamObservation.limit)
  for text in [
    String(end.dropLast()), end + "event: error\rdata: {}",
    end.replacingOccurrences(of: #""status":"completed""#, with: #""status":"failed""#),
    end.replacingOccurrences(of: "[]", with: "[\(large)]"),
    claudeEnd.replacingOccurrences(of: "\r\n", with: "\r"),
  ] {
    var stream = StreamObservation(tool: .codex)
    let observed = stream.receive(Data(text.utf8))
    let accepted = stream.finish()
    #expect(!observed && !accepted)
  }
}

@Test func bareCRFollowedByGatewayErrorIsForwardedWithoutARecordedReply() async throws {
  let end = codexEnd.replacingOccurrences(of: "\n", with: "\r")
  let event = Data((end + "\n\nevent: error\ndata: {\"type\":\"error\"}\n\n").utf8)
  let h = try Harness(.events(200, event, holdOpen: false))
  defer { h.stop() }
  let (body, response) = try await h.run(h.request(.codex, "/v1/responses", codexBody))
  #expect(response.statusCode == 200)
  #expect(body == event)
  #expect(h.origin.requests.count == 1)
  #expect(await h.issuer.observations.isEmpty)
}

private let interruption = "\n\nevent: error\ndata: {\"type\":\"error\"}\n\n"

@Test func delaysReplyWhenInterruptionCompletesTheFrame() async throws {
  for tool in [ProxyTool.codex, .claudeCode] {
    let end = (tool == .codex ? codexEnd : claudeEnd).replacingOccurrences(of: "\r\n", with: "\n")
    for last in ["", "\r"] {
      let event = Data((String(end.dropLast()) + last + interruption).utf8)
      let h = try Harness(.events(200, event, holdOpen: false))
      defer { h.stop() }
      let request =
        tool == .codex
        ? h.request(tool, "/v1/responses", codexBody)
        : h.request(tool, "/v1/messages", Data(#"{"model":"example-writing","messages":[]}"#.utf8))
      let (body, response) = try await h.run(request)
      #expect(response.statusCode == 200)
      #expect(body == event)
      #expect(h.origin.requests.count == 1)
      #expect(await h.issuer.observations.isEmpty)
    }
  }
}

@Test func delaysReplyForALaterGatewayError() async throws {
  let end = Data(codexEnd.utf8)
  let failure = Data(interruption.utf8)
  let h = try Harness(.events(200, end, holdOpen: true))
  defer { h.stop() }
  let (bytes, _) = try await h.client.bytes(for: h.request(.codex, "/v1/responses", codexBody))
  var body = Data()
  for try await byte in bytes {
    body.append(byte)
    // Deliver the entire candidate to the tool before sending the failure.
    if body.count == end.count { h.origin.finishEvents(failure) }
  }
  #expect(body == end + failure)
  #expect(h.origin.requests.count == 1)
  try await h.issuer.waitForObservation()
  #expect(await h.issuer.observations.isEmpty)
}

@Test func delaysReplyOnClientCloseWithoutAVerifiedTerminal() async throws {
  let padding = String(repeating: "x", count: StreamObservation.limit)
  let large = codexEnd.replacingOccurrences(of: "[]", with: "[\"\(padding)\"]")
  let cases: [(String, Int?)] = [
    (String(codexEnd.dropLast()), nil), (large, nil), (": keepalive\r\r" + codexEnd, nil),
    (codexEnd + "event: err", nil), (codexEnd + "\r", nil), (codexEnd + interruption, nil),
    (codexEnd, codexEnd.utf8.count + 1),
  ]
  for (text, length) in cases {
    let event = Data(text.utf8)
    let h = try Harness(.events(200, event, holdOpen: true, length: length))
    defer { h.stop() }
    let (bytes, _) = try await h.client.bytes(for: h.request(.codex, "/v1/responses", codexBody))
    var body = Data()
    for try await byte in bytes {
      body.append(byte)
      if body.count == event.count { break }
    }
    #expect(body == event)
    h.client.invalidateAndCancel()
    #expect(await h.origin.sawDisconnect())
    #expect(h.origin.requests.count == 1)
    #expect(await h.issuer.observations.isEmpty)
  }
}

@Test func interruptionsVetoTerminalRepliesAcrossAnySplit() {
  for tool in [ProxyTool.codex, .claudeCode] {
    let end = (tool == .codex ? codexEnd : claudeEnd).replacingOccurrences(of: "\r\n", with: "\n")
    for last in ["", "\r", "\n"] {
      for name in ["error", "response.failed", "response.incomplete"] {
        let error = "\n\nevent: \(name)\ndata: {}\n\n"
        let wire = Data((String(end.dropLast()) + last + error).utf8)
        for split in 0...wire.count {
          var stream = StreamObservation(tool: tool)
          _ = stream.receive(wire.prefix(split))
          _ = stream.receive(wire.dropFirst(split))
          #expect(!stream.acceptsClientClose)
          let accepted = stream.finish()
          #expect(!accepted)
        }
        var stream = StreamObservation(tool: tool)
        for byte in wire { _ = stream.receive(Data([byte])) }
        #expect(!stream.acceptsClientClose)
        let accepted = stream.finish()
        #expect(!accepted)
      }
    }
  }
}

@Test func clientCloseRequiresABoundedCanonicalStreamAtAFrameBoundary() {
  let large = ": " + String(repeating: "x", count: StreamObservation.limit) + "\n\n"
  for text in [
    ": ping\r\r" + codexEnd, large + codexEnd, codexEnd + large, codexEnd + ": ping\r\r",
  ] {
    var stream = StreamObservation(tool: .codex)
    _ = stream.receive(Data(text.utf8))
    #expect(!stream.acceptsClientClose)
    let accepted = stream.finish()
    #expect(accepted)
  }
  var stream = StreamObservation(tool: .codex)
  let early = stream.receive(Data(codexEnd.utf8))
  #expect(early)
  #expect(stream.acceptsClientClose)
  _ = stream.receive(Data("event: error\ndata: {}".utf8))
  #expect(!stream.acceptsClientClose)
  let accepted = stream.finish()
  #expect(!accepted)
}

@Test func serviceStopDoesNotConfirmAPendingReply() async throws {
  let event = Data(codexEnd.utf8)
  let h = try Harness(.events(200, event, holdOpen: true))
  defer { h.stop() }
  let (bytes, _) = try await h.client.bytes(for: h.request(.codex, "/v1/responses", codexBody))
  var body = Data()
  for try await byte in bytes {
    body.append(byte)
    if body.count == event.count { break }
  }
  #expect(body == event)
  h.service.stop()
  #expect(await h.origin.sawDisconnect())
  #expect(h.origin.requests.count == 1)
  #expect(await h.issuer.observations.isEmpty)
}

@Test func namedFailureFieldsVetoAcrossAnySplitWithoutBroadeningSuccess() {
  for name in ["error", "response.failed", "response.incomplete"] {
    for before in [": comment\n", "id: 12\r", "data: {}\r\n"] {
      let wire = Data((codexEnd + before + "event: \(name)\n\n").utf8)
      for split in 0...wire.count {
        var stream = StreamObservation(tool: .codex)
        _ = stream.receive(wire.prefix(split))
        _ = stream.receive(wire.dropFirst(split))
        #expect(!stream.acceptsClientClose)
        let accepted = stream.finish()
        #expect(!accepted)
      }
    }
  }
  for prefix in [": comment\n", "id: 12\r", "data: {}\r\n"] {
    var stream = StreamObservation(tool: .codex)
    _ = stream.receive(Data((prefix + codexEnd).utf8))
    let accepted = stream.finish()
    #expect(!accepted)
  }
}

@Test func namedFailureFieldsSurviveFrameOverflow() {
  for size in [StreamObservation.limit - 6, StreamObservation.limit + 1] {
    let padding = ":" + String(repeating: "x", count: size) + "\n"
    for field in [
      "event:error\n\n", "event: response.failed\r\r", "event: response.incomplete\r\n\r\n",
    ] {
      let failure = padding + field
      for text in [failure + codexEnd, codexEnd + failure] {
        var stream = StreamObservation(tool: .codex)
        _ = stream.receive(Data(text.utf8))
        #expect(!stream.acceptsClientClose)
        let accepted = stream.finish()
        #expect(!accepted)
      }
    }
    var stream = StreamObservation(tool: .codex)
    _ = stream.receive(Data((codexEnd + padding + "event: error" + padding + "\n").utf8))
    let accepted = stream.finish()
    #expect(accepted)
  }
}
