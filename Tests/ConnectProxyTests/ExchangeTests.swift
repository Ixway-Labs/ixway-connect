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
    case reply(Int, Data)
    case waitForCancellation, interrupt, redirect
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

  private func reply(_ client: NWConnection) {
    let response: Data
    switch action {
    case .reply(let code, let body):
      let head =
        "HTTP/1.1 \(code) Synthetic\r\nContent-Type: application/json\r\n"
        + "Connection: close\r\nContent-Length: \(body.count)\r\nSet-Cookie: discarded\r\n"
        + "X-Request-Id: example\r\nX-Private: withheld\r\n\r\n"
      response = Data(head.utf8) + body
    case .redirect:
      response = Data("HTTP/1.1 307 Redirect\r\nLocation: /other\r\nContent-Length: 0\r\n\r\n".utf8)
    case .interrupt:
      response = Data(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 999\r\n\r\ndata: incomplete\n\n"
          .utf8)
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
      client.receive(minimumIncompleteLength: 1, maximumLength: 1) {
        [weak self] _, _, complete, error in
        if complete || error != nil { self?.disconnected.signal() }
      }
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
  #expect(h.service.state == .signedOut)
  #expect(h.origin.requests.count == 4)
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
}

@Test func interruptionDoesNotReplayOrSynthesizeSuccess() async throws {
  let h = try Harness(.interrupt)
  defer { h.stop() }
  do {
    let (_, response) = try await h.run(h.request(.codex, "/v1/responses", codexBody))
    #expect(response.statusCode == 502)
  } catch {
    #expect(error is URLError)
  }
  #expect(h.origin.requests.count == 1)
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
