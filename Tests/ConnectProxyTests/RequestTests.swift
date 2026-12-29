import Foundation
import Testing

@testable import ConnectProxy

func testIdentity(rules: [ProxyTool: ToolRule] = testRules) throws -> LocalIdentity {
  let scope = try ProxyScope(origin: "https://gateway.example", projectID: UUID(), tools: rules)
  return try LocalIdentity(keyID: UUID(), scope: scope, store: TestStore(), create: true)
}

func testHead(
  _ identity: LocalIdentity, tool: ProxyTool = .codex, path: String = "/v1/responses",
  request: String? = nil, extra: [String] = [], port: UInt16 = 18765
) -> Data {
  let body = request ?? #"{"model":"example-coding"}"#
  return Data(
    ([
      "POST \(path) HTTP/1.1", "Host: 127.0.0.1:\(port)", "X-Ixway-Key: \(identity.token(tool))",
      "Content-Type: application/json", "Content-Length: \(body.utf8.count)",
    ] + extra).joined(separator: "\r\n").utf8)
}

@Test func rejectsUnexpectedLocalFramingAndRoutes() throws {
  let id = try testIdentity()
  for line in [
    "Host: example", "Origin: null", "Referer: https://gateway.example",
    "Transfer-Encoding: chunked",
    "Content-Length: 1", "Sec-Fetch-Mode: cors", "Upgrade: websocket", "Expect: 100-continue",
    "Content-Encoding: gzip", "Connection: x-ixway-key", "X-Ixway-Harness: claude-code",
    "x-ixway-key: other", " Upgrade: unsafe", "X-Key : value",
  ] {
    #expect(throws: ProxyRequest.Refusal.self) {
      try ProxyRequest(head: testHead(id, extra: [line]), port: 18765, identity: id)
    }
  }
  for path in [
    "/v1/messages", "/v1/responses?x=1", "/v1/traces", "/admin", "https://example.org/v1/responses",
  ] {
    #expect(throws: ProxyRequest.Refusal.forbidden) {
      try ProxyRequest(head: testHead(id, path: path), port: 18765, identity: id)
    }
  }
  #expect(throws: ProxyRequest.Refusal.forbidden) {
    try ProxyRequest(head: testHead(id), port: 4000, identity: id)
  }
}

@Test func clientAuthIsDistinctFromLocalAndGatewayAuth() throws {
  let id = try testIdentity()
  let content = #"{ "model": "example-writing", "messages":[], "tools":[], "stream":true }"#
  let data = Data(content.utf8)
  func request(_ auth: [String]) throws -> URLRequest {
    let head = testHead(id, tool: .claudeCode, path: "/v1/messages", request: content, extra: auth)
    return try ProxyRequest(head: head, port: 18765, identity: id).prepare(
      body: data, scope: id.scope)
  }
  for auth in [
    ["x-api-key: ixt_connect_fixture"], ["Authorization: Bearer ixr_fixture"],
    ["x-api-key: two,values"],
    [], ["x-api-key: ixk_example"], ["Authorization: Bearer \(id.token(.claudeCode))"],
    ["x-api-key: test", "authorization: Bearer fixture"],
  ] {
    #expect(throws: ProxyRequest.Refusal.unauthorized) { try request(auth) }
  }
  let valid = try request(["x-api-key: synthetic", "Anthropic-Beta: demo", "cookie: test"])
  #expect(valid.httpBody == data)
  #expect(valid.value(forHTTPHeaderField: "x-api-key") == "synthetic")
  #expect(valid.value(forHTTPHeaderField: "Anthropic-Beta") == "demo")
  #expect(valid.value(forHTTPHeaderField: "Cookie") == nil)
  #expect(valid.value(forHTTPHeaderField: "X-Ixway-Key") == nil)
}

@Test func refusesAmbiguousModelAndPreservesOriginalBytes() throws {
  let id = try testIdentity()
  for raw in [
    #"{"model":"wrong"}"#, #"{"model":"example-coding","mo\u0064el":"wrong"}"#,
    #"{"model":"example-coding","other":{"a":false,"a":true}}"#, #"{"model":"example-coding",}"#,
    #"[{"model":"example-coding"}]"#, "{}",
  ] {
    let request = try ProxyRequest(head: testHead(id, request: raw), port: 18765, identity: id)
    #expect(throws: ProxyRequest.Refusal.self) {
      try request.prepare(body: Data(raw.utf8), scope: id.scope)
    }
  }
  let body = #"{"model": "example-coding", "input": [{"content": "☕\n", "n":123}], "extra":{}}"#
  let head = testHead(
    id, request: body, extra: ["Authorization: Bearer local", "Proxy-Authorization: synthetic"])
  let draft = try ProxyRequest(head: head, port: 18765, identity: id)
  let ready = try draft.prepare(body: Data(body.utf8), scope: id.scope)
  #expect(ready.httpBody == Data(body.utf8))
  #expect(ready.value(forHTTPHeaderField: "Authorization") == nil)
  #expect(ready.value(forHTTPHeaderField: "Proxy-Authorization") == nil)
}
