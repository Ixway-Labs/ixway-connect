import ConnectServiceCore
import Foundation
import Testing

@testable import ConnectProxy

final class TestStore: AccessSecretStore, @unchecked Sendable {
  private let lock = NSLock()
  private var entries = [UUID: Data]()

  func write(_ secret: Data, for id: UUID) { lock.withLock { entries[id] = secret } }
  func read(_ id: UUID) -> Data? { lock.withLock { entries[id] } }
  func remove(_ id: UUID) { lock.withLock { entries[id] = nil } }
}

let testRules: [ProxyTool: ToolRule] = [
  .codex: ToolRule(model: "example-coding", login: .gateway),
  .claudeCode: ToolRule(model: "example-writing", login: .client),
]

@Test func scopedIdentityRestartsWithoutSharingLocalKeys() throws {
  let store = TestStore()
  let id = UUID()
  let scope = try ProxyScope(origin: "https://gateway.example", projectID: UUID(), tools: testRules)
  #expect(throws: ProxyError.missingKey) {
    try LocalIdentity(keyID: id, scope: scope, store: store)
  }
  let identity = try LocalIdentity(keyID: id, scope: scope, store: store, create: true)
  let restarted = try LocalIdentity(keyID: id, scope: scope, store: store)
  #expect(identity.token(.codex) == restarted.token(.codex))
  #expect(identity.token(.codex) != restarted.token(.claudeCode))
  #expect(identity.tool(matching: "ixk_synthetic") == nil)
  #expect(restarted.tool(matching: identity.token(.claudeCode)) == .claudeCode)
  let other = try ProxyScope(origin: scope.origin, projectID: UUID(), tools: testRules)
  #expect(throws: ProxyError.invalidKey) {
    try LocalIdentity(keyID: id, scope: other, store: store, create: true)
  }
  #expect(!String(reflecting: identity).contains("ixl_"))
}

@Test func onlyCanonicalHTTPSOriginsArePubliclyConfigurable() throws {
  for invalid in [
    "http://127.0.0.1:8000", "https://user@gateway.example", "https://gateway.example/",
    "https://gateway.example?a", "https://gateway.example#x", "https://gateWay.example",
    "https://gateway.example/route", "https://gateway.example:0", "https://gateway.example:65536",
  ] {
    #expect(throws: ProxyError.invalidScope) {
      try ProxyScope(origin: invalid, projectID: UUID(), tools: testRules)
    }
  }
  _ = try ProxyScope(origin: "https://gateway.example:8443", projectID: UUID(), tools: testRules)
}

@Test func credentialRequiresExactScopeAndLiveGrant() throws {
  let id = try testIdentity()
  let active = id.scope
  let other = try ProxyScope(
    origin: "https://other.example", projectID: active.projectID, tools: active.tools)
  let token = "ixk_connect_" + String(repeating: "b", count: 43)
  for invalid in [
    ToolCredential(scope: other, tool: .codex, accessToken: token, expiresAt: .distantFuture),
    ToolCredential(scope: active, tool: .claudeCode, accessToken: token, expiresAt: .distantFuture),
    ToolCredential(scope: active, tool: .codex, accessToken: token, expiresAt: .distantPast),
    ToolCredential(
      scope: active, tool: .codex, accessToken: id.token(.codex), expiresAt: .distantFuture),
  ] {
    #expect(throws: ProxyError.signedOut) { try invalid.checked(for: .codex, scope: active) }
    #expect(!String(reflecting: invalid).contains(token))
  }
}
