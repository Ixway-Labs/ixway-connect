import ConnectProxy
import ConnectServiceCore
import CryptoKit
import Foundation
import Testing

@testable import ConnectAccess

private func encode(_ bytes: Data) -> String {
  bytes.base64EncodedString().replacingOccurrences(of: "=", with: "")
    .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
}

private let sampleCode = encode(Data(repeating: 7, count: 32))
private let origin = "https://gateway.example"
private let project = UUID()
private let family = UUID()
private let until = Int64(Date().timeIntervalSince1970) + 28_800

private final class MemoryStore: AccessSecretStore, @unchecked Sendable {
  private let lock = NSLock()
  private var values: [UUID: Data] = [:]
  func read(_ id: UUID) -> Data? { lock.withLock { values[id] } }
  func write(_ data: Data, for id: UUID) { lock.withLock { values[id] = data } }
  func remove(_ id: UUID) { _ = lock.withLock { values.removeValue(forKey: id) } }
}

private actor Server: Issuer {
  nonisolated let origin = "https://gateway.example"
  enum Mode {
    case normal, foreign, missing, duplicate, offline, lost, changed, expired, denied, badFamily,
      trace
  }
  private let mode: Mode
  private(set) var calls = 0
  private(set) var fields: [String: String]?
  init(_ mode: Mode = .normal) { self.mode = mode }

  func grant(_ n: UInt8, lifetime: Int64 = 1800) throws -> Data {
    func token(_ prefix: String, _ byte: UInt8) -> String {
      prefix + encode(Data(repeating: byte, count: 32))
    }
    let columns: [String: Any] = [
      "issuer": origin,
      "project_id": project.uuidString.lowercased(),
      "project_name": "Project A",
      "tools": [
        "codex": [
          "model": mode == .changed && n > 0 ? "different" : "example", "login": "gateway",
          "access_token": token("ixk_connect_", n),
        ],
        "claude-code": [
          "model": "example", "login": "client", "access_token": token("ixk_connect_", n + 10),
        ],
      ],
      "expires_at": Int64(Date().timeIntervalSince1970) + lifetime,
      "grant_expires_at": until,
      "refresh_token": token(
        "ixr_" + (mode == .badFamily && n > 0 ? UUID() : family).uuidString.lowercased() + "_",
        n + 20),
      "trace_token": (mode == .trace && n > 0 ? token("ixt_connect_", n + 30) : nil) as Any?
        ?? NSNull(),
    ]
    return try JSONSerialization.data(withJSONObject: columns, options: [.sortedKeys])
  }

  func fetch(_ path: String, body: Data?) async throws -> (Int, Data) {
    if path == "/.well-known/ixway-connect", body == nil {
      if mode == .offline { throw ConnectionIssue.unavailable }
      let doc: [String: Any] = [
        "client_id": "ixway-connect", "issuer": origin, "version": 1,
        "authorization_endpoint": origin + "/me/connect/authorize",
        "token_endpoint": (mode == .foreign ? "https://elsewhere.example" : origin)
          + BrowserGrant.token,
        "revocation_endpoint": origin + BrowserGrant.revoke,
        "code_challenge_methods_supported": mode == .missing ? [] : ["S256"],
      ]
      let bytes = try JSONSerialization.data(withJSONObject: doc)
      if mode == .duplicate { return (200, Data("{\"version\":1,".utf8) + bytes.dropFirst()) }
      return (200, bytes)
    }
    guard let body, [BrowserGrant.token, BrowserGrant.revoke].contains(path) else {
      throw ConnectionIssue.unavailable
    }
    calls += 1
    fields = try JSONDecoder().decode([String: String].self, from: body)
    try await Task.sleep(for: .milliseconds(20))
    if mode == .lost { throw ConnectionIssue.unavailable }
    if mode == .denied { return (401, Data()) }
    if path == BrowserGrant.revoke { return (204, Data()) }
    return (200, try grant(1, lifetime: mode == .expired ? -1 : 1800))
  }
}

@Test func exactIssuerAndChallenge() async throws {
  for url in [
    "http://example.org", origin + "/", origin + ":443", origin + "/path", origin + "?a=1",
    "https://name@host", "https://a..b",
  ] {
    #expect(throws: ConnectionIssue.origin) { try BrowserGrant(origin: url) }
  }
  for mode in [Server.Mode.foreign, .missing, .duplicate, .offline] {
    await #expect(throws: ConnectionIssue.unavailable) {
      try await BrowserGrant.discover(Server(mode))
    }
  }
  let server = Server()
  try await BrowserGrant.discover(server)
  let pending = try BrowserGrant(origin: origin)
  let url = try pending.authorizationURL(port: 49500)
  let items = try #require(URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems)
  let query = Dictionary(uniqueKeysWithValues: items.map { ($0.name, $0.value ?? "") })
  #expect(query["response_type"] == "code")
  #expect(query["state"] == pending.state)
  #expect(query["code_challenge_method"] == "S256")
  #expect(query["code_verifier"] == nil)
  #expect(query["redirect_uri"] == "http://127.0.0.1:49500/callback")
  let grant = try await pending.exchange(sampleCode, port: 49500, api: server)
  #expect(grant.projectID == project)
  let fields = try #require(await server.fields)
  let verifier = try #require(fields["code_verifier"])
  #expect(safeRandom(verifier))
  #expect(encode(Data(SHA256.hash(data: Data(verifier.utf8)))) == query["code_challenge"])
  #expect(fields["grant_type"] == "authorization_code")
  #expect(fields["client_id"] == query["client_id"])
  #expect(fields["state"] == query["state"])
  #expect(fields["redirect_uri"] == query["redirect_uri"])
  #expect(fields["issuer"] == origin)
}

@Test func callbackAcceptsOnlyPendingGrant() throws {
  let grant = try BrowserGrant(origin: origin)
  let line =
    "GET /callback?iss=\(origin)&state=\(grant.state)&code=\(sampleCode) HTTP/1.1\r\nHost: 127.0.0.1:49500\r\n\r\n"
  let valid = Data(line.utf8)
  #expect(grant.callback(valid, port: 49500) == .success(sampleCode))
  #expect(grant.callback(valid, port: 49500, now: grant.expires) == nil)
  #expect(grant.callback(valid, port: 49501) == nil)
  for (a, b) in [
    ("GET", "POST"), ("/callback", "/other"), (origin, origin + "/"),
    (grant.state, "different"), (sampleCode, sampleCode + "="), ("&code=", "&state=x&code="),
    ("Host:", "Origin: https://example.org\r\nHost:"), ("Host:", "Host: a\r\nHost:"),
    ("Host:", "Transfer-Encoding: chunked\r\nHost:"), ("127.0.0.1", "localhost"),
  ] {
    #expect(
      grant.callback(Data(line.replacingOccurrences(of: a, with: b).utf8), port: 49500) == nil)
  }
  let denial = line.replacingOccurrences(of: "code=" + sampleCode, with: "error=access_denied")
  #expect(grant.callback(Data(denial.utf8), port: 49500) == .denied)
}

private func fixture(_ api: Server) async throws -> (GrantVault, MemoryStore, UUID, ProxyScope) {
  let store = MemoryStore()
  let slot = UUID()
  let original = try await api.grant(0, lifetime: 1)
  let scope = try JSONDecoder().decode(Grant.self, from: original).scope()
  store.write(original, for: slot)
  let vault = GrantVault(slot: slot, store: store, api: api, scope: scope)
  try await vault.resume()
  return (vault, store, slot, scope)
}

@Test func concurrentToolsRenewOnceAndRevoke() async throws {
  let api = Server()
  let (vault, store, slot, _) = try await fixture(api)
  try await withThrowingTaskGroup(of: Void.self) { group in
    for i in 0..<24 {
      group.addTask { _ = try await vault.credential(for: i % 2 == 0 ? .codex : .claudeCode) }
    }
    try await group.waitForAll()
  }
  #expect(await api.calls == 1)
  #expect(await api.fields?["grant_type"] == "refresh_token")
  await vault.stop()
  await #expect(throws: ProxyError.signedOut) { _ = try await vault.credential(for: .codex) }
  try await vault.revoke()
  #expect(store.read(slot) == nil)
  await #expect(throws: ConnectionIssue.expired) { try await vault.resume() }
  #expect(await api.calls == 2)
}

@Test func failuresAfterSubmissionSurviveRestartAndNeverReplay() async throws {
  for mode in [Server.Mode.lost, .denied, .changed, .expired, .badFamily, .trace] {
    let api = Server(mode)
    let (vault, store, slot, scope) = try await fixture(api)
    await #expect(throws: ProxyError.signedOut) { _ = try await vault.credential(for: .codex) }
    #expect(await api.calls == 1)
    let reopened = GrantVault(slot: slot, store: store, api: api, scope: scope)
    await #expect(throws: ConnectionIssue.uncertain) { try await reopened.resume() }
    await #expect(throws: ConnectionIssue.uncertain) { _ = try await reopened.rotate() }
    #expect(await api.calls == 1)
    try await reopened.forget()
    #expect(store.read(slot) == nil)
  }
}

@Test func offlinePreflightRetainsUnusedRefresh() async throws {
  let api = Server(.offline)
  let (vault, store, slot, scope) = try await fixture(api)
  let before = store.read(slot)
  await #expect(throws: ProxyError.offline) { _ = try await vault.credential(for: .codex) }
  #expect(before == store.read(slot))
  #expect(await api.calls == 0)
  let online = Server()
  let reopened = GrantVault(slot: slot, store: store, api: online, scope: scope)
  try await reopened.resume()
  _ = try await reopened.credential(for: .claudeCode)
  #expect(await online.calls == 1)
}

private final class LockedStore: AccessSecretStore, @unchecked Sendable {
  private let store = MemoryStore()
  private let lock = NSLock()
  private var locked = true
  private var failOnForget = false
  func unlock() { lock.withLock { locked = false } }
  func interruptForget() { lock.withLock { failOnForget = true } }
  func read(_ id: UUID) throws -> Data? {
    if lock.withLock({ locked }) { throw ConnectionIssue.keychain }
    return store.read(id)
  }
  func remove(_ id: UUID) throws {
    if id == Binding.index && lock.withLock({ failOnForget }) { throw ConnectionIssue.keychain }
    store.remove(id)
  }
  func write(_ bytes: Data, for id: UUID) { store.write(bytes, for: id) }
}

@Test func unlockRestoresSavedAccountAndMissingCredentialsCannotConfirmRevocation() async throws {
  let home = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  try FileManager.default.createDirectory(
    at: home, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
  defer { try? FileManager.default.removeItem(at: home) }
  let store = LockedStore()
  let agent = AccessAgent(secrets: store, home: home, environment: [:])
  await agent.restoreSession()
  let unavailable = await agent.perform(.inspect)
  #expect(unavailable.issue == .keychain)
  #expect(!unavailable.canUnregister)
  store.unlock()
  let bytes = try await Server().grant(0)
  var saved = try Binding(JSONDecoder().decode(Grant.self, from: bytes))
  saved.enabled = false
  _ = try LocalIdentity(keyID: saved.localID, scope: saved.scope(), store: store, create: true)
  store.write(bytes, for: saved.slot)
  try saved.save(to: store)
  let reopened = await agent.perform(.retrySession)
  #expect(reopened.issue == nil)
  #expect(!reopened.canUnregister)
  #expect(reopened.projectID == project)
  store.interruptForget()
  let interrupted = await agent.perform(.forget)
  #expect(interrupted.credentialMissing)
  #expect(!interrupted.revoked)
  let restarted = AccessAgent(secrets: store, home: home, environment: [:])
  let missing = await restarted.perform(.retrySession)
  #expect(missing.credentialMissing && !missing.revoked)
  #expect(!missing.canUnregister)
  #expect(missing.issue == .stale)
}

@Test func rejectedSignInLeavesNoUninstallObligation() async throws {
  let agent = AccessAgent(
    secrets: MemoryStore(), home: FileManager.default.temporaryDirectory, environment: [:])
  let failed = await agent.perform(.signIn("http://gateway.example"))
  #expect(failed.issue == .origin)
  #expect(failed.canUnregister)
}

@Test func observedResponseBelongsOnlyToCurrentConfiguration() async throws {
  let (vault, _, _, _) = try await fixture(Server())
  let first = ContinuousClock.now
  await vault.completed(.codex, started: first)
  let active = await vault.responses
  #expect(active[.codex] != nil)
  await vault.resetResponses([.codex])
  await vault.completed(.codex, started: first)
  let changed = await vault.responses
  #expect(changed.isEmpty)
  await vault.completed(.claudeCode, started: .now)
  await vault.stop()
  let stopped = await vault.responses
  #expect(stopped.isEmpty)
}

@Test func onlyNewGatewayResponsesClearFailedChecks() {
  var gateway = GatewayReachability()
  let first = ContinuousClock.now
  let failed = first + .seconds(1)
  let recovered = failed + .seconds(1)
  var issue: ConnectionIssue? = .unavailable
  gateway.record(false, at: failed)
  for timestamp in [nil, first, failed] {
    gateway.observe(.ready, responseAt: timestamp, issue: &issue)
    #expect(gateway.value == false && issue == .unavailable)
  }
  for state in [AccessState.offline, .signedOut, .stopped] {
    gateway.observe(state, responseAt: recovered, issue: &issue)
    #expect(gateway.value == false && issue == .unavailable)
  }
  gateway.observe(.ready, responseAt: recovered, issue: &issue)
  #expect(gateway.value == true && issue == nil)
}

@Test func reachabilityIsIndependentOfGrantAndSettingsRecovery() {
  let now = ContinuousClock.now
  var gateway = GatewayReachability()
  for other in [ConnectionIssue.invalidGrant, .expired, .uncertain, .keychain, .pendingRecovery] {
    var issue: ConnectionIssue? = other
    gateway.record(false, at: now)
    gateway.observe(.ready, responseAt: now + .seconds(1), issue: &issue)
    #expect(gateway.value == true && issue == other)
  }
  var reopened = GatewayReachability()
  var issue: ConnectionIssue?
  reopened.observe(.ready, responseAt: nil, issue: &issue)
  #expect(reopened.value == nil)
  reopened.observe(.ready, responseAt: now, issue: &issue)
  #expect(reopened.value == true)
}

@Test func replacingAnExpiredAccountKeepsTheNewStoppedSessionIndependent() async throws {
  let home = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  try FileManager.default.createDirectory(
    at: home, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
  defer { try? FileManager.default.removeItem(at: home) }
  let store = MemoryStore()
  let agent = AccessAgent(secrets: store, home: home, environment: [:])
  let api = Server()
  func saveStopped(_ grant: Grant) throws {
    var binding = try Binding(grant)
    binding.enabled = false
    _ = try LocalIdentity(
      keyID: binding.localID, scope: binding.scope(), store: store, create: true)
    store.write(try JSONEncoder().encode(grant), for: binding.slot)
    try binding.save(to: store)
  }
  let fresh = try JSONDecoder().decode(Grant.self, from: await api.grant(1))
  let past = Int64(Date().timeIntervalSince1970) - 60
  let expired = Grant(
    issuer: fresh.issuer, projectID: UUID(), projectName: "Previous", expiresAt: past,
    grantExpiresAt: past, refreshToken: fresh.refreshToken, traceToken: nil, tools: fresh.tools)
  try saveStopped(expired)
  let old = await agent.perform(.retrySession)
  #expect(old.issue == .expired && old.port == nil)
  let removed = await agent.perform(.forget)
  #expect(removed.project == nil && removed.canUnregister)
  try saveStopped(fresh)
  let current = await agent.perform(.retrySession)
  #expect(current.projectID == fresh.projectID && current.issue == nil)
  #expect(!current.revoked && current.port == nil && current.reachable == nil)
  #expect(await api.calls == 0)
}
