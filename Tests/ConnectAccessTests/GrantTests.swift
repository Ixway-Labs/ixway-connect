import ConnectServiceCore
import CryptoKit
import Foundation
import Testing

@testable import ConnectAccess
@testable import ConnectProxy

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
      trace, extended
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
      "grant_expires_at": mode == .extended && n > 0 ? until + 1 : until,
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
  for mode in [Server.Mode.lost, .denied, .changed, .expired, .badFamily, .trace, .extended] {
    let api = Server(mode)
    let (vault, store, slot, scope) = try await fixture(api)
    await #expect(throws: ProxyError.signedOut) { _ = try await vault.credential(for: .codex) }
    #expect(await api.calls == 1)
    let reopened = GrantVault(slot: slot, store: store, api: api, scope: scope)
    await #expect(throws: ConnectionIssue.uncertain) { try await reopened.resume() }
    await #expect(throws: ConnectionIssue.uncertain) { _ = try await reopened.rotate() }
    #expect(await api.calls == 1)
    let marker = try #require(
      LocalRemoval(
        Data("ixway.connect.local-removal.v1 \(slot.uuidString) \(UUID().uuidString)".utf8)))
    store.write(marker.data, for: Binding.index)
    try await reopened.forget(whileIndexedBy: marker)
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
  private var deniedRemoval: UUID?
  private var denyIndexWrite = false
  func unlock() { lock.withLock { locked = false } }
  func interruptForget(_ id: UUID? = Binding.index) { lock.withLock { deniedRemoval = id } }
  func interruptIndexWrite(_ reject: Bool) { lock.withLock { denyIndexWrite = reject } }
  func read(_ id: UUID) throws -> Data? {
    if lock.withLock({ locked }) { throw ConnectionIssue.keychain }
    return store.read(id)
  }
  func remove(_ id: UUID) throws {
    if lock.withLock({ deniedRemoval == id }) { throw ConnectionIssue.keychain }
    store.remove(id)
  }
  func write(_ bytes: Data, for id: UUID) throws {
    if id == Binding.index && lock.withLock({ denyIndexWrite }) { throw ConnectionIssue.keychain }
    store.write(bytes, for: id)
  }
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
  try store.write(bytes, for: saved.slot)
  try saved.save(to: store)
  let reopened = await agent.perform(.retrySession)
  #expect(reopened.issue == nil)
  #expect(!reopened.canUnregister)
  #expect(reopened.projectID == project)
  store.interruptForget()
  let interrupted = await agent.perform(.forget)
  #expect(interrupted.issue == .removalPending)
  #expect(!interrupted.canUnregister)
  #expect(!interrupted.revoked)
  let restarted = AccessAgent(secrets: store, home: home, environment: [:])
  let missing = await restarted.perform(.retrySession)
  #expect(!missing.revoked && !missing.canUnregister)
  #expect(missing.issue == .removalPending)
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

@Test func finalCredentialsRemainUsableOnlyUntilTheGrantDeadline() async throws {
  let api = Server()
  let base = try JSONDecoder().decode(Grant.self, from: await api.grant(0))
  let slot = UUID()
  let store = MemoryStore()
  let vault = GrantVault(slot: slot, store: store, api: api, scope: try base.scope())
  func setDeadline(_ deadline: Int64) throws {
    let grant = Grant(
      issuer: base.issuer, projectID: base.projectID, projectName: base.projectName,
      expiresAt: deadline, grantExpiresAt: deadline, refreshToken: base.refreshToken,
      traceToken: nil, tools: base.tools)
    store.write(try JSONEncoder().encode(grant), for: slot)
  }
  try setDeadline(Int64(Date().timeIntervalSince1970) + 40)
  try await vault.resume()
  for tool in [ProxyTool.codex, .claudeCode, .codex, .claudeCode] {
    _ = try await vault.credential(for: tool)
  }
  try setDeadline(Int64(Date().timeIntervalSince1970))
  await #expect(throws: ProxyError.signedOut) { _ = try await vault.credential(for: .codex) }
  await #expect(throws: ConnectionIssue.expired) { _ = try await vault.rotate() }
  await #expect(throws: ConnectionIssue.expired) { try await vault.resume() }
  #expect(await api.calls == 0)
}

private struct RemovalFixture {
  let home = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  let store = LockedStore()
  let saved: Binding
  let identity: LocalIdentity

  init() async throws {
    store.unlock()
    let bytes = try await Server().grant(0)
    var account = try Binding(JSONDecoder().decode(Grant.self, from: bytes))
    account.enabled = false
    saved = account
    identity = try LocalIdentity(
      keyID: saved.localID, scope: saved.scope(), store: store, create: true)
    try store.write(bytes, for: saved.slot)
    try saved.save(to: store)
    try FileManager.default.createDirectory(
      at: home, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
  }

  func reopen() async -> AccessAgent {
    let agent = AccessAgent(secrets: store, home: home, environment: [:])
    await agent.restoreSession()
    return agent
  }

  func close() { try? FileManager.default.removeItem(at: home) }
}

@Test(arguments: [false, true])
func toolReviewsEndWithTheGrant(missing: Bool) async throws {
  let fixture = try await RemovalFixture()
  defer { fixture.close() }
  let agent = await fixture.reopen()
  let started = await agent.perform(.start)
  try #require(started.port != nil)
  let preview = await agent.perform(.review(["codex"]))
  let reviewID = try #require(preview.reviewID)
  let slot = fixture.saved.slot
  let bytes = try #require(try fixture.store.read(slot))
  if missing {
    try fixture.store.remove(slot)
  } else {
    let base = try JSONDecoder().decode(Grant.self, from: bytes)
    let past = Int64(Date().timeIntervalSince1970) - 60
    let expired = Grant(
      issuer: base.issuer, projectID: base.projectID, projectName: base.projectName,
      expiresAt: past, grantExpiresAt: past, refreshToken: base.refreshToken,
      traceToken: nil, tools: base.tools)
    try fixture.store.write(JSONEncoder().encode(expired), for: slot)
  }
  let inspected = await agent.perform(.inspect)
  #expect(inspected.reviewID == nil && inspected.review.isEmpty)
  let stale = await agent.perform(.apply(reviewID))
  #expect(stale.issue == .invalidReview)
  #expect(inspected.issue == (missing ? .stale : .expired))
  let refused = await agent.perform(.review(["codex"]))
  #expect(refused.reviewID == nil && refused.review.isEmpty)
  #expect(refused.issue == (missing ? .stale : .expired))
  let restored = await agent.perform(.restore(["codex"]))
  #expect(restored.tools.allSatisfy { !$0.configured })
  #expect(!FileManager.default.fileExists(atPath: fixture.home.path + "/.codex/config.toml"))
  let stopped = await agent.perform(.stop)
  #expect(stopped.port == nil)
  let forgotten = await agent.perform(.forget)
  #expect(forgotten.canUnregister)
}

@Test(arguments: [0, 1, 2])
func failedLocalDeletionRemainsPendingUntilExplicitRetry(step: Int) async throws {
  let fixture = try await RemovalFixture()
  defer { fixture.close() }
  let store = fixture.store
  let ids = [fixture.saved.slot, fixture.saved.localID, Binding.index]
  let unrelated = UUID()
  try store.write(Data([1]), for: unrelated)
  let agent = await fixture.reopen()
  store.interruptForget(ids[step])
  let interrupted = await agent.perform(.forget)
  #expect(interrupted.issue == .removalPending && !interrupted.canUnregister)
  #expect(!interrupted.revoked && !interrupted.recovery && interrupted.port == nil)
  let reopened = await fixture.reopen()
  let pending = await reopened.perform(.inspect)
  try #require(pending.issue == .removalPending && pending.project == nil)
  let marker = try store.read(Binding.index)
  for command in [AccessCommand.rotate, .recover, .restore(["codex"]), .revoke] {
    let denied = await reopened.perform(command)
    #expect(denied.issue == .removalPending && !denied.canUnregister)
    #expect(try store.read(Binding.index) == marker)
  }
  store.interruptForget(nil)
  let cleared = await reopened.perform(.forget)
  #expect(cleared.canUnregister && !cleared.revoked && cleared.issue == nil)
  for id in ids { #expect(try store.read(id) == nil) }
  #expect(try store.read(unrelated) == Data([1]))
}

@Test func failedMarkerWritePreservesTheStoppedAccount() async throws {
  let fixture = try await RemovalFixture()
  defer { fixture.close() }
  let store = fixture.store
  let agent = await fixture.reopen()
  let initial = try store.read(Binding.index)
  store.interruptIndexWrite(true)
  let refused = await agent.perform(.forget)
  #expect(refused.issue == .keychain && !refused.canUnregister)
  #expect(try store.read(Binding.index) == initial)
  #expect(try store.read(fixture.saved.slot) != nil)
  #expect(try store.read(fixture.saved.localID) != nil)
  store.interruptIndexWrite(false)
  let reopened = await fixture.reopen()
  #expect(await reopened.perform(.inspect).projectID == fixture.saved.projectID)
  #expect(await reopened.perform(.forget).canUnregister)
}

@Test func staleRemovalCannotDeleteAReplacementAccount() async throws {
  let fixture = try await RemovalFixture()
  defer { fixture.close() }
  let store = fixture.store
  let agent = await fixture.reopen()
  store.interruptForget(fixture.saved.slot)
  let interrupted = await agent.perform(.forget)
  try #require(interrupted.issue == .removalPending)
  store.interruptForget(nil)
  let bytes = try await Server().grant(0)
  var replacement = try Binding(JSONDecoder().decode(Grant.self, from: bytes))
  replacement.enabled = false
  _ = try LocalIdentity(
    keyID: replacement.localID, scope: replacement.scope(), store: store, create: true)
  try store.write(bytes, for: replacement.slot)
  try replacement.save(to: store)
  let savedIndex = try store.read(Binding.index)
  let refused = await agent.perform(.forget)
  #expect(refused.issue == .keychain && !refused.canUnregister)
  #expect(try store.read(Binding.index) == savedIndex)
  #expect(try store.read(replacement.slot) != nil)
  #expect(try store.read(replacement.localID) != nil)
  #expect(try store.read(fixture.saved.slot) != nil)
}

@Test func localRemovalRejectsUnexpectedFormatOrAliasedKeys() throws {
  for label in ["ixway.connect.local-removal.v1", "ixway.connect.incomplete-sign-in.v1"] {
    let id = UUID().uuidString
    let index = Binding.index.uuidString
    for marker in [
      "\(label) \(id) \(id)", "\(label) \(index) \(id)", "\(label) \(id) \(index)",
      "\(label) \(id) missing", "ixway.connect.local-removal.v2 \(id) \(UUID().uuidString)",
      "other \(id) \(UUID().uuidString)", "\(label) \(id) \(UUID().uuidString) extra",
    ] {
      #expect(LocalRemoval(Data(marker.utf8)) == nil)
    }
  }
}

@Test func earlierToolSettingsRequireReviewBeforeTheListenerCanReopen() async throws {
  let fixture = try await RemovalFixture()
  defer { fixture.close() }
  var binding = fixture.saved
  binding.enabled = true
  try binding.save(to: fixture.store)
  let files = try ConfigurationFiles(home: fixture.home)
  let journal = ConfigurationJournal(files: files, identity: fixture.identity)
  let path = ".codex/config.toml"
  let original = FileImage(Data("# Original\n".utf8), mode: 0o640)
  let installed = FileImage(Data("# Previously installed\n".utf8))
  let entry = ManagedFile(
    path: path, original: original, installed: installed.fingerprint, port: 47700)
  try files.locked {
    try files.replace(path, with: original, expecting: nil)
    try journal.transact(
      [FileChange(path: path, before: original, after: installed)],
      current: journal.load(), managed: [.codex: entry])
  }
  let agent = await fixture.reopen()
  let status = await agent.perform(.inspect)
  #expect(status.port == nil && status.issue == .conflict)
  let prior = try #require(status.tools.first { $0.id == "codex" })
  #expect(prior.configured && !prior.changed && prior.needsReview == true)
  let snapshot = try JSONEncoder().encode(status)
  let decoded = try JSONDecoder().decode(AccessView.self, from: snapshot)
  #expect(decoded.tools.first { $0.id == "codex" }?.needsReview == true)
  let denied = await agent.perform(.start)
  #expect(denied.port == nil && denied.issue == .conflict)
  #expect(try files.read(path)?.fingerprint == installed.fingerprint)
  _ = await agent.perform(.stop)
  let restored = await agent.perform(.restore(["codex"]))
  #expect(restored.issue == nil && !restored.tools.contains { $0.configured })
  #expect(try files.read(path)?.fingerprint == original.fingerprint)
  let fresh = await agent.perform(.start)
  #expect(fresh.issue == nil && fresh.port != nil)
  let preview = await agent.perform(.review(["codex"]))
  #expect(preview.reviewID != nil)
  _ = await agent.perform(.stop)
}

@Test func interruptedSettingsRecoveryProtectsLocalKeysAfterGrantLoss() async throws {
  let fixture = try await RemovalFixture()
  defer { fixture.close() }
  let files = try ConfigurationFiles(home: fixture.home)
  let journal = ConfigurationJournal(files: files, identity: fixture.identity)
  let path = ".codex/config.toml"
  let original = FileImage(Data("# Previous\n".utf8), mode: 0o640)
  let installed = FileImage(Data("# Current\n".utf8))
  let managed = ManagedFile(
    path: path, original: original, installed: installed.fingerprint, port: 46782)
  try files.locked {
    try files.replace(path, with: original, expecting: nil)
    try journal.transact(
      [FileChange(path: path, before: original, after: installed)],
      current: journal.load(), managed: [.codex: managed])
    _ = try journal.prepare(
      [FileChange(path: path, before: installed, after: original)], current: journal.load())
    try files.replace(path, with: original, expecting: installed.fingerprint)
  }
  // The process stopped before committing the final journal change.
  try fixture.store.remove(fixture.saved.slot)
  let agent = await fixture.reopen()
  let before = try fixture.store.read(Binding.index)
  for action in [AccessCommand.rotate, .restore(["codex"]), .forget, .diagnose] {
    let blocked = await agent.perform(action)
    #expect(blocked.recovery && blocked.issue == .pendingRecovery && !blocked.canUnregister)
    #expect(blocked.port == nil && !blocked.revoked)
    #expect(try fixture.store.read(Binding.index) == before)
    #expect(try fixture.store.read(fixture.saved.localID) != nil)
    #expect(try files.read(path) == original)
  }
  let recovered = await agent.perform(.recover)
  #expect(!recovered.recovery && recovered.credentialMissing)
  #expect(try files.read(path) == installed)
  let protected = await agent.perform(.forget)
  #expect(protected.issue == .mustRestore && !protected.canUnregister)
  _ = await agent.perform(.restore(["codex"]))
  #expect(try files.read(path) == original)
  let removed = await agent.perform(.forget)
  #expect(removed.canUnregister && !removed.revoked)
  #expect(try fixture.store.read(fixture.saved.localID) == nil)
}

private final class EnrollmentStore: AccessSecretStore, @unchecked Sendable {
  private let lock = NSLock()
  private var values: [UUID: Data]
  private var saved: [[UUID: Data]] = []
  private let rejectWrite: Int?
  private let rejectRemoval: Bool

  init(_ values: [UUID: Data] = [:], rejectWrite: Int? = nil, rejectRemoval: Bool = false) {
    self.values = values
    self.rejectWrite = rejectWrite
    self.rejectRemoval = rejectRemoval
  }

  var snapshots: [[UUID: Data]] { lock.withLock { saved } }
  var remaining: Int { lock.withLock { values.count } }

  func read(_ id: UUID) -> Data? { lock.withLock { values[id] } }

  func write(_ value: Data, for id: UUID) throws {
    try lock.withLock {
      guard saved.count != rejectWrite else { throw ConnectionIssue.keychain }
      values[id] = value
      saved.append(values)
    }
  }

  func remove(_ id: UUID) throws {
    guard !rejectRemoval else { throw ConnectionIssue.keychain }
    _ = lock.withLock { values.removeValue(forKey: id) }
  }
}

private struct SignInIssuer: Issuer {
  let origin = "https://gateway.example"
  let server: Server
  var loseRevocation = false
  var afterExchange: @Sendable () throws -> Void = {}

  func fetch(_ path: String, body: Data?) async throws -> (Int, Data) {
    let response = try await server.fetch(path, body: body)
    if path == BrowserGrant.token { try afterExchange() }
    if path == BrowserGrant.revoke && loseRevocation { throw ConnectionIssue.unavailable }
    return response
  }
}

private struct SignInFixture {
  let home = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  let agent: AccessAgent

  init(_ store: EnrollmentStore, _ issuer: SignInIssuer) throws {
    try FileManager.default.createDirectory(
      at: home, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    agent = AccessAgent(secrets: store, home: home, environment: [:], signInIssuer: issuer)
  }

  func close() { try? FileManager.default.removeItem(at: home) }

  // Use the real callback listener. The HTTPS issuer is in memory.
  func approve() async throws -> AccessView {
    let waiting = await agent.perform(.signIn(origin))
    let url = try #require(waiting.browserURL)
    let items = try #require(URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems)
    let redirect = try #require(items.first { $0.name == "redirect_uri" }?.value)
    let state = try #require(items.first { $0.name == "state" }?.value)
    var request = try #require(URLComponents(string: redirect))
    try #require(request.scheme == "http" && request.host == "127.0.0.1")
    request.queryItems = [
      URLQueryItem(name: "iss", value: origin), URLQueryItem(name: "state", value: state),
      URLQueryItem(name: "code", value: sampleCode),
    ]
    let config = URLSessionConfiguration.ephemeral
    config.connectionProxyDictionary = [:]
    config.urlCredentialStorage = nil
    config.httpCookieStorage = nil
    config.timeoutIntervalForRequest = 3
    let client = URLSession(configuration: config)
    defer { client.invalidateAndCancel() }
    let (_, response) = try await client.data(from: #require(request.url))
    try #require((response as? HTTPURLResponse)?.statusCode == 200)
    for _ in 0..<200 {
      let result = await agent.perform(.inspect)
      if !result.awaitingBrowser && !result.operationPending { return result }
      try await Task.sleep(for: .milliseconds(10))
    }
    throw ConnectionIssue.interrupted
  }
}

@Test func onlyCompletedSignInCanResumeAfterRestart() async throws {
  let store = EnrollmentStore()
  let issuer = SignInIssuer(server: Server())
  let fixture = try SignInFixture(store, issuer)
  defer { fixture.close() }
  let signedIn = try await fixture.approve()
  let states = store.snapshots
  _ = await fixture.agent.perform(.stop)
  #expect(signedIn.projectID == project && signedIn.issue == nil && signedIn.port != nil)
  #expect(signedIn.unconfirmedSignIn == nil)
  #expect(await issuer.server.calls == 1)
  try #require(states.count == 4)
  for (index, state) in states.dropLast().enumerated() {
    let pending = try #require(state[Binding.index].flatMap(LocalRemoval.init))
    #expect(state.count == index + 1)
    #expect((state[pending.slot] != nil) == (index >= 1))
    #expect((state[pending.localID] != nil) == (index == 2))
    let copy = EnrollmentStore(state)
    let reopened = AccessAgent(secrets: copy, home: fixture.home, environment: [:])
    let status = await reopened.perform(.retrySession)
    #expect(status.issue == .removalPending && !status.canUnregister && !status.revoked)
    #expect(status.project == nil && status.port == nil && !status.recovery)
    #expect(status.unconfirmedSignIn == true)
    for command in [AccessCommand.start, .rotate, .revoke, .signIn(origin)] {
      #expect(await reopened.perform(command).issue == .removalPending)
    }
    let cleared = await reopened.perform(.forget)
    #expect(cleared.canUnregister && !cleared.revoked && copy.remaining == 0)
  }
  let complete = try #require(states.last)
  let reopened = AccessAgent(
    secrets: EnrollmentStore(complete), home: fixture.home, environment: [:])
  let restored = await reopened.perform(.retrySession)
  _ = await reopened.perform(.stop)
  #expect(restored.projectID == project && restored.port != nil && restored.issue == nil)
  #expect(await issuer.server.calls == 1)
}

@Test(arguments: [0, 1, 2, 3])
func interruptedSignInWithdrawsNewGrantOnce(step: Int) async throws {
  let store = EnrollmentStore(rejectWrite: step)
  let issuer = SignInIssuer(server: Server())
  let fixture = try SignInFixture(store, issuer)
  defer { fixture.close() }
  let declined = try await fixture.approve()
  if declined.port != nil { _ = await fixture.agent.perform(.stop) }
  #expect(declined.project == nil && declined.issue == .keychain && declined.port == nil)
  #expect(declined.unconfirmedSignIn == nil)
  #expect(declined.canUnregister && !declined.revoked && store.remaining == 0)
  #expect(await issuer.server.calls == 2)
  #expect(await issuer.server.fields?["refresh_token"] != nil)
}

@Test func interruptedSignInDoesNotLoseTheCleanupPointer() async throws {
  let store = EnrollmentStore(rejectWrite: 2, rejectRemoval: true)
  let issuer = SignInIssuer(server: Server(), loseRevocation: true)
  let fixture = try SignInFixture(store, issuer)
  defer { fixture.close() }
  let denied = try await fixture.approve()
  #expect(denied.issue == .removalPending && !denied.canUnregister && !denied.revoked)
  #expect(denied.unconfirmedSignIn == true)
  #expect(await issuer.server.calls == 2)
  let copy = EnrollmentStore(try #require(store.snapshots.last))
  let reopened = AccessAgent(secrets: copy, home: fixture.home, environment: [:])
  let status = await reopened.perform(.retrySession)
  #expect(status.issue == .removalPending && !status.canUnregister && status.port == nil)
  #expect(status.unconfirmedSignIn == true)
  let cleared = await reopened.perform(.forget)
  #expect(cleared.canUnregister && !cleared.revoked && copy.remaining == 0)
  #expect(cleared.unconfirmedSignIn == true)
  #expect(await issuer.server.calls == 2)
}

@Test(arguments: [false, true])
func browserExchangeCannotReplaceNewerAccess(lost: Bool) async throws {
  let store = EnrollmentStore()
  let server = Server()
  let data = try await Server(.badFamily).grant(2)
  let newerGrant = try JSONDecoder().decode(Grant.self, from: data)
  var binding = try Binding(newerGrant)
  binding.enabled = false
  let other = binding
  let issuer = SignInIssuer(server: server, loseRevocation: lost) {
    _ = try LocalIdentity(keyID: other.localID, scope: other.scope(), store: store, create: true)
    try store.write(data, for: other.slot)
    try other.save(to: store)
  }
  let fixture = try SignInFixture(store, issuer)
  defer { fixture.close() }
  let result = try await fixture.approve()
  if result.port != nil { _ = await fixture.agent.perform(.stop) }
  #expect(result.port == nil && result.project == nil && !result.canUnregister)
  #expect((result.unconfirmedSignIn == true) == lost)
  #expect(await server.calls == 2)
  let withdrawn = try #require(await server.fields?["refresh_token"])
  let submittedNewerGrant = withdrawn.hasPrefix(newerGrant.family)
  #expect(!submittedNewerGrant)
  #expect(store.remaining == 3)
  let current = try JSONDecoder().decode(Binding.self, from: #require(store.read(Binding.index)))
  let preserved = current == other && store.read(other.slot) == data
  #expect(preserved)
  let restored = await fixture.agent.perform(.retrySession)
  #expect(restored.projectID == other.projectID && restored.port == nil && restored.issue == nil)
  #expect((restored.unconfirmedSignIn == true) == lost)
}

@Test(arguments: [0, 3])
func missingWithdrawalReceiptCannotBeClearedByLocalRemoval(step: Int) async throws {
  let store = EnrollmentStore(rejectWrite: step)
  let issuer = SignInIssuer(server: Server(), loseRevocation: true)
  let fixture = try SignInFixture(store, issuer)
  defer { fixture.close() }
  let view = try await fixture.approve()
  #expect(view.unconfirmedSignIn == true && !view.revoked && view.port == nil)
  if step == 0 {
    #expect(view.issue == .uncertain && view.canUnregister && store.remaining == 0)
  } else {
    #expect(view.issue == .removalPending && !view.canUnregister && store.remaining == 1)
    let reopened = AccessAgent(secrets: store, home: fixture.home, environment: [:])
    let status = await reopened.perform(.retrySession)
    #expect(status.unconfirmedSignIn == true && status.issue == .removalPending)
    let cleared = await reopened.perform(.forget)
    #expect(cleared.unconfirmedSignIn == true && !cleared.revoked && cleared.canUnregister)
    #expect(store.remaining == 0)
  }
  #expect(await issuer.server.calls == 2)
}
