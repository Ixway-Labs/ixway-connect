import ConnectProxy
import ConnectServiceCore
import Foundation

/// One rotating family per local account. The controller keeps the local
/// restoration key independent of this renewable grant.
actor GrantVault: ProxyIssuer {
  private let store: any AccessSecretStore
  private let slot: UUID
  private let api: any Issuer
  private let scope: ProxyScope
  nonisolated let approvedTrustAnchor: Data?
  private(set) var responses: [ProxyTool: Date] = [:]
  private var validSince: [ProxyTool: ContinuousClock.Instant] = [:]
  func completed(_ tool: ProxyTool, started: ContinuousClock.Instant) async {
    if !suspended, let since = validSince[tool], started >= since { responses[tool] = Date() }
  }

  func resetResponses(_ tools: [ProxyTool]) {
    for tool in tools {
      responses.removeValue(forKey: tool)
      validSince[tool] = .now
    }
  }
  private var change: Task<Grant, Error>?
  private var revoking = false
  private var suspended = true
  private static let uncertain = Data("ixway.refresh.pending.v1".utf8)

  init(
    slot: UUID, store: any AccessSecretStore, api: any Issuer, scope: ProxyScope, trust: Data? = nil
  ) {
    approvedTrustAnchor = trust
    self.store = store
    self.slot = slot
    self.api = api
    self.scope = scope
  }

  func load() throws -> Grant? {
    guard let data = try store.read(slot) else { return nil }
    guard data != Self.uncertain else { throw ConnectionIssue.uncertain }
    guard let current = try? JSONDecoder().decode(Grant.self, from: data),
      try current.scope() == scope, current.issuer == api.origin
    else { throw ConnectionIssue.wrongScope }
    return current
  }

  func resume() throws {
    guard !revoking, let grant = try load(), grant.grantExpires > Date() else {
      throw ConnectionIssue.expired
    }
    if suspended { resetResponses(ProxyTool.allCases) }
    suspended = false
  }

  func stop() {
    suspended = true
    resetResponses(ProxyTool.allCases)
  }

  func credential(for tool: ProxyTool) async throws -> ToolCredential {
    do {
      guard !suspended, !revoking else { throw ProxyError.signedOut }
      let grant: Grant
      if let change {
        grant = try await change.value
      } else if let current = try load(),
        current.expires.timeIntervalSinceNow > 45 || current.expiresAt == current.grantExpiresAt
      {
        // Renewal cannot extend a credential at the fixed consent deadline.
        // The exact expiry check below still applies to every use.
        grant = current
      } else {
        grant = try await rotate()
      }
      guard !suspended, !revoking, let toolGrant = grant.tools[tool.rawValue],
        grant.expires > Date()
      else {
        throw ProxyError.signedOut
      }
      return ToolCredential(
        scope: scope, tool: tool, accessToken: toolGrant.accessToken, expiresAt: grant.expires)
    } catch ConnectionIssue.unavailable { throw ProxyError.offline } catch {
      throw ProxyError.signedOut
    }
  }

  /// All simultaneous requests wait on a single rotation. Remove reusable
  /// material before it can leave the machine. A crash, timeout or unknown
  /// commit thereafter requires browser recovery, never a replay.
  @discardableResult func rotate() async throws -> Grant {
    guard !revoking else { throw ConnectionIssue.busy }
    if let change { return try await change.value }
    guard let current = try load(), current.grantExpires > Date() else {
      throw ConnectionIssue.expired
    }
    let task = Task<Grant, Error> { [store, api, slot] in
      do { try await BrowserGrant.discover(api) } catch { throw ConnectionIssue.unavailable }
      try store.write(Self.uncertain, for: slot)
      do {
        let next = try await current.rotated(api)
        try store.write(JSONEncoder().encode(next), for: slot)
        return next
      } catch ConnectionIssue.invalidGrant { throw ConnectionIssue.invalidGrant } catch {
        throw ConnectionIssue.uncertain
      }
    }
    change = task
    defer { change = nil }
    return try await task.value
  }

  func revoke() async throws {
    suspended = true
    guard !revoking else { throw ConnectionIssue.busy }
    revoking = true
    defer { revoking = false }
    if let change { _ = try await change.value }
    guard let current = try load() else { throw ConnectionIssue.stale }
    do { try await BrowserGrant.discover(api) } catch { throw ConnectionIssue.unavailable }
    try store.write(Self.uncertain, for: slot)
    do {
      try await current.revoke(api)
      try store.remove(slot)
    } catch { throw ConnectionIssue.uncertain }
  }

  func forget(whileIndexedBy marker: LocalRemoval) async throws {
    suspended = true
    guard !revoking else { throw ConnectionIssue.busy }
    if let change { _ = await change.result }
    guard marker.slot == slot, try store.read(Binding.index) == marker.data else {
      throw ConnectionIssue.keychain
    }
    try store.remove(slot)
  }
}
