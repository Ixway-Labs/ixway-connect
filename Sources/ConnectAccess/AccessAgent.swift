import ConnectProxy
import ConnectServiceCore
import ConnectWire
import Foundation

/// This pointer is also in the service Keychain. It contains enough metadata to
/// recover tool settings even after a grant expires or is withdrawn.
struct Binding: Codable, Sendable, Equatable {
  static let index = UUID(uuidString: "25ac338d-98b0-4c1c-b675-fc70c88fb8dd")!
  let version: Int
  let slot: UUID
  let localID: UUID
  let origin: String
  let projectID: UUID
  let project: String
  let tools: [ProxyTool: ToolRule]
  var enabled: Bool
  var revocationConfirmed: Bool?

  init(_ grant: Grant) throws {
    version = 1
    slot = UUID()
    localID = UUID()
    origin = grant.issuer
    projectID = grant.projectID
    project = grant.projectName
    tools = try grant.scope().tools
    enabled = true
  }

  func save(to store: any AccessSecretStore) throws {
    try store.write(JSONEncoder().encode(self), for: Self.index)
  }

  func scope() throws -> ProxyScope {
    guard version == 1, slot != localID, slot != Self.index, localID != Self.index else {
      throw ConnectionIssue.keychain
    }
    return try ProxyScope(origin: origin, projectID: projectID, tools: tools)
  }
}

/// A pending local deletion replaces the account pointer. It carries no
/// credential or grant authority and cannot decode as a resumable account.
struct LocalRemoval: Sendable {
  enum Kind: String {
    case local = "ixway.connect.local-removal.v1"
    case provisional = "ixway.connect.incomplete-sign-in.v1"
  }
  let kind: Kind
  let slot: UUID
  let localID: UUID

  init(_ binding: Binding, kind: Kind = .local) {
    self.kind = kind
    slot = binding.slot
    localID = binding.localID
  }

  init?(_ bytes: Data) {
    let fields = String(decoding: bytes, as: UTF8.self).components(separatedBy: " ")
    guard fields.count == 3, let kind = Kind(rawValue: fields[0]),
      let slot = UUID(uuidString: fields[1]), let localID = UUID(uuidString: fields[2]),
      slot != localID, slot != Binding.index, localID != Binding.index
    else { return nil }
    self.kind = kind
    self.slot = slot
    self.localID = localID
    guard bytes == data else { return nil }
  }

  var data: Data { Data("\(kind.rawValue) \(slot.uuidString) \(localID.uuidString)".utf8) }

  func requireCurrent(in store: any AccessSecretStore) throws {
    guard try store.read(Binding.index) == data else { throw ConnectionIssue.keychain }
  }

  func finish(
    in store: any AccessSecretStore, grantRemoved: Bool = false, keepMarker: Bool = false
  ) throws {
    // A restart has no live vault. Repeating a deletion is safe, but only
    // while the exact original marker is still the current account pointer.
    var ids = grantRemoved ? [localID] : [slot, localID]
    if !keepMarker { ids.append(Binding.index) }
    for id in ids {
      try requireCurrent(in: store)
      try store.remove(id)
    }
  }
}

private final class Health: @unchecked Sendable {
  private let lock = NSLock()
  private var value: AccessState = .signedOut
  func read() -> AccessState { lock.withLock { value } }
  func update(_ state: AccessState) { lock.withLock { value = state } }
}

/// A local listener can be ready while the last gateway check is still
/// negative. Only a later response from this listener can clear that result.
struct GatewayReachability {
  private(set) var value: Bool?
  private var failedAt: ContinuousClock.Instant?

  mutating func record(_ available: Bool, at now: ContinuousClock.Instant = .now) {
    value = available
    failedAt = available ? nil : now
  }

  mutating func observe(
    _ state: AccessState, responseAt: ContinuousClock.Instant?, issue: inout ConnectionIssue?
  ) {
    guard state == .ready, let responseAt else { return }
    if let failedAt {
      guard responseAt > failedAt else { return }
      if issue == .unavailable { issue = nil }
    }
    record(true)
  }
}

public actor AccessAgent {
  private let current = Health()
  public nonisolated var health: AccessState { current.read() }
  private let store: any AccessSecretStore
  private let home: URL
  private let environment: [String: String]
  private let projectDirectory: URL?
  private let trust: Data?
  private let signInIssuer: (any Issuer)?
  private var callback: Callback?
  private var browser: BrowserGrant?
  private var pendingOrigin: String?
  private var issue: ConnectionIssue?
  private var busy = false
  private var gateway = GatewayReachability()
  private var account: Binding?
  private var removal: LocalRemoval?
  private var unconfirmedSignIn: Bool?
  private var vault: GrantVault?
  private var proxy: LoopbackProxy?
  private var settings: ToolConfigurations?
  private var review: (id: UUID, plan: ToolPlan, expires: ContinuousClock.Instant)?

  public init(store: KeychainAccessStore) {
    self.init(
      secrets: store, home: FileManager.default.homeDirectoryForCurrentUser,
      environment: ProcessInfo.processInfo.environment)
  }

  init(
    secrets: any AccessSecretStore, home: URL, environment: [String: String],
    projectDirectory: URL? = nil, trust: Data? = nil, signInIssuer: (any Issuer)? = nil
  ) {
    self.store = secrets
    self.home = home
    self.environment = environment
    self.projectDirectory = projectDirectory
    self.trust = trust
    self.signInIssuer = signInIssuer
  }

  public func restoreSession() async {
    guard !busy, account == nil, browser == nil else { return }
    busy = true
    defer { busy = false }
    do {
      issue = nil
      removal = nil
      guard let data = try store.read(Binding.index) else { return }
      if let pending = LocalRemoval(data) {
        removal = pending
        if pending.kind == .provisional { unconfirmedSignIn = true }
        return
      }
      let saved = try JSONDecoder().decode(Binding.self, from: data)
      try attach(saved, create: false)
      if saved.enabled { try await start() }
    } catch { issue = problem(error) }
  }

  private func attach(_ binding: Binding, create: Bool) throws {
    let scope = try binding.scope()
    let api = try Gateway(origin: binding.origin, trustAnchor: trust)
    let identity = try LocalIdentity(
      keyID: binding.localID, scope: scope, store: store, create: create)
    let settings = try ToolConfigurations(
      identity: identity, home: home,
      environment: environment, projectDirectory: projectDirectory)
    let vault = GrantVault(slot: binding.slot, store: store, api: api, scope: scope, trust: trust)
    self.account = binding
    self.settings = settings
    self.vault = vault
    proxy = LoopbackProxy(identity: identity, issuer: vault)
  }

  public func perform(_ command: AccessCommand) async -> AccessView {
    if case .inspect = command {
      var result = await snapshot()
      result.operationPending = busy
      if busy { result.canUnregister = false }
      return result
    }
    if case .retrySession = command {
      await restoreSession()
      return await perform(.inspect)
    }
    guard !busy else { return AccessView(issue: .busy) }
    busy = true
    defer { busy = false }
    issue = nil
    do {
      if let removal {
        guard case .forget = command else { throw ConnectionIssue.removalPending }
        try removal.finish(in: store)
        self.removal = nil
        return await snapshot()
      }
      if case .signIn(let origin) = command {
        let url = try await signIn(origin)
        var view = await snapshot()
        view.browserURL = url
        return view
      }
      if case .cancel = command {
        browser = nil
        callback?.stop()
        callback = nil
        pendingOrigin = nil
        return await snapshot()
      }
      guard browser == nil, let vault, let settings, let proxy else { throw ConnectionIssue.stale }
      switch command {
      case .stop, .revoke, .recover:
        break
      default:
        guard try !settings.status().pendingRecovery else { throw ConnectionIssue.pendingRecovery }
      }
      switch command {
      case .start:
        try await start()
      case .stop:
        try await stop()
      case .review(let ids):
        review = nil
        try await requireGrant(vault)
        review = (UUID(), try settings.preview(try tools(ids), proxy: proxy), .now + .seconds(300))
      case .apply(let id):
        guard let pending = review, id == pending.id, .now < pending.expires else {
          throw ConnectionIssue.invalidReview
        }
        review = nil
        // Recheck current membership and model scope just before writing.
        try await requireGrant(vault)
        try await diagnose()
        try await requireGrant(vault)
        guard .now < pending.expires else { throw ConnectionIssue.invalidReview }
        try settings.apply(pending.plan, proxy: proxy)
        await vault.resetResponses(pending.plan.rows.map(\.tool))
      case .restore(let ids):
        review = nil
        let selected = try tools(ids)
        try settings.disconnect(selected)
        await vault.resetResponses(selected)
      case .recover:
        review = nil
        try settings.recover()
        await vault.resetResponses(ProxyTool.allCases)
      case .diagnose:
        try await diagnose()
      case .rotate:
        _ = try await vault.rotate()
        gateway.record(true)
      case .revoke:
        try await stop()
        try await vault.revoke()
        if var saved = account {
          saved.revocationConfirmed = true
          try saved.save(to: store)
          account = saved
        }
      case .forget:
        try await forget()
      default: throw ConnectionIssue.busy
      }
    } catch {
      issue = problem(error)
      if issue == .unavailable && account != nil { gateway.record(false) }
      if issue == .pendingRecovery {
        proxy?.stop()
        await vault?.stop()
        current.update(.stopped)
      }
    }
    return await snapshot()
  }

  private func tools(_ ids: [String]) throws -> [ProxyTool] {
    let tools = ids.compactMap(ProxyTool.init(rawValue:))
    guard !tools.isEmpty, tools.count == ids.count, Set(tools).count == tools.count,
      tools.allSatisfy({ account?.tools[$0] != nil })
    else { throw ConnectionIssue.noTools }
    return tools
  }

  private func signIn(_ origin: String) async throws -> URL {
    guard account == nil, try store.read(Binding.index) == nil else {
      throw ConnectionIssue.mustRestore
    }
    guard browser == nil else { throw ConnectionIssue.busy }
    let challenge = try BrowserGrant(origin: origin)
    let api: any Issuer = try signInIssuer ?? Gateway(origin: origin, trustAnchor: trust)
    guard api.origin == origin else { throw ConnectionIssue.origin }
    try await BrowserGrant.discover(api)
    let listener = try Callback(challenge) { [weak self] result, port in
      Task { await self?.finish(challenge, result: result, port: port, api: api) }
    }
    let url = try listener.start()
    browser = challenge
    pendingOrigin = origin
    callback = listener
    return url
  }

  private func finish(
    _ challenge: BrowserGrant, result: BrowserGrant.Result?, port: UInt16, api: any Issuer
  ) async {
    guard browser?.state == challenge.state else { return }
    callback = nil
    busy = true
    defer {
      browser = nil
      busy = false
    }
    switch result {
    case nil: issue = .interrupted
    case .denied: issue = .denied
    case .success(let code):
      do {
        let grant: Grant
        do { grant = try await challenge.exchange(code, port: port, api: api) } catch let error
          as ConnectionIssue
        { throw error } catch { throw ConnectionIssue.uncertain }
        do { try install(grant) } catch {
          issue = await abandon(grant, api: api)
          return
        }
        pendingOrigin = nil
        gateway.record(true)
        try await start()
      } catch {
        issue = problem(error)
        if issue == .uncertain { unconfirmedSignIn = true }
      }
    }
  }

  private func install(_ grant: Grant) throws {
    // The exchange suspended the actor. Accept only the empty account slot
    // that began this sign-in. Never borrow or overwrite existing keys.
    let binding = try Binding(grant)
    _ = try binding.scope()
    guard try store.read(binding.slot) == nil, try store.read(binding.localID) == nil,
      try store.read(Binding.index) == nil
    else { throw ConnectionIssue.keychain }

    // An interrupted install can only be removed. Promote the pointer to a
    // resumable binding after both independent Keychain writes succeed.
    let pending = LocalRemoval(binding, kind: .provisional)
    try store.write(pending.data, for: Binding.index)
    removal = pending
    try pending.requireCurrent(in: store)
    try store.write(JSONEncoder().encode(grant), for: binding.slot)
    try pending.requireCurrent(in: store)
    try attach(binding, create: true)
    try pending.requireCurrent(in: store)
    try binding.save(to: store)
    removal = nil
  }

  private func abandon(_ grant: Grant, api: any Issuer) async -> ConnectionIssue {
    clear()
    var withdrawn = false
    do {
      try await grant.revoke(api)
      withdrawn = true
    } catch { unconfirmedSignIn = true }

    if let removal {
      // Even an uncertain withdrawal should discard the local secrets. Keep
      // the warning across a restart until explicit local cleanup.
      do { try removal.finish(in: store, keepMarker: !withdrawn) } catch { return .keychain }
      if withdrawn { self.removal = nil }
    }
    return withdrawn ? .keychain : .uncertain
  }

  private func start() async throws {
    guard let vault, let proxy, let settings, var binding = account else {
      throw ConnectionIssue.stale
    }
    let info = try settings.status()
    guard !info.pendingRecovery else { throw ConnectionIssue.pendingRecovery }
    guard info.needsReview.isEmpty else { throw ConnectionIssue.conflict }
    try await vault.resume()
    do {
      try proxy.start(port: info.port ?? 0)
      current.update(proxy.state)
      if !binding.enabled {
        binding.enabled = true
        try binding.save(to: store)
        account = binding
      }
    } catch {
      proxy.stop()
      await vault.stop()
      throw error
    }
  }

  private func stop() async throws {
    review = nil
    proxy?.stop()
    await vault?.stop()
    current.update(.stopped)
    gateway = GatewayReachability()
    if var saved = account, saved.enabled {
      try requireCurrent(saved)
      saved.enabled = false
      try saved.save(to: store)
      account = saved
    }
  }

  private func clear() {
    proxy?.stop()
    proxy = nil
    current.update(.signedOut)
    settings = nil
    vault = nil
    review = nil
    account = nil
    gateway = GatewayReachability()
  }

  private func forget() async throws {
    guard let binding = account, let settings, let vault else { throw ConnectionIssue.stale }
    func requireRestored() throws {
      let status = try settings.status()
      guard !status.pendingRecovery else { throw ConnectionIssue.pendingRecovery }
      guard status.configured.isEmpty else { throw ConnectionIssue.mustRestore }
    }
    try requireRestored()
    try requireCurrent(binding)
    try await stop()
    guard let stopped = account else { throw ConnectionIssue.stale }
    try requireRestored()
    try requireCurrent(stopped)
    let pending = LocalRemoval(stopped)
    try store.write(pending.data, for: Binding.index)
    removal = pending
    clear()
    try await vault.forget(whileIndexedBy: pending)
    try pending.finish(in: store, grantRemoved: true)
    removal = nil
  }

  private func requireCurrent(_ binding: Binding) throws {
    guard let data = try store.read(Binding.index),
      (try? JSONDecoder().decode(Binding.self, from: data)) == binding
    else { throw ConnectionIssue.keychain }
  }

  // Tool access can end while a review is open or a network check is in flight.
  // Expiry of the shorter, renewable credential does not end the grant.
  private func requireGrant(_ vault: GrantVault) async throws {
    guard let grant = try await vault.load() else { throw ConnectionIssue.stale }
    guard grant.grantExpires > Date() else { throw ConnectionIssue.expired }
  }

  private func diagnose() async throws {
    guard let binding = account, let proxy else { throw ConnectionIssue.stale }
    do {
      try await withThrowingTaskGroup(of: Void.self) { group in
        for tool in binding.tools.keys { group.addTask { try await proxy.check(tool) } }
        try await group.waitForAll()
      }
      gateway.record(true)
    } catch ProxyError.signedOut {
      try await stop()
      throw ConnectionIssue.invalidGrant
    } catch ProxyError.invalidScope {
      try await stop()
      throw ConnectionIssue.wrongScope
    } catch {
      throw ConnectionIssue.unavailable
    }
  }

  private func snapshot() async -> AccessView {
    var view = AccessView(issue: issue)
    view.unconfirmedSignIn = unconfirmedSignIn
    view.awaitingBrowser = browser != nil
    view.origin = pendingOrigin
    guard let binding = account, let settings, let vault, let proxy else {
      if browser == nil {
        do {
          let saved = try store.read(Binding.index)
          if let removal {
            view.issue = saved == removal.data ? .removalPending : .keychain
          } else if saved != nil {
            view.issue = .keychain
          } else {
            view.canUnregister = true
          }
        } catch { view.issue = .keychain }
      }
      return view
    }
    view.origin = binding.origin
    view.project = binding.project
    view.projectID = binding.projectID
    let signal = proxy.observation
    gateway.observe(signal.state, responseAt: signal.responseAt, issue: &issue)
    view.issue = issue
    view.port = signal.port
    view.state = signal.state
    current.update(view.state)
    view.reachable = signal.state == .offline ? false : gateway.value
    do {
      let info = try settings.status()
      let responses = await vault.responses
      view.recovery = info.pendingRecovery
      view.tools = try ProxyTool.allCases.compactMap { tool in
        guard let rule = binding.tools[tool] else { return nil }
        let manual = try settings.manual(tool)
        return ToolSummary(
          id: tool.rawValue, model: rule.model, login: rule.login.rawValue,
          configured: info.configured.contains(tool), changed: info.changed.contains(tool),
          remoteEndpoint: manual.endpoint, instructions: manual.instructions,
          lastResponse: responses[tool], needsReview: info.needsReview.contains(tool))
      }
      if let grant = try await vault.load() {
        view.expires = grant.expires
        view.grantExpires = grant.grantExpires
        view.traces = grant.traceToken != nil
        if grant.grantExpires <= Date() {
          review = nil
          if !view.recovery && view.issue == nil { view.issue = .expired }
        } else if let review, review.expires > .now {
          view.reviewID = review.id
          view.review = review.plan.rows.map { row in
            ReviewRow(
              id: row.tool.rawValue, file: row.path, endpoint: row.endpoint, notices: row.notices)
          }
        }
      } else {
        review = nil
        view.revoked = binding.revocationConfirmed == true
        view.credentialMissing = !view.revoked
        if !view.revoked && !view.recovery && view.issue == nil { view.issue = .stale }
      }
    } catch {
      view.issue = issue ?? problem(error)
      if view.issue == .pendingRecovery { view.recovery = true }
    }
    return view
  }

  private func problem(_ error: Error) -> ConnectionIssue {
    switch error {
    case let issue as ConnectionIssue: return issue
    case ProxyError.portUnavailable, ProxyError.stopped: return .listener
    case ProxyError.recoveryRequired: return .pendingRecovery
    case ProxyError.offline, is GatewayError: return .unavailable
    case ProxyError.missingKey, ProxyError.invalidKey, is ServiceError: return .keychain
    case is ProxyError: return .conflict
    default: return .unavailable
    }
  }
}
