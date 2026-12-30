import Foundation

/// Suitable for display to the signed-in user. No file contents or tokens.
public struct ToolReview: Sendable, Equatable {
  public let tool: ProxyTool
  public let path: String
  public let dialect: String
  public let endpoint: String
  public let model: String
  public let login: ProviderLogin
  public let notices: [String]
}

public struct ToolPlan: Sendable {
  public let rows: [ToolReview]
  fileprivate let revision: Data?
  fileprivate let expected: [Data?]
  fileprivate let intended: [Data?]
  fileprivate let expires: ContinuousClock.Instant
}

public struct ToolStatus: Sendable {
  public let pendingRecovery: Bool
  public let port: UInt16?
  public let configured: [ProxyTool]
  public let changed: [ProxyTool]
  public let needsReview: [ProxyTool]
}

public struct ManualRoute: Sendable {
  public let tool: ProxyTool
  public let endpoint: String
  public let model: String
  public let instructions: String
}

public struct ToolConfigurations: Sendable {
  private static let retryPolicyRevision = 1
  private let files: ConfigurationFiles
  private let locations: ToolLocations
  private let identity: LocalIdentity
  private var journal: ConfigurationJournal {
    ConfigurationJournal(files: files, identity: identity)
  }

  /// Pass only trusted local paths. Production callers normally leave
  /// managedPaths unset to include the machine-wide policy locations.
  public init(
    identity: LocalIdentity, home: URL, environment: [String: String], projectDirectory: URL? = nil,
    managedPaths: [ProxyTool: [URL]]? = nil
  ) throws {
    self.identity = identity
    files = try ConfigurationFiles(home: home)
    locations = ToolLocations(
      files: files, environment: environment, projectDirectory: projectDirectory,
      managedPaths: managedPaths)
  }

  /// Inspect effective paths, overrides and managed files without modifying them.
  /// The caller must separately check reachability and the tool's actual route.
  public func status() throws -> ToolStatus {
    let state = try journal.load().snapshot
    let configured = ProxyTool.allCases.filter { state.managed[$0] != nil }
    let changed = configured.filter { tool in
      guard let entry = state.managed[tool], let rule = identity.scope.tools[tool] else {
        return true
      }
      do {
        guard try locations.path(tool, login: rule.login) == entry.path else { return true }
        return try files.read(entry.path)?.fingerprint != entry.installed
      } catch { return true }
    }
    return ToolStatus(
      pendingRecovery: !state.pending.isEmpty, port: state.managed.values.first?.port,
      configured: configured, changed: changed,
      needsReview: configured.filter {
        state.managed[$0]?.retryPolicyRevision != Self.retryPolicyRevision
      })
  }

  /// Build a short-lived preview. The original bytes stay inside the service.
  public func preview(_ tools: [ProxyTool], proxy: LoopbackProxy) throws -> ToolPlan {
    try prepare(tools, proxy: proxy, current: journal.load()).plan
  }

  /// Apply only after explicit confirmation of the exact reviewed settings.
  public func apply(_ review: ToolPlan, proxy: LoopbackProxy) throws {
    try files.locked {
      let current = try journal.load()
      let prepared = try prepare(review.rows.map(\.tool), proxy: proxy, current: current)
      guard ContinuousClock.now < review.expires, prepared.plan.rows == review.rows,
        prepared.plan.revision == review.revision, prepared.plan.expected == review.expected,
        prepared.plan.intended == review.intended, proxy.port == prepared.port
      else { throw ProxyError.configurationChanged }
      try journal.transact(prepared.changes, current: current, managed: prepared.managed)
    }
  }

  /// Restore the exact prior bytes and permissions or remove files created by
  /// Connect. This does not revoke remote access or change the listener.
  public func disconnect(_ tools: [ProxyTool]) throws {
    guard !tools.isEmpty, Set(tools).count == tools.count else { throw ProxyError.invalidScope }
    try files.locked {
      let current = try journal.load()
      try current.requireClean()
      var managed = current.snapshot.managed
      var changes: [FileChange] = []
      for tool in tools {
        guard let entry = managed.removeValue(forKey: tool) else { continue }
        let before = try files.read(entry.path)
        guard before?.fingerprint == entry.installed else { throw ProxyError.configurationChanged }
        changes.append(FileChange(path: entry.path, before: before, after: entry.original))
      }
      if !changes.isEmpty { try journal.transact(changes, current: current, managed: managed) }
    }
  }

  /// Require an explicit recovery decision after an interrupted transaction.
  @discardableResult public func recover() throws -> Bool {
    try files.locked { try journal.recover() }
  }

  /// Direct configuration is a separate decision made on the remote client.
  /// Never export a local key or silently switch an offline connection.
  public func manual(_ tool: ProxyTool) throws -> ManualRoute {
    guard let rule = identity.scope.tools[tool] else { throw ProxyError.invalidScope }
    let endpoint = identity.scope.origin + (tool == .codex ? "/v1" : "")
    let login =
      rule.login == .client ? "Keep your provider login." : "Use gateway-owned provider access."
    return ManualRoute(
      tool: tool, endpoint: endpoint, model: rule.model,
      instructions:
        "On the remote machine, choose direct access with the Ixway Connect CLI or configure the approved HTTPS endpoint and model manually. Use a separate, scoped credential in x-ixway-key and set x-ixway-harness to \(tool.rawValue). \(login) Never copy the Mac's local credential. Verify the route before sending work."
    )
  }

  private struct Prepared {
    let plan: ToolPlan
    let port: UInt16
    let changes: [FileChange]
    let managed: [ProxyTool: ManagedFile]
  }

  private func prepare(
    _ tools: [ProxyTool], proxy: LoopbackProxy, current: ConfigurationJournal.Current
  ) throws -> Prepared {
    try current.requireClean()
    guard identity === proxy.identity, !tools.isEmpty, Set(tools).count == tools.count else {
      throw ProxyError.invalidScope
    }
    switch proxy.state {
    case .signedOut: throw ProxyError.signedOut
    case .offline: throw ProxyError.offline
    case .stopped: throw ProxyError.stopped
    case .ready: break
    }
    guard let port = proxy.port else { throw ProxyError.stopped }
    var managed = current.snapshot.managed
    guard managed.values.allSatisfy({ $0.port == port }) else { throw ProxyError.portUnavailable }
    var changes: [FileChange] = []
    var rows: [ToolReview] = []
    for tool in tools {
      guard let rule = identity.scope.tools[tool] else { throw ProxyError.invalidScope }
      let path = try locations.path(tool, login: rule.login)
      let before = try files.read(path)
      let original: FileImage?
      if let entry = managed[tool] {
        guard entry.path == path, before?.fingerprint == entry.installed else {
          throw ProxyError.configurationChanged
        }
        original = entry.original
      } else {
        original = before
      }
      let endpoint = "http://127.0.0.1:\(port)" + (tool == .codex ? "/v1" : "")
      let rendered = try ToolAdapter.render(
        tool, source: original?.bytes, endpoint: endpoint, rule: rule, key: identity.token(tool))
      guard rendered.count <= ConfigurationFiles.fileLimit else {
        throw ProxyError.unsupportedConfiguration
      }
      let after = FileImage(rendered)
      managed[tool] = ManagedFile(
        path: path, original: original, installed: after.fingerprint, port: port,
        retryPolicyRevision: Self.retryPolicyRevision)
      changes.append(FileChange(path: path, before: before, after: after))
      let notices = [
        before == nil
          ? "Create a private settings file." : "Save an encrypted copy for exact restoration.",
        rule.login == .client
          ? "Forward this tool's provider login to the selected gateway."
          : "Use the gateway's provider access.",
        tool == .codex
          ? "Disable request and stream retries for the Ixway provider."
          : "Disable request retries and non-streaming fallback in Claude Code settings.",
        "Check shell, project, IDE and command-line overrides. Restart the tool and verify the route.",
      ]
      rows.append(
        ToolReview(
          tool: tool, path: files.home.appendingPathComponent(path).path,
          dialect: tool.dialect, endpoint: endpoint, model: rule.model, login: rule.login,
          notices: notices))
    }
    let plan = ToolPlan(
      rows: rows, revision: current.revision, expected: changes.map { $0.before?.fingerprint },
      intended: changes.map { $0.after?.fingerprint },
      expires: ContinuousClock.now.advanced(by: .seconds(600)))
    return Prepared(plan: plan, port: port, changes: changes, managed: managed)
  }
}
