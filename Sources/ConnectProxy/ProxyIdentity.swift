import ConnectServiceCore
import CryptoKit
import Foundation

/// Errors deliberately contain no request, response, path or credential data.
public enum ProxyError: Error, Sendable, Equatable {
  case invalidScope, missingKey, invalidKey, portUnavailable, stopped, signedOut, offline
  case unsupportedConfiguration, configurationChanged, overrideDetected, unsafePath
  case recoveryRequired, storageUnavailable, busy
}

public enum ProxyTool: String, Sendable, Codable, CaseIterable {
  case codex
  case claudeCode = "claude-code"

  public var dialect: String { self == .codex ? "responses" : "anthropic" }
}

public enum ProviderLogin: String, Sendable, Codable { case gateway, client }

public struct ToolRule: Sendable, Equatable, Codable {
  public let model: String
  public let login: ProviderLogin

  public init(model: String, login: ProviderLogin) {
    self.model = model
    self.login = login
  }
}

/// An immutable view of the issuer's approved origin, project and tools.
/// Changes to the scope require a new reviewed connection.
public struct ProxyScope: Sendable, Equatable {
  public let origin: String
  public let projectID: UUID
  public let tools: [ProxyTool: ToolRule]

  public init(origin: String, projectID: UUID, tools: [ProxyTool: ToolRule]) throws {
    guard let parts = URLComponents(string: origin),
      parts.scheme == "https", let host = parts.host, host == host.lowercased(),
      !host.isEmpty, host.utf8.count <= 253,
      host.split(separator: ".", omittingEmptySubsequences: false).allSatisfy({ label in
        (1...63).contains(label.utf8.count) && label.first != "-" && label.last != "-"
          && label.utf8.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }
      }),
      (1...65535).contains(parts.port ?? 443),
      origin == "https://" + host + (parts.port.map { ":\($0)" } ?? ""),
      parts.url?.absoluteString == origin
    else { throw ProxyError.invalidScope }
    try self.init(checkedOrigin: origin, projectID: projectID, tools: tools)
  }

  #if DEBUG
    // Only the test target uses a local HTTP upstream. Production initializers require HTTPS.
    init(testPort: UInt16, projectID: UUID, tools: [ProxyTool: ToolRule]) throws {
      guard testPort != 0 else { throw ProxyError.invalidScope }
      try self.init(
        checkedOrigin: "http://127.0.0.1:\(testPort)", projectID: projectID, tools: tools)
    }
  #endif

  private init(checkedOrigin: String, projectID: UUID, tools: [ProxyTool: ToolRule]) throws {
    guard !tools.isEmpty,
      tools.values.allSatisfy({ rule in
        (1...255).contains(rule.model.utf8.count)
          && rule.model.utf8.allSatisfy { (33...126).contains($0) && ![34, 92, 42].contains($0) }
      })
    else { throw ProxyError.invalidScope }
    origin = checkedOrigin
    self.projectID = projectID
    self.tools = tools
  }

  var fingerprint: Data {
    var fields = [origin, projectID.uuidString]
    for tool in ProxyTool.allCases {
      if let rule = tools[tool] { fields += [tool.rawValue, rule.login.rawValue, rule.model] }
    }
    return Data(SHA256.hash(data: Data(fields.joined(separator: "\u{0}").utf8)))
  }
}

/// The issuer obtains the current approved per-tool credential on every request.
/// It owns renewal and revocation. Never return a refresh, trace or worker secret.
public protocol ProxyIssuer: Sendable {
  func credential(for tool: ProxyTool) async throws -> ToolCredential
  var approvedTrustAnchor: Data? { get }
  func completed(_ tool: ProxyTool, started: ContinuousClock.Instant) async
}

extension ProxyIssuer {
  public var approvedTrustAnchor: Data? { nil }
  public func completed(_ tool: ProxyTool, started: ContinuousClock.Instant) async {}
}

public struct ToolCredential: Sendable, CustomStringConvertible, CustomReflectable {
  let scope: ProxyScope
  let tool: ProxyTool
  let accessToken: String
  let expiresAt: Date

  public init(scope: ProxyScope, tool: ProxyTool, accessToken: String, expiresAt: Date) {
    self.scope = scope
    self.tool = tool
    self.accessToken = accessToken
    self.expiresAt = expiresAt
  }

  public var description: String { "ToolCredential(redacted)" }
  public var customMirror: Mirror { Mirror(self, children: [:]) }

  func checked(for tool: ProxyTool, scope: ProxyScope) throws -> String {
    guard self.scope == scope, self.tool == tool, expiresAt > Date(),
      accessToken.hasPrefix("ixk_connect_"), accessToken.utf8.count == 55,
      accessToken.utf8.allSatisfy({ byte in
        (48...57).contains(byte) || (65...90).contains(byte) || (97...122).contains(byte)
          || byte == 45 || byte == 95
      })
    else { throw ProxyError.signedOut }
    return accessToken
  }
}

/// A service-only Keychain item distinct from renewable grant storage.
/// The item protects the local configuration journal and derives separate
/// high-entropy credentials for each tool. Reopen the same ID on restart.
public final class LocalIdentity: Sendable, CustomStringConvertible, CustomReflectable {
  public let scope: ProxyScope
  private let seed: SymmetricKey

  public init(
    keyID: UUID, scope: ProxyScope, store: any AccessSecretStore, create: Bool = false
  ) throws {
    let prefix = Data("IxwayConnect.local.v1".utf8) + scope.fingerprint
    if let record = try store.read(keyID) {
      guard record.count == prefix.count + 32, record.starts(with: prefix) else {
        throw ProxyError.invalidKey
      }
      seed = SymmetricKey(data: record.suffix(32))
    } else {
      guard create else { throw ProxyError.missingKey }
      let random = SymmetricKey(size: .bits256)
      let record = prefix + random.withUnsafeBytes { Data($0) }
      try store.write(record, for: keyID)
      seed = random
    }
    self.scope = scope
  }

  public var description: String { "LocalIdentity(redacted)" }
  public var customMirror: Mirror { Mirror(self, children: [:]) }

  var journalKey: SymmetricKey {
    HKDF<SHA256>.deriveKey(
      inputKeyMaterial: seed, info: Data("journal-v1".utf8), outputByteCount: 32)
  }

  func token(_ tool: ProxyTool) -> String {
    let code = HMAC<SHA256>.authenticationCode(
      for: Data(("local-v1:" + tool.rawValue).utf8), using: seed)
    return "ixl_"
      + Data(code).base64EncodedString().replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
  }

  func tool(matching value: String) -> ProxyTool? {
    let provided = Array(value.utf8)
    for tool in ProxyTool.allCases where scope.tools[tool] != nil {
      let expected = Array(token(tool).utf8)
      guard expected.count == provided.count else { continue }
      var difference: UInt8 = 0
      for i in expected.indices { difference |= expected[i] ^ provided[i] }
      if difference == 0 { return tool }
    }
    return nil
  }
}
