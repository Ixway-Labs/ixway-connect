import ConnectProxy
import ConnectServiceCore
import ConnectWire
import Foundation

/// A browser grant never crosses XPC, the device boundary or a tool socket.
struct Grant: Codable, Sendable, CustomReflectable {
  struct Tool: Codable, Sendable {
    let model: String
    let login: ProviderLogin
    let accessToken: String
    enum CodingKeys: String, CodingKey {
      case model, login
      case accessToken = "access_token"
    }
  }

  let issuer: String
  let projectID: UUID
  let projectName: String
  let expiresAt: Int64
  let grantExpiresAt: Int64
  let refreshToken: String
  let traceToken: String?
  let tools: [String: Tool]
  var customMirror: Mirror { Mirror(self, children: []) }

  enum CodingKeys: String, CodingKey {
    case issuer, tools
    case projectID = "project_id"
    case projectName = "project_name"
    case expiresAt = "expires_at"
    case grantExpiresAt = "grant_expires_at"
    case refreshToken = "refresh_token"
    case traceToken = "trace_token"
  }

  var expires: Date { Date(timeIntervalSince1970: Double(expiresAt)) }
  var grantExpires: Date { Date(timeIntervalSince1970: Double(grantExpiresAt)) }
  var family: String { String(refreshToken.prefix(40)) }

  func scope() throws -> ProxyScope {
    var rules: [ProxyTool: ToolRule] = [:]
    for (name, item) in tools {
      guard let tool = ProxyTool(rawValue: name), item.accessToken.hasPrefix("ixk_connect_"),
        safeRandom(String(item.accessToken.dropFirst(12)))
      else { throw ConnectionIssue.invalidGrant }
      rules[tool] = ToolRule(model: item.model, login: item.login)
    }
    guard (1...2).contains(rules.count),
      Set(tools.values.map(\.accessToken)).count == tools.count,
      refreshToken.hasPrefix("ixr_"), refreshToken.utf8.count == 84,
      let grant = UUID(uuidString: String(refreshToken.dropFirst(4).prefix(36))),
      refreshToken.hasPrefix("ixr_" + grant.uuidString.lowercased() + "_"),
      safeRandom(String(refreshToken.dropFirst(41))),
      !projectName.isEmpty, projectName.utf8.count <= 512,
      !projectName.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains),
      expiresAt > 0, expiresAt <= grantExpiresAt
    else { throw ConnectionIssue.invalidGrant }
    if let token = traceToken {
      guard token.hasPrefix("ixt_connect_"), safeRandom(String(token.dropFirst(12)))
      else { throw ConnectionIssue.invalidGrant }
    }
    return try ProxyScope(origin: issuer, projectID: projectID, tools: rules)
  }

  static func issue(_ api: any Issuer, fields: [String: String]) async throws -> Grant {
    let request = fields.merging(["client_id": BrowserGrant.clientID, "issuer": api.origin]) {
      _, value in value
    }
    let (status, bytes) = try await api.fetch(
      BrowserGrant.token, body: JSONEncoder().encode(request))
    guard status == 200 else {
      if [400, 401, 403].contains(status) { throw ConnectionIssue.invalidGrant }
      throw ConnectionIssue.uncertain
    }
    guard bytes.count < 12288, let object = try? CheckedJSON.object(bytes), object.count == 8,
      object["trace_token"] != nil, let tools = object["tools"] as? [String: [String: Any]],
      tools.values.allSatisfy({ $0.count == 3 }),
      let grant = try? JSONDecoder().decode(Grant.self, from: bytes),
      (try? grant.scope()) != nil,
      grant.issuer == api.origin, grant.expires > Date(),
      grant.expires.timeIntervalSinceNow <= 3630,
      grant.grantExpires.timeIntervalSinceNow <= 30 * 86400 + 30
    else { throw ConnectionIssue.uncertain }
    return grant
  }

  func rotated(_ api: any Issuer) async throws -> Grant {
    guard api.origin == issuer, grantExpires > Date() else { throw ConnectionIssue.expired }
    let next = try await Self.issue(
      api, fields: ["grant_type": "refresh_token", "refresh_token": refreshToken])
    guard try next.scope() == scope(), next.family == family,
      next.grantExpiresAt == grantExpiresAt, next.refreshToken != refreshToken,
      (next.traceToken == nil) == (traceToken == nil),
      traceToken == nil || next.traceToken != traceToken,
      Set(next.tools.values.map(\.accessToken)).isDisjoint(with: tools.values.map(\.accessToken))
    else { throw ConnectionIssue.wrongScope }
    return next
  }

  func revoke(_ api: any Issuer) async throws {
    guard issuer == api.origin else { throw ConnectionIssue.origin }
    let body = try JSONEncoder().encode([
      "issuer": issuer, "client_id": BrowserGrant.clientID, "refresh_token": refreshToken,
    ])
    let (status, bytes) = try await api.fetch(BrowserGrant.revoke, body: body)
    guard status == 204 && bytes.isEmpty else { throw ConnectionIssue.uncertain }
  }
}
