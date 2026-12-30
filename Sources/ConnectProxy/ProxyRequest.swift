import Foundation

/// Exactly one HTTP/1.1 request per local connection. Reframe the response
/// independently. No CONNECT, absolute request targets, method overrides,
/// redirects, browser origins, network cookies or arbitrary upstream URLs.
struct ProxyRequest: Sendable {
  static let headLimit = 32 * 1024
  static let bodyLimit = 8 * 1024 * 1024
  static let boundary = Data([13, 10, 13, 10])
  let path: String
  let method: String
  let tool: ProxyTool
  let length: Int
  private let headers: [String: String]
  private let rule: ToolRule

  enum Refusal: Int, Error {
    case malformed = 400
    case unauthorized = 401
    case forbidden = 403
    case unsupported = 405
    case tooLarge = 413
    case media = 415
    case badGateway = 502
    case unavailable = 503

    var data: Data {
      let body =
        #"{"error":{"type":"ixway_connect_error","message":"Cannot route this request through Ixway Connect."}}"#
      let hint = self == .unauthorized ? "X-Should-Retry: false\r\n" : ""
      return Data(
        ("HTTP/1.1 \(rawValue) Request refused\r\nConnection: close\r\n"
          + hint + "Content-Type: application/json\r\nCache-Control: no-store\r\n"
          + "Content-Length: \(body.utf8.count)\r\n\r\n" + body).utf8)
    }
  }

  init(head: Data, port: UInt16, identity: LocalIdentity) throws {
    guard head.count <= Self.headLimit, let text = String(data: head, encoding: .ascii) else {
      throw Refusal.malformed
    }
    let lines = text.components(separatedBy: "\r\n")
    let start = lines[0].components(separatedBy: " ")
    guard lines.count <= 101, start.count == 3, start[2] == "HTTP/1.1" else {
      throw Refusal.malformed
    }
    method = start[0]
    path = start[1]
    var fields: [String: String] = [:]
    for line in lines.dropFirst() {
      guard let colon = line.firstIndex(of: ":"), colon != line.startIndex,
        line[..<colon].utf8.allSatisfy(Self.headerName),
        line.utf8.allSatisfy({ (32...126).contains($0) || $0 == 9 })
      else { throw Refusal.malformed }
      let name = line[..<colon].lowercased()
      guard fields[name] == nil else { throw Refusal.malformed }
      fields[name] = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
    }
    guard fields["host"] == "127.0.0.1:\(port)",
      fields["origin"] == nil, fields["referer"] == nil,
      !fields.keys.contains(where: { $0.hasPrefix("sec-fetch-") })
    else { throw Refusal.forbidden }
    guard fields["transfer-encoding"] == nil, fields["upgrade"] == nil,
      fields["expect"] == nil, fields["trailer"] == nil,
      ["close", "keep-alive"].contains(fields["connection"]?.lowercased() ?? "close")
    else { throw Refusal.malformed }
    guard let local = fields["x-ixway-key"], let tool = identity.tool(matching: local),
      let rule = identity.scope.tools[tool]
    else { throw Refusal.unauthorized }
    if let harness = fields["x-ixway-harness"], harness != tool.rawValue {
      throw Refusal.forbidden
    }
    self.tool = tool
    self.rule = rule
    headers = fields
    if method == "GET", path == "/v1/models" {
      guard (fields["content-length"] ?? "0") == "0" else { throw Refusal.malformed }
      length = 0
      return
    }
    guard method == "POST" else { throw Refusal.unsupported }
    let allowed =
      tool == .codex
      ? ["/v1/responses"]
      : [
        "/v1/messages", "/v1/messages/count_tokens", "/v1/messages?beta=true",
        "/v1/messages/count_tokens?beta=true",
      ]
    guard allowed.contains(path) else { throw Refusal.forbidden }
    guard let raw = fields["content-length"], let count = Int(raw),
      count > 0, String(count) == raw
    else { throw Refusal.malformed }
    guard count <= Self.bodyLimit else { throw Refusal.tooLarge }
    guard let media = fields["content-type"]?.lowercased().replacingOccurrences(of: " ", with: ""),
      ["application/json", "application/json;charset=utf-8"].contains(media),
      (fields["content-encoding"]?.lowercased() ?? "identity") == "identity"
    else { throw Refusal.media }
    length = count
  }

  private static func headerName(_ b: UInt8) -> Bool {
    (48...57).contains(b) || (65...90).contains(b) || (97...122).contains(b)
      || b == 45 || b == 95
  }

  private func providerAuth() throws -> (String, String)? {
    guard rule.login == .client, method == "POST" else { return nil }
    let names = tool == .codex ? ["authorization"] : ["authorization", "x-api-key"]
    let present = names.compactMap { name in headers[name].map { (name, $0) } }
    guard present.count == 1, let (name, value) = present.first else { throw Refusal.unauthorized }
    let raw: String
    if name == "authorization" {
      guard value.hasPrefix("Bearer ") else { throw Refusal.unauthorized }
      raw = String(value.dropFirst(7))
    } else {
      raw = value
    }
    guard !raw.isEmpty, !raw.contains(where: { $0.isWhitespace }),
      !["ixl_", "ixk_", "ixr_", "ixm_", "ixt_"].contains(where: raw.hasPrefix), !raw.contains(",")
    else { throw Refusal.unauthorized }
    return (name, value)
  }

  private static let passthrough: Set<String> = [
    "accept", "content-type", "user-agent", "openai-organization", "openai-project",
    "openai-beta", "openai-version", "anthropic-version", "anthropic-beta", "x-app",
    "x-client-request-id", "x-request-id", "originator", "session_id", "x-codex-turn-metadata",
    "x-codex-turn-state", "x-codex-window-id",
  ]

  /// Keep the original JSON bytes, including duplicate-free escaped names,
  /// significant ordering, extensions and signed tool output.
  func prepare(body: Data, scope: ProxyScope) throws -> URLRequest {
    guard length == body.count, let url = URL(string: scope.origin + path) else {
      throw Refusal.malformed
    }
    if method == "POST" {
      guard let json = try? CheckedJSON.object(body) else { throw Refusal.malformed }
      guard json["model"] as? String == rule.model else { throw Refusal.forbidden }
    }
    var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData)
    request.httpMethod = method
    if length > 0 { request.httpBody = body }
    request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
    request.setValue(tool.rawValue, forHTTPHeaderField: "x-ixway-harness")
    for (name, value) in headers
    where Self.passthrough.contains(name)
      || name.hasPrefix("x-stainless-") || name.hasPrefix("x-claude-code-")
    {
      guard !value.contains("ixl_") else { throw Refusal.malformed }
      request.setValue(value, forHTTPHeaderField: name)
    }
    if let (name, value) = try providerAuth() {
      request.setValue(value, forHTTPHeaderField: name)
      if tool == .codex, let account = headers["chatgpt-account-id"], !account.contains("ixl_") {
        request.setValue(account, forHTTPHeaderField: "ChatGPT-Account-Id")
      }
    }
    return request
  }
}
