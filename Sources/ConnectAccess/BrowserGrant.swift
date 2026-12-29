import ConnectProxy
import ConnectServiceCore
import ConnectWire
import CryptoKit
import Foundation
import Security

protocol Issuer: Sendable {
  var origin: String { get }
  func fetch(_ path: String, body: Data?) async throws -> (Int, Data)
}

extension Gateway: Issuer {}

private func urlSafe(_ bytes: Data) -> String {
  bytes.base64EncodedString().replacingOccurrences(of: "=", with: "")
    .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
}

func safeRandom(_ text: String) -> Bool {
  guard text.utf8.count == 43,
    let data = Data(
      base64Encoded: text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(
        of: "_", with: "/") + "=")
  else { return false }
  return data.count == 32 && urlSafe(data) == text
}

private func random() throws -> String {
  var bytes = [UInt8](repeating: 0, count: 32)
  guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
    throw ConnectionIssue.keychain
  }
  return urlSafe(Data(bytes))
}

struct BrowserGrant: Sendable, CustomReflectable {
  static let clientID = "ixway-connect"
  static let token = "/v1/ixway/connect/token"
  static let revoke = "/v1/ixway/connect/revoke"
  private static let authorize = "/me/connect/authorize"
  let origin: String
  let state: String
  private let verifier: String
  let expires: ContinuousClock.Instant
  var customMirror: Mirror { Mirror(self, children: []) }

  init(origin: String) throws {
    guard (try? Gateway(origin: origin)) != nil else { throw ConnectionIssue.origin }
    self.origin = origin
    self.state = try random()
    self.verifier = try random()
    self.expires = .now + .seconds(300)
  }

  static func discover(_ api: any Issuer) async throws {
    let (status, data) = try await api.fetch("/.well-known/ixway-connect", body: nil)
    guard status == 200, let info = try? CheckedJSON.object(data), info.count == 7,
      let version = info["version"] as? NSNumber,
      CFGetTypeID(version) != CFBooleanGetTypeID(), version.stringValue == "1",
      info["issuer"] as? String == api.origin, info["client_id"] as? String == clientID,
      info["authorization_endpoint"] as? String == api.origin + authorize,
      info["token_endpoint"] as? String == api.origin + token,
      info["revocation_endpoint"] as? String == api.origin + revoke,
      info["code_challenge_methods_supported"] as? [String] == ["S256"]
    else { throw ConnectionIssue.unavailable }
  }

  private func redirect(_ port: UInt16) -> String { "http://127.0.0.1:\(port)/callback" }

  func authorizationURL(port: UInt16) throws -> URL {
    guard port >= 1024, var parts = URLComponents(string: origin + Self.authorize)
    else { throw ConnectionIssue.listener }
    parts.queryItems = [
      URLQueryItem(name: "issuer", value: origin),
      URLQueryItem(name: "client_id", value: Self.clientID),
      URLQueryItem(name: "redirect_uri", value: redirect(port)),
      URLQueryItem(name: "response_type", value: "code"),
      URLQueryItem(name: "state", value: state),
      URLQueryItem(name: "code_challenge_method", value: "S256"),
      URLQueryItem(
        name: "code_challenge", value: urlSafe(Data(SHA256.hash(data: Data(verifier.utf8))))),
    ]
    guard let url = parts.url else { throw ConnectionIssue.origin }
    return url
  }

  enum Result: Equatable, Sendable {
    case success(String)
    case denied
  }

  func callback(_ bytes: Data, port: UInt16, now: ContinuousClock.Instant = .now) -> Result? {
    guard now < expires, bytes.count <= 8192, port >= 1024,
      bytes.allSatisfy({ (32...126).contains($0) || $0 == 13 || $0 == 10 }),
      let head = String(data: bytes, encoding: .ascii), head.hasSuffix("\r\n\r\n")
    else { return nil }
    let lines = String(decoding: bytes.dropLast(4), as: UTF8.self).components(separatedBy: "\r\n")
    let request = lines[0].components(separatedBy: " ")
    guard request.count == 3, request[0] == "GET", request[2] == "HTTP/1.1",
      request[1].hasPrefix("/callback?"), !request[1].contains("#"),
      let parts = URLComponents(string: request[1]), let pairs = parts.queryItems, pairs.count == 3
    else { return nil }
    var query: [String: String] = [:]
    for pair in pairs {
      guard let value = pair.value, query.updateValue(value, forKey: pair.name) == nil else {
        return nil
      }
    }
    var headers: [String: String] = [:]
    for row in lines.dropFirst() {
      let header = row.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
      guard header.count == 2, !header[0].isEmpty,
        header[0].allSatisfy({ $0.isLetter || $0.isNumber || $0 == "-" }),
        headers.updateValue(
          header[1].trimmingCharacters(in: .whitespaces), forKey: header[0].lowercased()) == nil
      else { return nil }
    }
    guard headers["host"] == "127.0.0.1:\(port)", headers["origin"] == nil,
      headers["transfer-encoding"] == nil, headers["content-length"] == nil,
      headers["authorization"] == nil, query["iss"] == origin, query["state"] == state
    else { return nil }
    if query["error"] == "access_denied" { return .denied }
    guard let code = query["code"], safeRandom(code) else { return nil }
    return .success(code)
  }

  func exchange(_ code: String, port: UInt16, api: any Issuer) async throws -> Grant {
    guard expires > .now, safeRandom(code), api.origin == origin else {
      throw ConnectionIssue.expired
    }
    return try await Grant.issue(
      api,
      fields: [
        "grant_type": "authorization_code", "code": code, "code_verifier": verifier,
        "state": state, "redirect_uri": redirect(port),
      ])
  }
}
