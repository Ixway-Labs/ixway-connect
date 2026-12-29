import CFNetwork
import Foundation
import Security

package enum GatewayError: Error { case invalidOrigin, invalidResponse, unavailable }

/// Only absolute service paths can be appended to an approved HTTPS origin.
/// The optional trust anchor applies to this connection alone.
package struct Gateway: Sendable {
  package let origin: String
  private let anchor: Data?

  package init(origin: String, trustAnchor: Data? = nil) throws {
    guard let parts = URLComponents(string: origin), parts.scheme == "https",
      let host = parts.host, host == host.lowercased(), !host.isEmpty, host.utf8.count <= 253,
      host.split(separator: ".", omittingEmptySubsequences: false).allSatisfy({ label in
        (1...63).contains(label.utf8.count) && label.first != "-" && label.last != "-"
          && label.utf8.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }
      }),
      (1...65535).contains(parts.port ?? 443), parts.port != 443,
      origin == "https://" + host + (parts.port.map { ":\($0)" } ?? ""),
      parts.url?.absoluteString == origin
    else { throw GatewayError.invalidOrigin }
    if let trustAnchor {
      guard trustAnchor.count <= 16384,
        SecCertificateCreateWithData(nil, trustAnchor as CFData) != nil
      else { throw GatewayError.invalidOrigin }
    }
    self.origin = origin
    self.anchor = trustAnchor
  }

  package func fetch(_ path: String, body: Data? = nil) async throws -> (Int, Data) {
    guard path.hasPrefix("/"), !path.hasPrefix("//"), !path.contains(".."),
      path.utf8.allSatisfy({
        (97...122).contains($0) || (48...57).contains($0) || [45, 46, 47].contains($0)
      }),
      let url = URL(string: origin + path), url.absoluteString == origin + path
    else { throw GatewayError.invalidOrigin }
    let config = Self.configuration()
    let trust = Trust(anchor: anchor)
    let api = URLSession(configuration: config, delegate: trust, delegateQueue: nil)
    defer { api.invalidateAndCancel() }
    var request = URLRequest(url: url)
    request.setValue("application/json", forHTTPHeaderField: "Accept")
    request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
    if let body {
      request.httpMethod = "POST"
      request.setValue("application/json", forHTTPHeaderField: "Content-Type")
      request.httpBody = body
    }

    do {
      let (stream, response) = try await api.bytes(for: request)
      guard let http = response as? HTTPURLResponse,
        http.url == url, !(300..<400).contains(http.statusCode),
        http.expectedContentLength <= 16384,
        (http.value(forHTTPHeaderField: "Content-Encoding")?.lowercased() ?? "identity")
          == "identity",
        http.statusCode != 200 || http.mimeType == "application/json"
      else { throw GatewayError.invalidResponse }
      var bytes = Data()
      for try await byte in stream {
        guard bytes.count < 16384 else { throw GatewayError.invalidResponse }
        bytes.append(byte)
      }
      guard http.expectedContentLength < 0 || bytes.count == http.expectedContentLength else {
        throw GatewayError.invalidResponse
      }
      return (http.statusCode, bytes)
    } catch let e as GatewayError { throw e } catch { throw GatewayError.unavailable }
  }

  package static func configuration() -> URLSessionConfiguration {
    let config = URLSessionConfiguration.ephemeral
    config.httpCookieStorage = nil
    config.httpShouldSetCookies = false
    config.urlCache = nil
    config.urlCredentialStorage = nil
    config.waitsForConnectivity = false
    config.timeoutIntervalForRequest = 6
    config.timeoutIntervalForResource = 12
    config.connectionProxyDictionary = [
      kCFNetworkProxiesHTTPEnable as String: false, kCFNetworkProxiesHTTPSEnable as String: false,
      kCFNetworkProxiesSOCKSEnable as String: false,
      kCFNetworkProxiesProxyAutoConfigEnable as String: false,
      kCFNetworkProxiesProxyAutoDiscoveryEnable as String: false,
    ]
    return config
  }
}

private final class Trust: NSObject, URLSessionTaskDelegate {
  let anchor: Data?

  init(anchor: Data?) { self.anchor = anchor }

  func urlSession(
    _ session: URLSession, task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
    completionHandler: @escaping @Sendable (URLRequest?) -> Void
  ) { completionHandler(nil) }

  func urlSession(
    _ session: URLSession, task: URLSessionTask,
    didReceive challenge: URLAuthenticationChallenge,
    completionHandler:
      @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
  ) {
    Gateway.evaluate(challenge, anchor: anchor, completionHandler: completionHandler)
  }
}

extension Gateway {
  package static func evaluate(
    _ challenge: URLAuthenticationChallenge, anchor: Data?,
    completionHandler:
      @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
  ) {
    let space = challenge.protectionSpace
    guard challenge.previousFailureCount == 0,
      space.authenticationMethod == NSURLAuthenticationMethodServerTrust,
      let trust = space.serverTrust
    else { return completionHandler(.cancelAuthenticationChallenge, nil) }
    guard let anchor else { return completionHandler(.performDefaultHandling, nil) }
    guard let root = SecCertificateCreateWithData(nil, anchor as CFData),
      SecTrustSetAnchorCertificates(trust, [root] as CFArray) == errSecSuccess,
      SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess,
      SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess,
      SecTrustEvaluateWithError(trust, nil)
    else { return completionHandler(.cancelAuthenticationChallenge, nil) }
    completionHandler(.useCredential, URLCredential(trust: trust))
  }
}
