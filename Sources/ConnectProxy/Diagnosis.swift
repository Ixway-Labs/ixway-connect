import ConnectWire
import Foundation

/// Check authenticated, model-scoped discovery through the active listener.
/// This never generates text or exercises a provider login.
extension LoopbackProxy {
  package func check(_ tool: ProxyTool) async throws {
    guard let port, let rule = identity.scope.tools[tool],
      let url = URL(string: "http://127.0.0.1:\(port)/v1/models")
    else { throw ProxyError.stopped }
    let client = URLSession(
      configuration: Gateway.configuration(), delegate: NoRedirect(), delegateQueue: nil)
    defer { client.invalidateAndCancel() }
    var request = URLRequest(url: url)
    request.setValue(identity.token(tool), forHTTPHeaderField: "x-ixway-key")
    request.setValue(tool.rawValue, forHTTPHeaderField: "x-ixway-harness")
    let (bytes, response) = try await client.bytes(for: request)
    guard self.port == port, let answer = response as? HTTPURLResponse, answer.url == url else {
      throw ProxyError.offline
    }
    if answer.statusCode == 401 { throw ProxyError.signedOut }
    guard answer.statusCode == 200, answer.mimeType == "application/json" else {
      throw ProxyError.offline
    }
    var data = Data()
    for try await byte in bytes {
      guard data.count < 131072 else { throw ProxyError.invalidScope }
      data.append(byte)
    }
    guard let obj = try? CheckedJSON.object(data), let rows = obj["data"] as? [[String: Any]],
      rows.count == 1, rows[0]["id"] as? String == rule.model,
      let profile = obj["ixway_client"] as? [String: Any],
      profile["connect"] as? [String: String] == [
        "tool": tool.rawValue, "login": rule.login.rawValue, "model": rule.model,
      ]
    else { throw ProxyError.invalidScope }
  }
}

private final class NoRedirect: NSObject, URLSessionTaskDelegate {
  func urlSession(
    _ session: URLSession, task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse,
    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void
  ) {
    completionHandler(nil)
  }
}
