import CFNetwork
import Foundation

/// Optional local inspection, separate from MacPreview.inspect(). Catalog entries
/// are the runtime's claims. They do not establish artifact custody, actual disk
/// space, model locality, queue depth or exclusive use. Never sent in inventory.
public struct OllamaPreview: Sendable {
  public struct Artifact: Equatable, Sendable {
    public let digest: String
    public let sizeBytes: Int64
  }

  public enum Failure: Error, Equatable {
    case unavailable, malformed, tooLarge, stale, unsupported
  }

  public let version: String
  public let stored: [Artifact]
  public let resident: [Artifact]
  public let observedAtMS: Int64
  public let validForMS: Int64 = 15_000
  private let sampled: ContinuousClock.Instant

  public func isFresh(at date: Date = Date(), clock: ContinuousClock.Instant = .now) -> Bool {
    SampleLifetime(wallMS: observedAtMS, clock: sampled)
      .fresh(at: date, now: clock, validForMS: validForMS)
  }

  /// Call only when the owner requests inspection of this particular service.
  /// No endpoint selection, inference, downloads, discovery or runtime mutation.
  public static func inspect() async throws -> Self {
    let configuration = URLSessionConfiguration.ephemeral
    configuration.httpCookieStorage = nil
    configuration.urlCache = nil
    configuration.urlCredentialStorage = nil
    configuration.httpShouldSetCookies = false
    configuration.waitsForConnectivity = false
    configuration.timeoutIntervalForRequest = 1
    configuration.timeoutIntervalForResource = 1
    configuration.connectionProxyDictionary = [
      kCFNetworkProxiesHTTPEnable as String: false,
      kCFNetworkProxiesSOCKSEnable as String: false,
      kCFNetworkProxiesProxyAutoConfigEnable as String: false,
      kCFNetworkProxiesProxyAutoDiscoveryEnable as String: false,
    ]
    let session = URLSession(
      configuration: configuration, delegate: DirectOnly(), delegateQueue: nil)
    defer { session.invalidateAndCancel() }
    return try await inspect { try await fetch($0, session: session) }
  }

  enum Query: String, CaseIterable { case version, tags, ps }
  private static let byteLimit = 65_536

  static func fetch(_ query: Query, session: URLSession) async throws -> Data {
    guard let url = URL(string: "http://127.0.0.1:11434/api/" + query.rawValue) else {
      throw Failure.unavailable
    }
    var request = URLRequest(
      url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 1)
    request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
    request.setValue("application/json", forHTTPHeaderField: "Accept")
    let (bytes, response) = try await session.bytes(for: request)
    guard let http = response as? HTTPURLResponse, http.url == url, http.statusCode == 200,
      http.mimeType == "application/json",
      (http.value(forHTTPHeaderField: "Content-Encoding") ?? "identity") == "identity"
    else { throw Failure.unavailable }
    guard response.expectedContentLength <= byteLimit else { throw Failure.tooLarge }
    var data = Data()
    for try await byte in bytes {
      guard data.count < byteLimit else { throw Failure.tooLarge }
      data.append(byte)
    }
    return data
  }

  static func inspect(
    sampled: ContinuousClock.Instant = .now,
    get: @Sendable (Query) async throws -> Data
  ) async throws -> Self {
    guard let ms = MacReading.milliseconds(Date()) else { throw Failure.stale }
    func document(_ query: Query) async throws -> [String: Any] {
      guard ContinuousClock.now - sampled < .seconds(3) else { throw Failure.stale }
      let data: Data
      do {
        try Task.checkCancellation()
        data = try await get(query)
      } catch let failure as Failure { throw failure } catch { throw Failure.unavailable }
      guard ContinuousClock.now - sampled < .seconds(3) else { throw Failure.stale }
      guard data.count <= byteLimit else { throw Failure.tooLarge }
      guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
      else { throw Failure.malformed }
      return object
    }

    guard let version = try await document(.version)["version"] as? String,
      version.utf8.count <= 32,
      version.wholeMatch(of: /[0-9]+\.[0-9]+\.[0-9]+/) != nil
    else { throw Failure.malformed }
    let stored = try await artifacts(document(.tags))
    let resident = try await artifacts(document(.ps))
    return Self(
      version: version, stored: stored, resident: resident, observedAtMS: ms, sampled: sampled)
  }

  private static func artifacts(_ object: [String: Any]) throws -> [Artifact] {
    guard let models = object["models"] as? [[String: Any]] else { throw Failure.malformed }
    guard models.count <= 64 else { throw Failure.tooLarge }
    var entries: [Artifact] = []
    for model in models {
      guard model["remote_host"] == nil, model["remote_model"] == nil,
        !(model["name"] as? String ?? "").hasSuffix(":cloud")
      else { throw Failure.unsupported }
      guard let digest = model["digest"] as? String, digest.utf8.count == 64,
        digest.wholeMatch(of: /[0-9a-f]{64}/) != nil,
        let size = model["size"] as? NSNumber,
        CFGetTypeID(size) == CFNumberGetTypeID(), !CFNumberIsFloatType(size),
        (1...largestWireInteger).contains(size.int64Value),
        !entries.contains(where: { $0.digest == digest })
      else { throw Failure.malformed }
      entries.append(Artifact(digest: digest, sizeBytes: size.int64Value))
    }
    return entries
  }
}

private final class DirectOnly: NSObject, URLSessionTaskDelegate {
  func urlSession(
    _ session: URLSession, task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse,
    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void
  ) {
    completionHandler(nil)
  }

  func urlSession(
    _ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
    completionHandler:
      @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
  ) {
    completionHandler(.cancelAuthenticationChallenge, nil)
  }
}
