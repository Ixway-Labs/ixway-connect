import Foundation
import Testing

@testable import ConnectPreview

struct OllamaTests {
  static let digest = String(repeating: "a", count: 64)
  static let version = Data(#"{"version":"1.2.3"}"#.utf8)

  static func models(_ size: String, extra: String = "") -> Data {
    Data(
      """
      {"models":[{"name":"private-model","digest":"\(digest)","size":\(size)\(extra)}]}
      """.utf8)
  }

  @Test func catalogAndResidencyAreDifferentLocalObservations() async throws {
    let snapshot = try await OllamaPreview.inspect {
      switch $0 {
      case .version: return Self.version
      case .tags: return Self.models("1", extra: #","path":"/test/private""#)
      case .ps: return Self.models("2")
      }
    }
    #expect(snapshot.version == "1.2.3")
    #expect(snapshot.stored.map(\.digest) == [Self.digest])
    #expect(snapshot.stored.map(\.sizeBytes) == [1])
    #expect(snapshot.resident.map(\.sizeBytes) == [2])
    #expect(!String(describing: snapshot).contains("private"))
    #expect(!snapshot.isFresh(at: Date() + 16))
  }

  @Test func rejectInvalidRepliesAndReportedRemoteModels() async {
    for bad in ["true", "null", "-1", "0", "1.0", "1e2", "9007199254740992", #""1GB""#] {
      await #expect(throws: OllamaPreview.Failure.malformed) {
        try await OllamaPreview.inspect { $0 == .version ? Self.version : Self.models(bad) }
      }
    }
    for bad in [Data(), Data(#"{"version":"1.2.3/environment"}"#.utf8), Data("[]".utf8)] {
      await #expect(throws: OllamaPreview.Failure.malformed) {
        try await OllamaPreview.inspect { _ in bad }
      }
    }
    await #expect(throws: OllamaPreview.Failure.unsupported) {
      try await OllamaPreview.inspect {
        $0 == .version
          ? Self.version : Self.models("1", extra: #","remote_host":"example.invalid""#)
      }
    }
  }

  @Test func boundedLengthTimeoutAndPermissionFailuresStayUnknown() async {
    await #expect(throws: OllamaPreview.Failure.tooLarge) {
      try await OllamaPreview.inspect { _ in Data(repeating: 0, count: 65_537) }
    }
    await #expect(throws: OllamaPreview.Failure.stale) {
      try await OllamaPreview.inspect(sampled: .now - .seconds(3)) { _ in Self.version }
    }
    for error in [URLError(.timedOut), URLError(.noPermissionsToReadFile)] {
      await #expect(throws: OllamaPreview.Failure.unavailable) {
        try await OllamaPreview.inspect { _ in throw error }
      }
    }
  }

  @Test func transportReadsOnlyBoundedLocalMetadata() async throws {
    let configuration = URLSessionConfiguration.ephemeral
    configuration.protocolClasses = [Stub.self]
    let session = URLSession(configuration: configuration)
    defer { session.invalidateAndCancel() }
    let bytes = try await OllamaPreview.fetch(.version, session: session)
    #expect(bytes == Self.version)
    await #expect(throws: OllamaPreview.Failure.tooLarge) {
      try await OllamaPreview.fetch(.tags, session: session)
    }
    await #expect(throws: OllamaPreview.Failure.unavailable) {
      try await OllamaPreview.fetch(.ps, session: session)
    }
  }

  // The transport tests consume only in-memory replies, with no network listener.
  private final class Stub: URLProtocol, @unchecked Sendable {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}
    override func startLoading() {
      guard let url = request.url,
        url.scheme == "http", url.host == "127.0.0.1", url.port == 11434,
        request.httpMethod == "GET", request.httpBody == nil,
        request.value(forHTTPHeaderField: "Authorization") == nil,
        request.value(forHTTPHeaderField: "Cookie") == nil,
        request.value(forHTTPHeaderField: "Accept-Encoding") == "identity",
        request.timeoutInterval <= 1,
        ["/api/version", "/api/tags", "/api/ps"].contains(url.path),
        let response = HTTPURLResponse(
          url: url, statusCode: url.path == "/api/ps" ? 503 : 200, httpVersion: "HTTP/1.1",
          headerFields: ["Content-Type": "application/json"])
      else {
        client?.urlProtocol(self, didFailWithError: URLError(.badURL))
        return
      }
      client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
      client?.urlProtocol(
        self,
        didLoad: url.path == "/api/tags"
          ? Data(repeating: 0, count: 65_537) : OllamaTests.version)
      client?.urlProtocolDidFinishLoading(self)
    }
  }
}
