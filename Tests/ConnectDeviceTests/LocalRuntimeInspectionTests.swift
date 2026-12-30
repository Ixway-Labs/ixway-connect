import Foundation
import Testing

@testable import ConnectDeviceControl
@testable import ConnectPreview

@MainActor struct LocalRuntimeInspectionTests {
  // The actual parser reads these in-memory replies. No listener or runtime.
  private func sample(version: String = "1.2.3", empty: Bool = false) async throws -> OllamaPreview
  {
    try await OllamaPreview.inspect { query in
      let a = String(repeating: "a", count: 64)
      let b = String(repeating: "b", count: 64)
      if query == .version { return Data(#"{"version":"\#(version)"}"#.utf8) }
      if empty { return Data(#"{"models":[]}"#.utf8) }
      let reply =
        query == .tags
        ? """
        {"models":[{"name":"sensitive","digest":"\(a)","size":101},
                   {"path":"/private/item","digest":"\(b)","size":9007199254740991}]}
        """
        : """
        {"models":[{"digest":"\(a)","size":102}]}
        """
      return Data(reply.utf8)
    }
  }

  private func waitFor(_ condition: () -> Bool) async throws {
    let end = ContinuousClock.now + .seconds(3)
    while !condition() && ContinuousClock.now < end {
      try await Task.sleep(for: .milliseconds(10))
    }
    try #require(condition())
  }

  @Test func requiresOneExplicitCheckAndKeepsOnlyLocalSummaries() async throws {
    let snapshot = try await sample()
    var reads = 0
    let inspection = LocalRuntimeInspection(read: {
      reads += 1
      return snapshot
    })
    inspection.clear()
    await Task.yield()
    #expect(reads == 0)
    #expect(inspection.state == .idle)
    inspection.inspect()
    inspection.inspect()
    #expect(inspection.state == .reading)
    try await waitFor { inspection.state != .reading }
    guard case .reported(let value) = inspection.state else {
      Issue.record("No result for a valid local reply")
      return
    }
    #expect(value.version == "1.2.3")
    #expect(value.stored.count == 2)
    #expect(value.stored.sizes == 101...9_007_199_254_740_991)
    #expect(value.resident.count == 1)
    #expect(value.resident.sizes == 102...102)
    #expect(value.observedAt == Date(timeIntervalSince1970: Double(snapshot.observedAtMS) / 1_000))
    #expect(value.expiresAt == value.observedAt + 15)
    let display = String(describing: value)
    #expect(!display.contains("sensitive"))
    #expect(!display.contains("/private/item"))
    #expect(!display.contains(String(repeating: "a", count: 64)))
    inspection.inspect()
    inspection.clear()
    await Task.yield()
    #expect(reads == 1)
    #expect(inspection.state == .idle)
  }

  @Test func emptyIsDistinctFromUnreadableOrUnsupported() async throws {
    let empty = try await sample(empty: true)
    let summary = LocalRuntimeInspection.Summary(empty)
    #expect(summary.stored.count == 0)
    #expect(summary.stored.sizes == nil)
    #expect(summary.resident.count == 0)
    #expect(summary.resident.sizes == nil)
    for problem in [
      OllamaPreview.Failure.malformed, .unsupported, .unavailable, .tooLarge, .stale,
    ] {
      let inspection = LocalRuntimeInspection(read: { throw problem })
      inspection.inspect()
      try await waitFor { inspection.state == .failed(problem) }
      inspection.clear()
      #expect(inspection.state == .idle)
    }
    let unexpected = LocalRuntimeInspection(read: {
      throw NSError(domain: "private metadata", code: 1)
    })
    unexpected.inspect()
    try await waitFor { unexpected.state == .failed(.unavailable) }
  }

  @Test func cancelledBeforeDispatchDoesNotRead() async {
    var reads = 0
    let inspection = LocalRuntimeInspection(read: {
      reads += 1
      throw OllamaPreview.Failure.unavailable
    })
    inspection.inspect()
    inspection.clear()
    await Task.yield()
    #expect(inspection.state == .idle)
    #expect(reads == 0)
  }

  @Test func lateCancelledReplyCannotReplaceANewerCheck() async throws {
    let old = try await sample()
    let current = try await sample(version: "2.3.4", empty: true)
    var hold: CheckedContinuation<Void, Never>?
    var resumed = false
    var reads = 0
    let inspection = LocalRuntimeInspection(read: {
      reads += 1
      guard reads == 1 else { return current }
      await withCheckedContinuation { hold = $0 }
      resumed = true
      return old
    })
    inspection.inspect()
    try await waitFor { hold != nil }
    defer { hold?.resume() }
    inspection.clear()
    inspection.inspect()
    let fresh = LocalRuntimeInspection.State.reported(.init(current))
    try await waitFor { inspection.state == fresh }
    hold?.resume()
    hold = nil
    try await waitFor { resumed }
    #expect(inspection.state == fresh)
    #expect(reads == 2)
    inspection.clear()
  }

  @Test func staleResultsDisappearWithoutAnotherQuery() async throws {
    let sample = try await sample()
    let summary = LocalRuntimeInspection.Summary(sample)
    var date = summary.observedAt + 1
    var reads = 0
    let inspection = LocalRuntimeInspection(
      read: {
        reads += 1
        return sample
      },
      now: { date })
    inspection.inspect()
    try await waitFor { inspection.state == .reported(summary) }
    date = summary.expiresAt + 1
    try await waitFor { inspection.state == .failed(.stale) }
    #expect(reads == 1)
    date = summary.observedAt - 1
    inspection.inspect()
    #expect(inspection.state == .reading)
    try await waitFor { inspection.state == .failed(.stale) }
    #expect(reads == 2)
    inspection.clear()
  }
}
