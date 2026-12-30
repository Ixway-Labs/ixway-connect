import ConnectPreview
import Foundation
import Observation

/// A local display of unverified metadata. Neither the pairing flow nor the
/// resource report consumes this result.
@MainActor @Observable package final class LocalRuntimeInspection {
  package struct Summary: Equatable, Sendable {
    package struct Models: Equatable, Sendable {
      package let count: Int
      package let sizes: ClosedRange<Int64>?

      init(_ artifacts: [OllamaPreview.Artifact]) {
        count = artifacts.count
        // Blobs can be shared, and a resident model can also be stored.
        // Report the range of individual claims without adding them.
        let bytes = artifacts.map(\.sizeBytes)
        if let smallest = bytes.min(), let largest = bytes.max() {
          sizes = smallest...largest
        } else {
          sizes = nil
        }
      }
    }

    package let version: String
    package let stored: Models
    package let resident: Models
    package let observedAt: Date
    package let expiresAt: Date

    init(_ snapshot: OllamaPreview) {
      version = snapshot.version
      stored = Models(snapshot.stored)
      resident = Models(snapshot.resident)
      observedAt = Date(timeIntervalSince1970: Double(snapshot.observedAtMS) / 1_000)
      expiresAt = observedAt.addingTimeInterval(Double(snapshot.validForMS) / 1_000)
    }
  }

  package enum State: Equatable {
    case idle
    case reading
    case reported(Summary)
    case failed(OllamaPreview.Failure)
  }

  package private(set) var state: State = .idle
  @ObservationIgnored private var task: Task<Void, Never>?
  private let read: @MainActor () async throws -> OllamaPreview
  private let now: @MainActor () -> Date

  package convenience init() {
    self.init(read: { try await OllamaPreview.inspect() })
  }

  init(
    read: @MainActor @escaping () async throws -> OllamaPreview,
    now: @MainActor @escaping () -> Date = { Date() }
  ) {
    self.read = read
    self.now = now
  }

  /// Only the Inspect button calls this. A second gesture cannot overlap the
  /// active check. A cancelled read cannot publish over a newer one.
  package func inspect() {
    guard task == nil else { return }
    state = .reading
    task = Task { @MainActor [weak self, read, now] in
      guard !Task.isCancelled else { return }
      do {
        let snapshot = try await read()
        guard !Task.isCancelled else { return }
        guard snapshot.isFresh(at: now()) else { throw OllamaPreview.Failure.stale }
        self?.state = .reported(Summary(snapshot))
        // Only recheck local clocks. Never refresh the runtime automatically.
        while snapshot.isFresh(at: now()) {
          try await Task.sleep(for: .milliseconds(200))
        }
        throw OllamaPreview.Failure.stale
      } catch {
        guard !Task.isCancelled else { return }
        self?.state = .failed(error as? OllamaPreview.Failure ?? .unavailable)
        self?.task = nil
      }
    }
  }

  package func clear() {
    task?.cancel()
    task = nil
    state = .idle
  }
}
