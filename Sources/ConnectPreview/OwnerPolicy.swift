import Foundation

let largestWireInteger: Int64 = 9_007_199_254_740_991

public enum PreviewError: Error, Equatable {
  case invalidLimit
  case invalidSchedule
  case unsupportedAction
  case invalidClock
}

/// ISO weekday 1 is Monday. The end is exclusive. Split overnight windows at midnight UTC.
public struct UTCWindow: Encodable, Equatable, Sendable {
  public let weekday: Int
  public let startMinuteUTC: Int
  public let endMinuteUTC: Int

  enum CodingKeys: String, CodingKey {
    case weekday
    case startMinuteUTC = "start_minute_utc"
    case endMinuteUTC = "end_minute_utc"
  }

  public init(weekday: Int, startMinuteUTC: Int, endMinuteUTC: Int) throws {
    guard (1...7).contains(weekday), startMinuteUTC >= 0,
      startMinuteUTC < endMinuteUTC, endMinuteUTC <= 1_440
    else { throw PreviewError.invalidSchedule }
    self.weekday = weekday
    self.startMinuteUTC = startMinuteUTC
    self.endMinuteUTC = endMinuteUTC
  }
}

/// Local owner choices for a read-only attachment. The memory and storage limits
/// are advisory for an existing engine. Connect cannot constrain its other users.
public struct OwnerPolicy: Equatable, Sendable {
  public enum Schedule: Equatable, Sendable {
    case paused
    case always
    case scheduled([UTCWindow])

    func remainingMS(at ms: Int64) -> Int64 {
      switch self {
      case .paused: return 0
      case .always: return .max
      case .scheduled(let windows):
        // 1970-01-01 was Thursday. Avoid local time and daylight-saving changes.
        let weekday = Int((ms / 86_400_000 + 3) % 7) + 1
        let inDay = ms % 86_400_000
        for window in windows where window.weekday == weekday {
          let start = Int64(window.startMinuteUTC) * 60_000
          let end = Int64(window.endMinuteUTC) * 60_000
          if (start..<end).contains(inDay) { return end - inDay }
        }
        return 0
      }
    }
  }

  /// The maximum engine budget after the owner's reserve has been set aside.
  public let memoryLimitBytes: Int64
  public let reserveMemoryBytes: Int64
  public let storageLimitBytes: Int64
  public let minimumFreeStorageBytes: Int64
  public let schedule: Schedule
  public let allowWorkWhenIdle: Bool

  public init(
    memoryLimitBytes: Int64, reserveMemoryBytes: Int64, storageLimitBytes: Int64,
    minimumFreeStorageBytes: Int64, schedule: Schedule = .paused,
    allowWorkWhenIdle: Bool = false, downloadLimitBytes: Int64 = 0,
    allowWorkDuringActiveUse: Bool = false
  ) throws {
    guard
      [memoryLimitBytes, reserveMemoryBytes, storageLimitBytes, minimumFreeStorageBytes]
        .allSatisfy({ (1...largestWireInteger).contains($0) }),
      memoryLimitBytes <= largestWireInteger - reserveMemoryBytes
    else { throw PreviewError.invalidLimit }
    guard downloadLimitBytes == 0, !allowWorkDuringActiveUse else {
      throw PreviewError.unsupportedAction
    }
    if case .scheduled(let windows) = schedule {
      guard (1...32).contains(windows.count) else { throw PreviewError.invalidSchedule }
      for (index, window) in windows.enumerated() {
        for other in windows.prefix(index) where window.weekday == other.weekday {
          guard
            window.endMinuteUTC <= other.startMinuteUTC
              || other.endMinuteUTC <= window.startMinuteUTC
          else { throw PreviewError.invalidSchedule }
        }
      }
    }
    self.memoryLimitBytes = memoryLimitBytes
    self.reserveMemoryBytes = reserveMemoryBytes
    self.storageLimitBytes = storageLimitBytes
    self.minimumFreeStorageBytes = minimumFreeStorageBytes
    self.schedule = schedule
    self.allowWorkWhenIdle = allowWorkWhenIdle
  }
}

/// Closed v1 fields. Enrollment, runtime identity, generation and approval belong
/// to the paired report. No idle rules or resume grants are encoded in v1.
public struct PolicyPreview: Encodable, Sendable {
  public let policy: OwnerPolicy

  public init(policy: OwnerPolicy) { self.policy = policy }

  private enum Key: String, CodingKey {
    case schema = "schema_version"
    case resources, availability, mode, windows
    case ownership = "runtime_ownership"
    case provisioning = "allow_provisioning"
    case id = "resource_id"
    case slots = "max_parallel"
    case memory = "memory_limit_bytes"
    case reserve = "reserve_memory_bytes"
    case storage = "storage_limit_bytes"
  }

  public func encode(to encoder: Encoder) throws {
    var root = encoder.container(keyedBy: Key.self)
    try root.encode(1, forKey: .schema)
    try root.encode("attached", forKey: .ownership)
    try root.encode(false, forKey: .provisioning)
    var resources = root.nestedUnkeyedContainer(forKey: .resources)
    var resource = resources.nestedContainer(keyedBy: Key.self)
    try resource.encode(InventoryResource.id, forKey: .id)
    try resource.encode(1, forKey: .slots)
    try resource.encode(policy.memoryLimitBytes, forKey: .memory)
    try resource.encode(policy.reserveMemoryBytes, forKey: .reserve)
    try resource.encode(policy.storageLimitBytes, forKey: .storage)
    var availability = root.nestedContainer(keyedBy: Key.self, forKey: .availability)
    let mode: String
    var windows: [UTCWindow] = []
    switch policy.allowWorkWhenIdle ? policy.schedule : .paused {
    case .paused: mode = "paused"
    case .always: mode = "always"
    case .scheduled(let values):
      mode = "scheduled"
      windows = values
    }
    try availability.encode(mode, forKey: .mode)
    try availability.encode(windows, forKey: .windows)
  }
}
