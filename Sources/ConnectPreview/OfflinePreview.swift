import Foundation

/// A missing value stays null even if the host has another way to estimate it.
public struct InventoryFact: Encodable, Equatable, Sendable {
  public let value: Int64?
  public var provenance: String { value == nil ? "unknown" : "detected" }

  init(_ raw: Int64?, minimum: Int64 = 0, maximum: Int64 = largestWireInteger) {
    value = raw.flatMap { $0 >= minimum && $0 <= maximum ? $0 : nil }
  }

  enum CodingKeys: CodingKey { case value, provenance }

  public func encode(to encoder: Encoder) throws {
    var fields = encoder.container(keyedBy: CodingKeys.self)
    try fields.encode(value, forKey: .value)
    try fields.encode(provenance, forKey: .provenance)
  }
}

public struct InventoryResource: Encodable, Sendable {
  public static let id = "mac-unified"
  public let resourceID = Self.id
  public let memoryBytes: InventoryFact
  public let availableMemoryBytes: InventoryFact
  public let storageBytes: InventoryFact
  public let freeStorageBytes: InventoryFact
  public let cpuCores: InventoryFact

  enum CodingKeys: String, CodingKey {
    case resourceID = "resource_id"
    case memoryBytes = "memory_bytes"
    case availableMemoryBytes = "available_memory_bytes"
    case cpuCores = "cpu_cores"
    case storageBytes = "storage_bytes"
    case freeStorageBytes = "free_storage_bytes"
  }

  init(_ reading: MacReading) {
    memoryBytes = InventoryFact(reading.memory, minimum: 1)
    storageBytes = InventoryFact(reading.storage, minimum: 1)
    availableMemoryBytes = InventoryFact(reading.freeMemory, maximum: memoryBytes.value ?? -1)
    freeStorageBytes = InventoryFact(reading.freeStorage, maximum: storageBytes.value ?? -1)
    cpuCores = InventoryFact(reading.cores, minimum: 1)
  }
}

/// Both the wall time used by the wire and the continuous clock must be fresh.
/// A backward clock or a long sleep invalidates the observation.
struct SampleLifetime: Sendable {
  let wallMS: Int64
  let clock: ContinuousClock.Instant

  func fresh(at date: Date, now: ContinuousClock.Instant, validForMS: Int64) -> Bool {
    guard let ms = MacReading.milliseconds(date) else { return false }
    return ms >= wallMS && ms - wallMS < validForMS
      && now >= clock && now - clock < .milliseconds(validForMS)
  }
}

/// Inventory fields only. No installation, boot identity, sequence or credentials.
public struct InventoryPreview: Encodable, Sendable {
  public let schemaVersion = 1
  public let platform: String
  public let observedAtMS: Int64
  public let validForMS: Int64 = 30_000
  public let resources: [InventoryResource]
  let sampled: ContinuousClock.Instant

  public func taken(after instant: ContinuousClock.Instant) -> Bool { sampled >= instant }

  public func isFresh(at date: Date = Date(), clock: ContinuousClock.Instant = .now) -> Bool {
    SampleLifetime(wallMS: observedAtMS, clock: sampled)
      .fresh(at: date, now: clock, validForMS: validForMS)
  }

  enum CodingKeys: String, CodingKey {
    case schemaVersion = "schema_version"
    case platform, resources
    case observedAtMS = "observed_at_ms"
    case validForMS = "valid_for_ms"
  }
}

public enum AvailabilityReason: String, Encodable, Sendable {
  case idle, paused, active, asleep, pressure, thermal, contention, blocked
  case onBattery = "on_battery"
  case outsideSchedule = "outside_schedule"
  case missingSignal = "missing_signal"
}

/// A local observation for negotiated v2. It conveys neither work authority nor
/// evidence of an empty queue. Always sample again before accepting a turn.
public struct AvailabilityVerdict: Encodable, Sendable {
  public let schemaVersion = 2
  public let observedAtMS: Int64
  public let validForMS: Int64
  public let reason: AvailabilityReason
  public let available: Bool
  public var expiresAtMS: Int64 { observedAtMS + validForMS }
  private let sampled: ContinuousClock.Instant

  enum CodingKeys: String, CodingKey {
    case schemaVersion = "schema_version"
    case reason, available
    case observedAtMS = "observed_at_ms"
    case validForMS = "valid_for_ms"
  }

  init(_ reason: AvailabilityReason, reading: MacReading, lifetime: Int64) {
    self.reason = reason
    available = reason == .idle
    observedAtMS = reading.observedAtMS
    validForMS = lifetime
    sampled = reading.sampled
  }

  public func isFresh(at date: Date = Date(), clock: ContinuousClock.Instant = .now) -> Bool {
    SampleLifetime(wallMS: observedAtMS, clock: sampled)
      .fresh(at: date, now: clock, validForMS: validForMS)
  }
}

/// Extra detail for the local owner. Never serialized with the disclosure.
/// The working set is Metal's advisory guidance on the same unified memory.
public struct LocalCapacity: Sendable {
  public static let probeVersion = 1
  public static let limitsAreAdvisory = true
  public static let memorySource = "ProcessInfo.physicalMemory"
  public static let availableMemorySource = "HOST_VM_INFO64 free pages × host page size"
  public static let acceleratorSource = "Metal recommended working set"
  public static let diskSource = "Local startup volume capacity and available bytes"
  public static let cpuSource = "ProcessInfo.processorCount"
  public let macOS: OperatingSystemVersion
  public let recommendedGPUBytes: Int64?
  public let postReserveCeilingBytes: Int64?
  public let usableNowBytes: Int64?
  public let policyFits: Bool?

  init(_ reading: MacReading, resource: InventoryResource?, policy: OwnerPolicy?) {
    macOS = reading.macOS
    recommendedGPUBytes =
      InventoryFact(reading.gpu, minimum: 1, maximum: resource?.memoryBytes.value ?? -1).value
    guard let resource, let policy, let installed = resource.memoryBytes.value,
      let storage = resource.storageBytes.value
    else {
      policyFits = nil
      postReserveCeilingBytes = nil
      usableNowBytes = nil
      return
    }
    let fits =
      installed >= policy.reserveMemoryBytes + policy.memoryLimitBytes
      && storage >= policy.storageLimitBytes
      && storage >= policy.minimumFreeStorageBytes
    policyFits = fits
    postReserveCeilingBytes = fits ? policy.memoryLimitBytes : nil
    if fits, let available = resource.availableMemoryBytes.value, let gpu = recommendedGPUBytes {
      // Reserve comes off the independent observation once, never off the ceiling.
      usableNowBytes = min(
        policy.memoryLimitBytes, max(0, available - policy.reserveMemoryBytes), gpu)
    } else {
      usableNowBytes = nil
    }
  }
}

/// Fields to show before pairing. The envelope itself is local and cannot be
/// submitted as a report. Pairing must add actual identity, approval and sequence.
public struct PreviewDisclosure: Encodable, Sendable {
  public let inventory: InventoryPreview
  public let resourcePolicy: PolicyPreview?
  public let availability: AvailabilityVerdict

  enum CodingKeys: String, CodingKey {
    case inventory, availability
    case resourcePolicy = "resource_policy"
  }

  public func json() throws -> Data {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    return try encoder.encode(self)
  }
}

public struct OfflinePreview: Sendable {
  public let disclosure: PreviewDisclosure
  public let local: LocalCapacity

  init(
    reading: MacReading, policy: OwnerPolicy?, consent: Bool, paused: Bool,
    personalContention: Bool?, now: Date, clock: ContinuousClock.Instant
  ) throws {
    guard let ms = MacReading.milliseconds(now),
      (0...(largestWireInteger - 30_000)).contains(reading.observedAtMS),
      ms >= reading.observedAtMS, clock >= reading.sampled
    else { throw PreviewError.invalidClock }
    let inventory = InventoryPreview(
      platform: reading.supported ? "apple_silicon" : "unknown",
      observedAtMS: reading.observedAtMS,
      resources: reading.supported ? [InventoryResource(reading)] : [], sampled: reading.sampled
    )
    let capacity = LocalCapacity(reading, resource: inventory.resources.first, policy: policy)
    local = capacity
    let remaining = policy?.schedule.remainingMS(at: reading.observedAtMS) ?? 0
    let lifetime = remaining > 0 ? min(15_000, remaining) : 15_000
    let timely = SampleLifetime(wallMS: reading.observedAtMS, clock: reading.sampled)
      .fresh(at: now, now: clock, validForMS: lifetime)

    func evaluate() -> AvailabilityReason {
      guard consent, !paused, let policy, policy.allowWorkWhenIdle, policy.schedule != .paused
      else { return .paused }
      guard remaining > 0 else { return .outsideSchedule }
      guard timely else { return .missingSignal }
      guard reading.supported else { return .blocked }
      if !reading.awake { return .asleep }
      if reading.onAC == false { return .onBattery }
      if reading.pressureNormal == false { return .pressure }
      if reading.thermalNominal == false { return .thermal }
      if personalContention == true { return .contention }
      if capacity.policyFits == false { return .blocked }
      guard reading.onAC == true, let idle = reading.idle,
        reading.pressureNormal == true, reading.thermalNominal == true,
        personalContention == false, let usable = capacity.usableNowBytes,
        let resource = inventory.resources.first, resource.cpuCores.value != nil,
        let free = resource.freeStorageBytes.value
      else { return .missingSignal }
      guard usable > 0, free >= policy.minimumFreeStorageBytes else { return .blocked }
      // A queued review may wait only when activity is the sole obstacle.
      return idle ? .idle : .active
    }

    disclosure = PreviewDisclosure(
      inventory: inventory,
      resourcePolicy: capacity.policyFits == true ? policy.map(PolicyPreview.init) : nil,
      availability: AvailabilityVerdict(evaluate(), reading: reading, lifetime: lifetime)
    )
  }
}
