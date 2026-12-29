import Foundation
import Testing

@testable import ConnectPreview

struct PreviewTests {
  let ms: Int64 = 1_800_000_000_000
  let sampled = ContinuousClock.now

  var reading: MacReading {
    MacReading(
      observedAtMS: ms, sampled: sampled,
      macOS: OperatingSystemVersion(majorVersion: 14, minorVersion: 2, patchVersion: 1),
      appleSilicon: true, memory: 32_000_000_000, freeMemory: 20_000_000_000,
      storage: 500_000_000_000, freeStorage: 300_000_000_000, cores: 12,
      gpu: 24_000_000_000, onAC: true, idle: true, pressureNormal: true,
      thermalNominal: true, awake: true
    )
  }

  func policy(
    limit: Int64 = 24_000_000_000, reserve: Int64 = 8_000_000_000,
    storage: Int64 = 100_000_000_000, floor: Int64 = 1_000_000_000,
    schedule: OwnerPolicy.Schedule = .always, work: Bool = true
  ) throws -> OwnerPolicy {
    try OwnerPolicy(
      memoryLimitBytes: limit, reserveMemoryBytes: reserve, storageLimitBytes: storage,
      minimumFreeStorageBytes: floor, schedule: schedule, allowWorkWhenIdle: work)
  }

  func preview(
    _ sample: MacReading, policy owner: OwnerPolicy? = nil, consent: Bool = true,
    paused: Bool = false, contention: Bool? = false, after delta: Int64 = 0
  ) throws -> OfflinePreview {
    try OfflinePreview(
      reading: sample, policy: owner ?? policy(), consent: consent, paused: paused,
      personalContention: contention,
      now: Date(timeIntervalSince1970: Double(sample.observedAtMS + delta) / 1_000),
      clock: sampled + .milliseconds(delta))
  }

  @Test func disclosureHasOnlyReviewedFields() throws {
    var r = reading
    r.freeMemory = nil
    r.storage = nil
    r.freeStorage = nil
    let preview = try preview(r)
    let bytes = try preview.disclosure.json()
    #expect(bytes.count < 1024)
    let text = String(decoding: bytes, as: UTF8.self)
    #expect(
      text == """
        {"availability":{"available":false,"observed_at_ms":1800000000000,"reason":"missing_signal","schema_version":2,"valid_for_ms":15000},"inventory":{"observed_at_ms":1800000000000,"platform":"apple_silicon","resources":[{"available_memory_bytes":{"provenance":"unknown","value":null},"cpu_cores":{"provenance":"detected","value":12},"free_storage_bytes":{"provenance":"unknown","value":null},"memory_bytes":{"provenance":"detected","value":32000000000},"resource_id":"mac-unified","storage_bytes":{"provenance":"unknown","value":null}}],"schema_version":1,"valid_for_ms":30000}}
        """)
    #expect(preview.local.postReserveCeilingBytes == nil)
    #expect(preview.local.usableNowBytes == nil)
  }

  @Test func policyStaysV1AndVerdictStaysV2() throws {
    let bytes = try preview(reading).disclosure.json()
    let root = try #require(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
    let policy = try #require(root["resource_policy"] as? [String: Any])
    #expect(
      Set(policy.keys) == [
        "schema_version", "runtime_ownership", "allow_provisioning", "resources", "availability",
      ])
    #expect(policy["schema_version"] as? Int == 1)
    #expect(policy["runtime_ownership"] as? String == "attached")
    #expect(policy["allow_provisioning"] as? Bool == false)
    let resources = try #require(policy["resources"] as? [[String: Any]])
    #expect(resources.count == 1)
    #expect(resources.first?["max_parallel"] as? Int == 1)
    #expect(resources.first?["reserve_memory_bytes"] as? Int64 == 8_000_000_000)
    #expect(resources.first?["memory_limit_bytes"] as? Int64 == 24_000_000_000)
    let verdict = try #require(root["availability"] as? [String: Any])
    #expect(verdict["schema_version"] as? Int == 2)
    #expect(verdict["available"] as? Bool == true)
    #expect(verdict["reason"] as? String == "idle")
    #expect(
      Set(verdict.keys) == [
        "schema_version", "available", "reason", "observed_at_ms", "valid_for_ms",
      ])
    #expect(!String(decoding: bytes, as: UTF8.self).contains("resume"))
  }

  @Test func reserveAppliedOnceAndLimitedByCurrentHeadroom() throws {
    var r = reading
    let capacity = try preview(r).local
    #expect(capacity.policyFits == true)
    #expect(capacity.postReserveCeilingBytes == 24_000_000_000)
    #expect(capacity.usableNowBytes == 12_000_000_000)
    r.gpu = 2_000_000_000
    #expect(try preview(r).local.usableNowBytes == 2_000_000_000)
    r.freeMemory = 8_000_000_000
    #expect(try preview(r).local.usableNowBytes == 0)
    #expect(try preview(r).disclosure.availability.reason == .blocked)
    r = reading
    r.freeStorage = 999_999_999
    #expect(try preview(r).disclosure.availability.reason == .blocked)
    r.freeStorage = 1_000_000_000
    #expect(try preview(r).disclosure.availability.reason == .idle)
    for impossible in [
      try policy(limit: 24_000_000_001), try policy(storage: 500_000_000_001),
      try policy(floor: 500_000_000_001),
    ] {
      let rejected = try preview(r, policy: impossible)
      #expect(rejected.local.postReserveCeilingBytes == nil)
      #expect(rejected.disclosure.resourcePolicy == nil)
      #expect(rejected.disclosure.availability.reason == .blocked)
    }
  }

  @Test func unknownsAndMalformedUnitsNeverBecomeCapacity() throws {
    for field in [\MacReading.memory, \.freeMemory, \.cores, \.storage, \.freeStorage, \.gpu] {
      for bad: Int64? in [nil, -1, largestWireInteger + 1] {
        var r = reading
        r[keyPath: field] = bad
        #expect(try preview(r).disclosure.availability.reason == .missingSignal)
      }
    }
    var r = reading
    r.freeMemory = 32_000_000_001
    r.freeStorage = 500_000_000_001
    let resource = try #require(preview(r).disclosure.inventory.resources.first)
    #expect(resource.availableMemoryBytes.value == nil)
    #expect(resource.freeStorageBytes.value == nil)
    #expect(MacReading.freeBytes(pages: 10, pageSize: 16_384) == 163_840)
    #expect(MacReading.freeBytes(pages: 10, pageSize: 0) == nil)
    #expect(MacReading.freeBytes(pages: 10, pageSize: 16_000) == nil)
    #expect(MacReading.freeBytes(pages: .max, pageSize: 1 << 63) == nil)
  }

  @Test func unsupportedPlatformsHaveNoResource() throws {
    var intel = reading
    intel.appleSilicon = false
    var old = reading
    old.macOS.majorVersion = 13
    for r in [intel, old] {
      let report = try preview(r).disclosure
      #expect(report.inventory.platform == "unknown")
      #expect(report.inventory.resources.isEmpty)
      #expect(report.resourcePolicy == nil)
      #expect(report.availability.reason == .blocked)
    }
  }
}
