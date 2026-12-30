import ConnectWire
import Foundation
import Testing

@testable import ConnectPreview
@testable import ConnectReport

func reading(
  idle: Bool? = true, pressure: Bool? = true, ac: Bool? = true,
  contention: Bool? = false, memory: Int64 = 5_000_000_000, age: Int64 = 0,
  approved: OwnerPolicy? = nil
) throws -> OfflinePreview {
  let sample = MacReading(
    observedAtMS: nowMS() - age, sampled: .now,
    macOS: OperatingSystemVersion(majorVersion: 14, minorVersion: 4, patchVersion: 0),
    appleSilicon: true, memory: 16_000_000_000, freeMemory: memory, storage: 500_000_000_000,
    freeStorage: 250_000_000_000, cores: 8, gpu: 12_000_000_000, onAC: ac,
    idle: idle, pressureNormal: pressure, thermalNominal: true, awake: true)
  return try OfflinePreview(
    reading: sample, policy: approved ?? ownerPolicy(), consent: true, paused: false,
    personalContention: contention, now: Date(), clock: .now)
}

func approved(_ session: DeviceSession, ownerResume: Bool = false) throws -> ApprovedPolicy {
  try ApprovedPolicy(
    session: session, runtime: "ollama", ownerID: UUID(), approvedAtMS: nowMS() - 60000,
    generation: 2, ownerAutoResume: ownerResume)
}

func reviewed(_ policy: ApprovedPolicy, operatorResume: Bool = false, hash: String? = nil) throws
  -> ReviewedDeployment
{
  try ReviewedDeployment(
    policy: policy, expectedPolicySHA256: hash ?? policy.sha256,
    runtimeBootID: UUID(), deploymentID: "local-small", desiredGeneration: 5,
    revisionSHA256: Data("revision".utf8).digest, evidenceSHA256: Data("evidence".utf8).digest,
    validUntilMS: nowMS() + 120_000, memoryRequired: 1_500_000_000,
    operatorAutoResume: operatorResume)
}

@MainActor @Test func inventoryIsBoundToRealEnrollmentAndNewChecks() async throws {
  let session = try await paired()
  let policy = try approved(session)
  let reports = DeviceReports(policy: policy) {}
  let inventory = try reports.record(reading(), authorityCurrent: false, reconciled: false)
  #expect(inventory.sequence == 1)
  #expect(inventory.availability == nil)
  #expect(!inventory.reportedAvailable)
  let first = try CheckedJSON.object(inventory.inventory)
  let fence = try #require(first["fence"] as? Document)
  #expect(fence["device_id"] as? String == session.binding.deviceID.wire)
  #expect(fence["runtime_id"] is NSNull)
  #expect(throws: EnrollmentError.invalidPolicy) { try reviewed(policy, hash: "mismatch") }
  let deployment = try reviewed(policy)
  try reports.bind(deployment)
  #expect(throws: EnrollmentError.invalidPolicy) { try reports.bind(reviewed(approved(session))) }
  let before = try reading()
  try reports.resume()
  #expect(throws: EnrollmentError.stale) {
    try reports.record(before, authorityCurrent: true, reconciled: true)
  }
  let sample = try reading()
  let report = try reports.record(sample, authorityCurrent: true, reconciled: true)
  #expect(throws: EnrollmentError.stale) {
    try reports.record(sample, authorityCurrent: true, reconciled: true)
  }
  #expect(report.reportedAvailable)
  reports.pause()
  #expect(
    !reports.allowsNewWork(
      identity: deployment.identity, personalContention: false,
      authorityCurrent: true, reconciled: true))
  #expect(report.sequence == 2)
  #expect(report.resourcePolicy == policy.document)
  let metadata = try CheckedJSON.object(try #require(report.availability))
  #expect(metadata.count == 9)
  #expect(metadata["reason"] as? String == "idle")
  let verdict = sample.disclosure.availability
  #expect(integer(metadata["observed_at_ms"]) == verdict.observedAtMS)
  let lifetime = try #require(integer(metadata["valid_for_ms"]))
  #expect((1...5000).contains(lifetime))
  #expect(lifetime <= verdict.validForMS)
  let identity = try #require(metadata["identity"] as? Document)
  #expect(try encode(identity) == deployment.identity)
  #expect(identity["resource_id"] as? String == session.resourceID)
  #expect(identity["policy_sha256"] as? String == policy.sha256)
  #expect(identity["public_key_sha256"] as? String == session.fingerprint)

  for bytes in [report.inventory, report.resourcePolicy, try #require(report.availability)] {
    let text = String(decoding: bytes, as: UTF8.self)
    #expect(text.contains(session.resourceID))
    for omitted in [
      "mac-unified", "queue_depth", "duration", "harness", "/Users", "exclusive", "input_events",
    ] {
      #expect(!text.contains(omitted))
    }
  }
}

@MainActor @Test(arguments: [true, false], [true, false])
func onlyUnchangedDualConsentAllowsAutomaticReturn(owner: Bool, admin: Bool) async throws {
  let session = try await paired()
  let policy = try approved(session, ownerResume: owner)
  var invalidations = 0
  let reports = DeviceReports(policy: policy) { invalidations += 1 }
  try reports.bind(reviewed(policy, operatorResume: admin))
  func submit(_ preview: OfflinePreview, authority: Bool = true, reconciled: Bool = true) throws
    -> AvailabilityReason
  {
    try reports.record(preview, authorityCurrent: authority, reconciled: reconciled).reason
  }
  #expect(try submit(reading()) == .paused)
  try reports.resume()
  #expect(try submit(reading()) == .idle)
  #expect(try submit(reading(idle: false)) == .active)
  #expect(try submit(reading()) == (owner && admin ? .idle : .paused))
  try reports.resume()
  #expect(try submit(reading(pressure: false)) == .pressure)
  #expect(try submit(reading(pressure: nil)) == .missingSignal)
  #expect(try submit(reading(ac: false)) == .onBattery)
  #expect(try submit(reading(contention: true)) == .contention)
  #expect(try submit(reading(memory: 1_500_000_000)) == .blocked)
  #expect(try submit(reading(), authority: false) == .blocked)
  #expect(try submit(reading(), reconciled: false) == .blocked)
  #expect(throws: EnrollmentError.stale) { try submit(reading(age: 16000)) }
  #expect(throws: EnrollmentError.stale) {
    try submit(reading(approved: ownerPolicy(limit: 2_000_000_000)))
  }
  #expect(invalidations >= 9)
  reports.pause()
  #expect(try submit(reading()) == .paused)
  try reports.resume()
  try reports.bind(reviewed(policy, operatorResume: admin))
  #expect(try submit(reading()) == .paused)
  reports.withdraw()
  #expect(throws: EnrollmentError.expired) { try reports.resume() }
  #expect(throws: EnrollmentError.expired) { try submit(reading()) }
}

@Test func expiryUsesBothClocksAndOnlyKnownPressureLevels() throws {
  let now = ContinuousClock.now
  let deadline = try Deadline(until: 30000, from: 15000, start: now, maximum: 15000)
  #expect(deadline.current(at: 15000, clock: now))
  #expect(!deadline.current(at: 14999, clock: now))
  #expect(!deadline.current(at: 30000, clock: now))
  #expect(!deadline.current(at: 17000, clock: now + .seconds(15)))
  #expect(MacReading.normalPressure(0) == nil)
  #expect(MacReading.normalPressure(1) == true)
  #expect(MacReading.normalPressure(2) == false)
  #expect(MacReading.normalPressure(4) == false)
  #expect(MacReading.normalPressure(6) == nil)
}
