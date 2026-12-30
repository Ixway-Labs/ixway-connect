import Foundation
import Testing

@testable import ConnectPreview

extension PreviewTests {
  @Test func missingSignalsOrOwnerReturnInvalidateAnOffer() throws {
    #expect(try preview(reading).disclosure.availability.available)
    for field in [\MacReading.onAC, \.idle, \.pressureNormal, \.thermalNominal] {
      var r = reading
      r[keyPath: field] = nil
      #expect(try preview(r).disclosure.availability.reason == .missingSignal)
    }
    for (field, reason): (WritableKeyPath<MacReading, Bool?>, AvailabilityReason) in [
      (\.onAC, .onBattery), (\.idle, .active), (\.pressureNormal, .pressure),
      (\.thermalNominal, .thermal),
    ] {
      var r = reading
      r[keyPath: field] = false
      let closed = try preview(r).disclosure.availability
      #expect(closed.reason == reason)
      #expect(!closed.available)
    }
    #expect(try preview(reading, contention: nil).disclosure.availability.reason == .missingSignal)
    #expect(try preview(reading, contention: true).disclosure.availability.reason == .contention)
    #expect(try preview(reading, consent: false).disclosure.availability.reason == .paused)
    #expect(try preview(reading, paused: true).disclosure.availability.reason == .paused)
    #expect(
      try preview(reading, policy: policy(work: false)).disclosure.availability.reason == .paused)
    #expect(
      try preview(reading, policy: policy(schedule: .paused)).disclosure.availability.reason
        == .paused)
  }

  @Test func activeMeansOnlyTheIdleIntervalIsMissing() throws {
    var active = reading
    active.idle = false
    let waiting = try preview(active).disclosure.availability
    #expect(waiting.reason == .active)
    #expect(!waiting.available)

    for (field, reason): (WritableKeyPath<MacReading, Bool?>, AvailabilityReason) in [
      (\.onAC, .onBattery), (\.pressureNormal, .pressure), (\.thermalNominal, .thermal),
    ] {
      var r = active
      r[keyPath: field] = false
      #expect(try preview(r).disclosure.availability.reason == reason)
      r[keyPath: field] = nil
      #expect(try preview(r).disclosure.availability.reason == .missingSignal)
    }
    #expect(try preview(active, contention: true).disclosure.availability.reason == .contention)
    #expect(try preview(active, contention: nil).disclosure.availability.reason == .missingSignal)
    #expect(try preview(active, after: 15_000).disclosure.availability.reason == .missingSignal)

    for field in [\MacReading.memory, \.freeMemory, \.cores, \.storage, \.freeStorage, \.gpu] {
      var r = active
      r[keyPath: field] = nil
      #expect(try preview(r).disclosure.availability.reason == .missingSignal)
    }
    let owner = try policy()
    var r = active
    r.freeMemory = owner.reserveMemoryBytes
    #expect(try preview(r).disclosure.availability.reason == .blocked)
    r = active
    r.freeStorage = owner.minimumFreeStorageBytes - 1
    #expect(try preview(r).disclosure.availability.reason == .blocked)
    r = active
    r.memory = owner.memoryLimitBytes
    #expect(try preview(r).disclosure.availability.reason == .blocked)
    r.pressureNormal = false
    #expect(try preview(r, consent: false).disclosure.availability.reason == .paused)
    #expect(try preview(r, paused: true).disclosure.availability.reason == .paused)
  }

  @Test func noConsentAndNoPolicyByDefault() throws {
    let local = try OfflinePreview(
      reading: reading, policy: nil, consent: false, paused: true, personalContention: nil,
      now: Date(timeIntervalSince1970: Double(ms) / 1000), clock: sampled)
    #expect(local.disclosure.resourcePolicy == nil)
    #expect(local.local.postReserveCeilingBytes == nil)
    #expect(local.disclosure.availability.reason == .paused)
    let blocked = try preview(reading, policy: policy(work: false)).disclosure.json()
    #expect(String(decoding: blocked, as: UTF8.self).contains(#""mode":"paused""#))
  }

  @Test func sleepAndWakeRequireANewIdleWindow() throws {
    var r = reading
    var wake = WakeState()
    wake.sleep()
    r.awake = wake.awake
    #expect(try preview(r).disclosure.availability.reason == .asleep)
    wake.wake(at: sampled)
    #expect(!wake.canCountIdle(at: sampled + .seconds(599)))
    #expect(wake.canCountIdle(at: sampled + .seconds(600)))
    #expect(MacReading.isIdle(seconds: 599.99, uptime: 700) == false)
    #expect(MacReading.isIdle(seconds: 600, uptime: 700) == true)
    for bad: Double in [.infinity, .nan, -1, 701] {
      #expect(MacReading.isIdle(seconds: bad, uptime: 700) == nil)
    }
  }

  @Test func expiryUsesBothClocksAndRefusesBackwardTime() throws {
    let verdict = try preview(reading).disclosure.availability
    let date = Date(timeIntervalSince1970: Double(ms) / 1_000)
    let inventory = try preview(reading).disclosure.inventory
    #expect(inventory.isFresh(at: date, clock: sampled))
    #expect(!inventory.isFresh(at: date + 30, clock: sampled))
    #expect(!inventory.isFresh(at: date, clock: sampled + .seconds(30)))
    #expect(verdict.expiresAtMS == ms + 15_000)
    #expect(verdict.isFresh(at: date, clock: sampled))
    #expect(!verdict.isFresh(at: date + 15, clock: sampled))
    #expect(!verdict.isFresh(at: date, clock: sampled + .seconds(15)))
    #expect(!verdict.isFresh(at: date - 1, clock: sampled))
    #expect(!verdict.isFresh(at: date, clock: sampled - .seconds(1)))
    #expect(try preview(reading, after: 15_000).disclosure.availability.reason == .missingSignal)
    #expect(throws: PreviewError.invalidClock) { try preview(reading, after: -1) }
    #expect(MacReading.milliseconds(.init(timeIntervalSince1970: .infinity)) == nil)
  }

  @Test func weeklyWindowNeverExtendsAnOfferPastItsUTCEnd() throws {
    let monday = try UTCWindow(weekday: 1, startMinuteUTC: 0, endMinuteUTC: 1)
    let weekly = try policy(schedule: .scheduled([monday]))
    var r = reading
    r.observedAtMS = 4 * 86_400_000
    #expect(try preview(r, policy: weekly).disclosure.availability.available)
    r.observedAtMS += 59_000
    #expect(try preview(r, policy: weekly).disclosure.availability.validForMS == 1_000)
    r.observedAtMS += 1_000
    #expect(try preview(r, policy: weekly).disclosure.availability.reason == .outsideSchedule)
    r.observedAtMS += 86_400_000 - 60_000
    #expect(try preview(r, policy: weekly).disclosure.availability.reason == .outsideSchedule)
  }

  @Test func rejectUnenforceablePoliciesAndMalformedSchedules() throws {
    for invalid in [Int64.min, 0, largestWireInteger + 1, Int64.max] {
      #expect(throws: PreviewError.invalidLimit) { try policy(limit: invalid) }
      #expect(throws: PreviewError.invalidLimit) { try policy(reserve: invalid) }
      #expect(throws: PreviewError.invalidLimit) { try policy(storage: invalid) }
      #expect(throws: PreviewError.invalidLimit) { try policy(floor: invalid) }
    }
    for (weekday, start, end) in [(0, 0, 1), (8, 0, 1), (1, -1, 1), (1, 1, 1), (1, 1, 1441)] {
      #expect(throws: PreviewError.invalidSchedule) {
        try UTCWindow(weekday: weekday, startMinuteUTC: start, endMinuteUTC: end)
      }
    }
    let window = try UTCWindow(weekday: 1, startMinuteUTC: 0, endMinuteUTC: 1440)
    for invalid in [[], [window, window], Array(repeating: window, count: 33)] {
      #expect(throws: PreviewError.invalidSchedule) { try policy(schedule: .scheduled(invalid)) }
    }
    for (download, active): (Int64, Bool) in [(1, false), (-1, false), (0, true)] {
      #expect(throws: PreviewError.unsupportedAction) {
        try OwnerPolicy(
          memoryLimitBytes: 1, reserveMemoryBytes: 1, storageLimitBytes: 1,
          minimumFreeStorageBytes: 1, downloadLimitBytes: download, allowWorkDuringActiveUse: active
        )
      }
    }
  }
}
