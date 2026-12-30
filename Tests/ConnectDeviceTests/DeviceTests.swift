import Foundation
import Testing

@testable import ConnectDeviceControl
@testable import ConnectPreview
@testable import ConnectReport

@MainActor @Test func pairingConsentAndPublishingAreSeparate() async throws {
  let fixture = try Scenario()
  let app = fixture.device
  #expect(!app.active)
  #expect(await fixture.vault.load() == nil)
  app.inspect(fixture.limits)
  #expect(app.preview?.local.policyFits == true)
  await app.prepare(fixture.limits, consent: false)
  #expect(app.problem == .noConsent)
  #expect(fixture.link.proposals == 0)
  #expect(await fixture.vault.load() == nil)
  await fixture.start()
  let review = try #require(app.review)
  #expect(review.browserURL == fixture.trust.browserURL)
  #expect(review.userCode != nil)
  #expect(!String(describing: review).contains("TESTCODE"))
  #expect(fixture.link.installed == 0)
  await app.finish()
  let handoff = try #require(app.handoff)
  #expect(!handoff.currentSession(receipt: handoff.session.receipt))
  #expect(app.account == fixture.link.owner)
  app.publish(consent: false)
  #expect(app.problem == .noConsent)
  #expect(fixture.link.installed == 0)
  app.refreshInventory()
  let reviewed = try #require(app.inventory)
  app.publish(consent: true)
  app.publish(consent: true)
  #expect(fixture.link.installed == 1)
  #expect(fixture.link.sequence == [reviewed.sequence])
  #expect(handoff.currentSession(receipt: handoff.session.receipt))
  #expect(!handoff.currentSession(receipt: Data()))
  #expect(!handoff.allowsNewWork(identity: Data()))
  app.resumeWhenIdle()
  #expect(app.problem == .noWorker)
  app.stop()
  #expect(!handoff.currentSession(receipt: handoff.session.receipt))
  #expect(!app.active)
}

@MainActor @Test func ownerDecisionsAndOutstandingWorkAreIndependent() async throws {
  let f = try Scenario()
  let (current, id) = try await f.install()
  let app = f.device
  #expect(current.state == .paused)
  #expect(!current.allowsNewWork(identity: id))
  f.link.reconciled = false
  app.resumeWhenIdle()
  #expect(current.state == .paused)
  #expect(app.problem == .noWorker)
  f.link.reconciled = true
  f.readings.idle = false
  app.resumeWhenIdle()
  app.check()
  #expect(current.state == .waiting)
  #expect(f.link.publications.isEmpty)
  f.readings.idle = true
  app.check()
  #expect(current.state == .offering)
  #expect(f.link.publications == [true])
  #expect(!current.allowsNewWork(identity: Data("other".utf8)))
  #expect(current.allowsNewWork(identity: id))
  app.check()
  #expect(f.link.publications == [true, false])
  #expect(f.link.sequence == [1, 2, 4])
  app.drain()
  #expect(current.state == .draining)
  #expect(f.link.withdrawals.last == .draining)
  #expect(!current.allowsNewWork(identity: id))
  #expect(current.currentSession(receipt: current.session.receipt))
  app.resumeWhenIdle()
  #expect(current.state == .draining)
  app.pause()
  #expect(current.state == .paused)
  #expect(f.link.withdrawals.last == .paused)
  #expect(current.currentSession(receipt: current.session.receipt))
  app.check()
  #expect(f.link.publications.count == 2)
  app.stop()
  #expect(f.link.withdrawals.last == .stopped)
  #expect(!current.currentSession(receipt: current.session.receipt))
}

@MainActor @Test func missingSignalsOwnerReturnAndWorkerDriftRequireManualResume() async throws {
  let f = try Scenario()
  let (handoff, id) = try await f.install()
  let app = f.device
  for signal in ["active", "unknown", "pressure", "changed", "hold", "publish"] {
    app.resumeWhenIdle()
    app.check()
    #expect(handoff.state == .offering)
    switch signal {
    case "active": f.readings.idle = false
    case "unknown": f.link.personal = nil
    case "pressure": f.readings.pressure = false
    case "changed": f.link.authorized = false
    case "hold": f.link.reconciled = false
    default: f.link.failPublish = true
    }
    if signal == "publish" {
      app.check()
    } else {
      #expect(!handoff.allowsNewWork(identity: id))
    }
    #expect(handoff.state == .paused)
    #expect(f.link.withdrawals.last == .interrupted)
    f.readings.idle = true
    f.readings.pressure = true
    f.link.authorized = true
    f.link.reconciled = true
    f.link.personal = false
    f.link.failPublish = false
    app.check()
    #expect(handoff.state == .paused)
  }
}

@MainActor @Test func currentReceiptIsBoundedAndLatchedOnRevocation() async throws {
  let f = try Scenario()
  let (handoff, id) = try await f.install()
  let receipt = handoff.session.receipt
  #expect(await Task.detached { handoff.currentSession(receipt: receipt) }.value)
  f.link.revoke()
  #expect(!handoff.currentSession(receipt: receipt))
  _ = await f.link.confirm(session: handoff.session, attempt: handoff.attempt)
  #expect(!handoff.currentSession(receipt: receipt))
  f.device.check()
  #expect(f.device.problem == .expired)
  #expect(handoff.state == .stopped)
  #expect(f.link.withdrawals.last == .expired)
  #expect(!handoff.allowsNewWork(identity: id))
}

@MainActor @Test func explicitRenewalKeepsAccountBudgetAndDeviceButReplacesServingKey() async throws
{
  let f = try Scenario()
  let first = try await f.pair()
  f.device.publish(consent: true)
  f.device.stop()
  let other = DeviceController(
    trust: f.trust, link: f.link, vault: f.vault, readings: f.readings.input())
  other.inspect(f.limits)
  await other.prepare(f.limits, consent: true)
  #expect(other.problem == .stored)
  #expect(f.link.proposals == 1)
  await other.restore()
  #expect(other.renewing)
  var edited = f.limits
  edited.minimumFreeMiB += 256
  other.inspect(edited)
  #expect(other.problem == .changed)
  #expect(!other.canPrepare(edited))
  other.inspect(f.limits)
  await other.prepare(f.limits, consent: true)
  #expect(other.review?.userCode == nil)
  await other.finish()
  let next = try #require(other.handoff)
  #expect(next.session.binding == first.session.binding)
  #expect(next.policy.sha256 == first.policy.sha256)
  #expect(next.session.channelSHA256 != first.session.channelSHA256)
  #expect(next.session.sessionGeneration == first.session.sessionGeneration + 1)
  #expect(await f.endpoint.operations == ["pair", "session"])
  other.publish(consent: true)
  #expect(next.currentSession(receipt: next.session.receipt))
  #expect(!next.currentSession(receipt: first.session.receipt))
  #expect(!first.currentSession(receipt: first.session.receipt))
}

enum RenewalDrift: CaseIterable { case owner, policy, reusedKey, repeatedSession, enrollment }

@MainActor @Test(arguments: RenewalDrift.allCases)
func renewalRejectsChangedAuthority(_ drift: RenewalDrift) async throws {
  let f = try Scenario()
  _ = try await f.pair()
  f.device.stop()
  switch drift {
  case .owner: f.link.owner = UUID()
  case .policy: f.link.approved -= 500
  case .reusedKey: f.link.reuse = true
  case .repeatedSession: await f.endpoint.set(.repeatedSession)
  case .enrollment: await f.endpoint.set(.changedGeneration)
  }
  await f.start()
  await f.device.finish()
  #expect(f.device.handoff == nil)
  #expect(f.device.problem == .changed)
  #expect(f.link.installed == 0)
  #expect(await f.vault.load()?.sessionGeneration == 1)
}

@MainActor @Test func onlyPendingApprovalCanRepeatProof() async throws {
  let f = try Scenario()
  await f.endpoint.set(.wait)
  await f.start()
  await f.device.finish()
  #expect(f.device.problem == .approvalPending)
  #expect(f.device.review != nil)
  await f.endpoint.set(.unknown)
  await f.device.finish()
  #expect(f.device.problem == .unknown)
  #expect(f.device.review == nil)
  #expect(f.device.renewing)
  await f.device.finish()
  #expect(await f.endpoint.proofs == 2)
  await f.endpoint.set(.success)
  _ = try await f.pair()
  #expect(await f.endpoint.operations == ["pair", "session"])
}

@MainActor @Test func refusalScopeAndMissingConfigurationAreClosed() async throws {
  let f = try Scenario()
  let standalone = DeviceController(
    trust: f.trust, link: nil, vault: f.vault, readings: f.readings.input())
  standalone.inspect(f.limits)
  await standalone.prepare(f.limits, consent: true)
  #expect(standalone.problem == .unavailable)
  #expect(await f.vault.load() == nil)
  await f.endpoint.set(.denied)
  await f.start()
  await f.device.finish()
  #expect(f.device.problem == .denied)
  #expect(f.link.withdrawals.last == .revoked)
  #expect(f.device.handoff == nil)
  await f.endpoint.set(.success)
  f.link.scoped = false
  await f.start()
  await f.device.finish()
  #expect(f.device.problem == .changed)
  #expect(f.device.handoff == nil)
  #expect(f.link.installed == 0)
}

@MainActor @Test func lateOwnerApprovalCannotReopenStoppedSession() async throws {
  let f = try Scenario()
  f.link.delayed = true
  await f.start()
  let pending = Task { await f.device.finish() }
  for _ in 0..<10_000 {
    if f.link.delay != nil { break }
    await Task.yield()
  }
  let reply = try #require(f.link.delay)
  f.device.stop()
  reply.resume()
  await pending.value
  #expect(f.device.review == nil)
  #expect(f.device.handoff == nil)
  #expect(!f.device.active)
  #expect(f.device.problem == .unknown)
  #expect(f.link.withdrawals == [.stopped, .stopped])
  #expect(f.link.installed == 0)
}

@MainActor @Test func budgetTrustAndCurrentPreviewAreRequired() async throws {
  let f = try Scenario()
  #expect(throws: (any Error).self) {
    try DeviceTrust(origin: "http://example.invalid", installationID: UUID())
  }
  #expect(throws: (any Error).self) {
    try DeviceTrust(origin: f.trust.origin, installationID: .zero)
  }
  #expect(throws: (any Error).self) {
    try DeviceLeaf(certificateDER: testCertificate(0), channelPublicPoint: syntheticLeaf(1).point)
  }
  f.readings.fresh = false
  await f.start()
  #expect(f.device.problem == .localReview)
  #expect(await f.vault.load() == nil)
  var invalid = f.limits
  invalid.reserveMiB = .max
  f.device.inspect(invalid)
  #expect(f.device.problem == .invalidPolicy)
  invalid = f.limits
  invalid.endHourUTC = 0
  #expect(throws: PreviewError.invalidSchedule) { try invalid.policy() }
  f.readings.fresh = true
  await f.endpoint.set(.wrongInstallation)
  await f.start()
  #expect(f.device.problem == .changed)
  #expect(await f.endpoint.operations == [])
}

@MainActor @Test func retirementNeedsSeparateConfirmationAndClosedSession() async throws {
  let f = try Scenario()
  _ = try await f.pair()
  await f.device.forget(revocationReviewed: true)
  #expect(await f.vault.load() != nil)
  f.device.stop()
  await f.device.forget(revocationReviewed: false)
  #expect(await f.vault.load() != nil)
  await f.device.forget(revocationReviewed: true)
  #expect(await f.vault.load() == nil)
  #expect(!f.device.registered)
  #expect(!f.device.renewing)
}

@MainActor @Test func cancelledRemovalCannotBeReusedAfterAnotherReview() async throws {
  let f = try Scenario()
  f.device.reviewRemoval(true)
  #expect(f.device.removalReview == nil)
  _ = try await f.pair()
  f.device.reviewRemoval(true)
  #expect(f.device.removalReview == nil)
  f.device.stop()
  let original = try #require(await f.vault.load())
  f.device.reviewRemoval(true)
  let cancelled = try #require(f.device.removalReview)
  f.device.reviewRemoval(false)
  #expect(f.device.removalReview == nil)
  await f.device.forget(review: cancelled)
  #expect(await f.vault.load() == original)
  f.device.reviewRemoval(true)
  let current = try #require(f.device.removalReview)
  #expect(current != cancelled)
  await f.device.forget(review: cancelled)
  #expect(await f.vault.load() == original)
  #expect(f.device.removalReview == current)
  await f.device.forget(review: current)
  #expect(f.device.removalReview == nil)
  #expect(await f.vault.load() == nil)
  #expect(!f.device.registered)
}

@MainActor @Test func retirementReviewEndsOnStopReloadOrNewPreparation() async throws {
  let f = try Scenario()
  _ = try await f.pair()
  f.device.stop()
  let original = try #require(await f.vault.load())
  f.device.reviewRemoval(true)
  let stopped = try #require(f.device.removalReview)
  f.device.stop()
  #expect(f.device.removalReview == nil)
  await f.device.forget(review: stopped)
  #expect(await f.vault.load() == original)

  f.device.reviewRemoval(true)
  let reloaded = try #require(f.device.removalReview)
  await f.device.restore()
  #expect(f.device.removalReview == nil)
  await f.device.forget(review: reloaded)
  #expect(await f.vault.load() == original)

  f.device.reviewRemoval(true)
  let previousSession = try #require(f.device.removalReview)
  await f.start()
  #expect(f.device.removalReview == nil)
  let next = try #require(await f.vault.load())
  #expect(next.fingerprint == original.fingerprint)
  #expect(next.revision != original.revision)
  f.device.stop()
  await f.device.forget(review: previousSession)
  #expect(await f.vault.load() == next)
}

@MainActor @Test func changedRegistrationRefusesRemovalAndConsumesReview() async throws {
  let f = try Scenario()
  _ = try await f.pair()
  f.device.stop()
  f.device.reviewRemoval(true)
  let prior = try #require(f.device.removalReview)
  let saved = try #require(await f.vault.load())
  var changed = saved
  changed.revision = UUID()
  try await f.vault.save(changed, replacing: saved)
  await f.device.forget(review: prior)
  #expect(f.device.problem == .changed)
  #expect(f.device.removalReview == nil)
  #expect(await f.vault.load() == changed)
  await f.device.restore()
  f.device.reviewRemoval(true)
  let current = try #require(f.device.removalReview)
  await f.device.forget(review: prior)
  #expect(await f.vault.load() == changed)
  await f.device.forget(review: current)
  #expect(await f.vault.load() == nil)
}

@MainActor @Test func durableStateRequiredBeforeSendingProof() async throws {
  let f = try Scenario()
  await f.start()
  await f.vault.rejectWrites()
  await f.device.finish()
  #expect(f.device.problem == .credentials)
  #expect(await f.endpoint.proofs == 0)
  #expect(f.link.installed == 0)
}

@Test func unsignedProcessCannotReadPrivateDeviceRecord() async {
  await #expect(throws: EnrollmentError.signingIdentity) { _ = try await DeviceVault().load() }
}

@MainActor @Test func refreshedInventoryNeedsPriorConsentAndCannotResumeWork() async throws {
  let f = try Scenario()
  let handoff = try await f.pair()
  f.device.sendFreshInventory()
  #expect(f.link.sequence.isEmpty)
  f.device.publish(consent: true)
  #expect(f.link.publications.isEmpty)
  f.device.sendFreshInventory()
  #expect(f.link.sequence == [1, 2])
  #expect(f.link.publications == [false])
  #expect(handoff.state == .paused)
  #expect(!handoff.deploymentBound)
  f.device.drain()
  f.device.sendFreshInventory()
  #expect(f.link.sequence == [1, 2])
  f.device.pause()
  f.link.revoke()
  f.device.sendFreshInventory()
  #expect(f.link.sequence == [1, 2])
  #expect(!f.device.active)
}

@MainActor @Test func missingContentionWhileWaitingClosesIdleOffer() async throws {
  let f = try Scenario()
  let (handoff, _) = try await f.install()
  f.readings.idle = false
  f.device.resumeWhenIdle()
  f.device.check()
  #expect(handoff.state == .waiting)
  f.link.personal = nil
  f.device.check()
  #expect(handoff.state == .paused)
  #expect(handoff.reason == .missingSignal)
  #expect(f.link.withdrawals.last == .interrupted)
  f.link.personal = false
  f.readings.idle = true
  f.device.check()
  #expect(handoff.state == .paused)
  #expect(f.link.publications.isEmpty)
  f.readings.pressure = false
  f.device.resumeWhenIdle()
  f.device.check()
  #expect(handoff.state == .paused)
  #expect(handoff.reason == .pressure)
  #expect(f.link.publications.isEmpty)
}

@MainActor @Test func restoredRegistrationRequiresOriginalInstallationAndTrust() async throws {
  let f = try Scenario()
  _ = try await f.pair()
  f.device.stop()
  let record = try #require(await f.vault.load())
  let encoded = try PropertyListEncoder().encode(record)
  #expect(encoded.count <= 8192)
  #expect(try PropertyListDecoder().decode(Registration.self, from: encoded) == record)
  let changed = try [
    DeviceTrust(origin: f.trust.origin, installationID: UUID()),
    DeviceTrust(
      origin: f.trust.origin, installationID: f.trust.installationID,
      trustAnchor: testCertificate(0)),
    DeviceTrust(origin: "https://other.example.invalid", installationID: f.trust.installationID),
  ]
  for trust in changed {
    let next = DeviceController(
      trust: trust, link: f.link, vault: f.vault, readings: f.readings.input())
    await next.restore()
    #expect(next.problem == .changed)
    #expect(next.savedOrigin == f.trust.origin)
    #expect(!next.matchesRegistration)
    next.inspect(f.limits)
    #expect(!next.canPrepare(f.limits))
    await next.prepare(f.limits, consent: true)
    #expect(!next.active)
  }
  #expect(f.link.proposals == 1)
  #expect(await f.vault.load() == record)
}
