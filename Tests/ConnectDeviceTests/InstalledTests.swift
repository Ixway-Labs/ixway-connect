import Foundation
import Testing

@testable import ConnectDeviceControl
@testable import ConnectReport

@Test func installedVerifiesTheExactIssuedPoint() throws {
  let issuer = InstalledFixtureIssuer()
  let point = try syntheticLeaf(1).point
  let leaf = try issuer.certificate(for: point)
  let registration = try ChannelRegistration(point: point, root: issuer.certificate()) { _, _ in
    throw EnrollmentError.denied
  }
  #expect(try registration.check(leaf.base64url) == leaf)
  let unrelated = try InstalledFixtureIssuer().certificate(for: point)
  #expect(throws: EnrollmentError.untrustedPeer) { try registration.check(unrelated.base64url) }
}

@Test @MainActor func installedRequiresIndependentOwnerDecisions() async throws {
  let f = try InstalledScenario()
  let d = f.device
  d.inspect(DeviceBudget())
  await d.prepare(DeviceBudget(), consent: false)
  #expect(d.problem == .noConsent)
  #expect(await f.child.operations.isEmpty)
  #expect(await f.memory.load() == nil)

  await f.start()
  #expect(d.review != nil)
  #expect(await f.child.operations == ["hello", "prepare"])
  await f.gateway.set(.wait)
  await d.finish()
  #expect(d.problem == .approvalPending)
  #expect(d.handoff == nil)
  #expect(await f.child.operations == ["hello", "prepare", "certification"])
  await f.gateway.set(.allow)
  await d.finish()
  let h = try #require(d.handoff)
  let first = try #require(d.inventory)
  #expect(d.account == f.gateway.owner)
  #expect(h.session.receipt == (await f.child.receipt))
  #expect(
    await f.child.operations == [
      "hello", "prepare", "certification", "certification", "install", "session",
    ])
  #expect(!h.currentSession(receipt: h.session.receipt))
  #expect(d.inventoryDelivery == .local)
  d.publish(consent: false)
  #expect(d.problem == .noConsent)
  #expect(await f.gateway.requested == 0)
  #expect(await f.gateway.exchanges.isEmpty)

  d.publish(consent: true)
  #expect(d.inventoryDelivery == .pending)
  #expect(h.currentSession(receipt: h.session.receipt))
  #expect(!h.currentSession(receipt: h.session.receipt + Data([0])))
  #expect(!f.link.current(receipt: h.session.receipt, attempt: UUID()))
  d.sendFreshInventory()
  try await f.waitFor { d.inventoryDelivery != .pending }
  #expect(d.inventoryDelivery == .acknowledged(first.sequence))
  #expect(await f.gateway.exchanges == [first.inventory])
  d.sendFreshInventory()
  try await f.waitFor { d.inventoryDelivery != .pending }
  #expect(d.inventoryDelivery == .acknowledged(first.sequence + 1))
  #expect(await f.gateway.exchanges.count == 2)
  #expect(await f.gateway.requested == 2)
  #expect(h.state == .paused)
  #expect(!h.deploymentBound)
  #expect(!h.allowsNewWork(identity: Data()))
  let signals = f.link.signals(identity: Data(), attempt: h.attempt)
  #expect(!signals.authorityCurrent)
  #expect(!signals.reconciled)
  d.resumeWhenIdle()
  #expect(d.problem == .noWorker)
  d.drain()
  try await f.waitFor { await f.child.operations.contains("drain") }
  d.pause()
  try await f.waitFor { await f.child.operations.contains("pause") }
  #expect(!((await f.child.operations).contains("inventory")))
  let connection = try #require(await f.child.connections.first)
  d.stop()
  #expect(!h.currentSession(receipt: h.session.receipt))
  #expect(!connection.active())
  #expect(!d.active)
}

@Test(arguments: [InstalledChild.Behavior.serving, .wrongSignature, .wrongDigest, .unavailable])
@MainActor func installedRejectsUnexpectedChild(_ mode: InstalledChild.Behavior) async throws {
  let f = try InstalledScenario(mode)
  await f.start()
  await f.device.finish()
  #expect(f.device.problem != nil)
  #expect(f.device.handoff == nil)
  #expect(!f.device.active)
  #expect(await f.gateway.requested == 0)
  let connection = try #require(await f.child.connections.first)
  #expect(!connection.active())
  let operations = await f.child.operations
  #expect(
    operations.last
      == (mode == .serving
        ? "hello"
        : mode == .wrongSignature ? "certification" : mode == .wrongDigest ? "install" : "session"))
}

@Test(arguments: [InstalledGateway.Response.refuse, .wrongPoint])
@MainActor func installedRefusesBeforeCertificateInstall(_ mode: InstalledGateway.Response)
  async throws
{
  let f = try InstalledScenario()
  await f.gateway.set(mode)
  await f.start()
  await f.device.finish()
  #expect(f.device.problem == (mode == .refuse ? .denied : .unknown))
  #expect(f.device.handoff == nil)
  #expect(await f.child.operations == ["hello", "prepare", "certification"])
  #expect(await f.gateway.certificationCount == 1)
  #expect(await f.gateway.requested == 0)
}

@Test @MainActor func installedCancelsDuringWorkerInstall() async throws {
  let f = try InstalledScenario(.holdInstall)
  await f.start()
  let action = Task { await f.device.finish() }
  try await f.waitFor { await f.child.waiting }
  f.device.stop()
  #expect(f.device.problem == .unknown)
  let connection = try #require(await f.child.connections.first)
  #expect(!connection.active())
  await f.child.release()
  await action.value
  #expect(f.device.handoff == nil)
  #expect(await f.child.operations.last == "install")
  #expect(await f.gateway.requested == 0)
}

@Test(arguments: [InstalledGateway.Response.wrongReceipt, .refuseReport])
@MainActor func installedNeverRetriesMissingAcknowledgement(_ mode: InstalledGateway.Response)
  async throws
{
  let f = try InstalledScenario()
  let h = try await f.pair()
  await f.gateway.set(mode)
  f.device.publish(consent: true)
  try await f.waitFor { f.device.inventoryDelivery != .pending }
  #expect(!h.currentSession(receipt: h.session.receipt))
  f.device.check()
  #expect(!f.device.active)
  #expect(f.device.inventoryDelivery == (mode == .wrongReceipt ? .uncertain : .refused))
  f.device.sendFreshInventory()
  f.device.publish(consent: true)
  #expect(await f.gateway.exchanges.count == 1)
  #expect(await f.gateway.requested == 1)
}

@Test(arguments: [InstalledGateway.Response.holdChallenge, .holdReport])
@MainActor func installedFencesOutstandingPublication(_ mode: InstalledGateway.Response)
  async throws
{
  let f = try InstalledScenario()
  let h = try await f.pair()
  await f.gateway.set(mode)
  f.device.publish(consent: true)
  try await f.waitFor { await f.gateway.waiting }
  #expect(f.device.inventoryDelivery == .pending)
  for _ in 0..<5 { f.device.sendFreshInventory() }
  #expect(await f.gateway.requested == 1)
  if mode == .holdChallenge { f.device.stop() } else { f.device.pause() }
  #expect(!h.currentSession(receipt: h.session.receipt))
  #expect(f.device.inventoryDelivery == .uncertain)
  f.device.check()
  #expect(!f.device.active)
  await f.start()
  #expect(!f.device.active)
  #expect(await f.child.connections.count == 1)
  await f.gateway.release()
  if mode == .holdReport { try await f.waitFor { await f.gateway.completed == 1 } }
  await f.gateway.set(.allow)
  // A new local action can start only after the canceled sender releases
  // its slot. A late response cannot reopen either receipt.
  try await f.waitFor {
    await f.start()
    return f.device.review != nil
  }
  await f.device.finish()
  let updated = try #require(f.device.handoff)
  #expect(updated.session.sessionGeneration == h.session.sessionGeneration + 1)
  #expect(!h.currentSession(receipt: h.session.receipt))
  #expect(f.device.inventoryDelivery == .local)
  #expect(await f.gateway.exchanges.count == (mode == .holdReport ? 1 : 0))
  let first = try #require(await f.child.connections.first)
  first.lateClose()
  f.link.withdraw(.stopped, attempt: h.attempt)
  await Task.yield()
  #expect(f.link.current(receipt: updated.session.receipt, attempt: updated.attempt))
  #expect(!updated.currentSession(receipt: updated.session.receipt))
  f.device.stop()
}

@Test @MainActor func installedLosesAuthorityOnChildExit() async throws {
  let f = try InstalledScenario()
  let h = try await f.pair()
  f.device.publish(consent: true)
  try await f.waitFor { f.device.inventoryDelivery != .pending }
  let connection = try #require(await f.child.connections.first)
  connection.close()
  #expect(!h.currentSession(receipt: h.session.receipt))
  f.device.check()
  #expect(!f.device.active)
  #expect(f.device.problem == .expired)
}

@Test @MainActor func installedPollsAndRetiresStaleChild() async throws {
  let f = try InstalledScenario(.lostStatus)
  let h = try await f.pair()
  try await f.waitFor { !f.link.current(receipt: h.session.receipt, attempt: h.attempt) }
  #expect(await f.child.operations.last == "status")
  f.device.check()
  #expect(f.device.problem == .expired)
  #expect(!f.device.active)
}

private final class TestClock: @unchecked Sendable {
  private let lock = NSLock()
  private var time = ContinuousClock.now
  func read() -> ContinuousClock.Instant { lock.withLock { time } }
  func advance(_ interval: Duration) { lock.withLock { time += interval } }
}

@Test @MainActor func installedExpiryLatchesBeforeNextPoll() async throws {
  let clock = TestClock()
  let authority = InstalledAuthority(clock: { clock.read() })
  let f = try InstalledScenario(authority: authority)
  let h = try await f.pair()
  let connection = try #require(await f.child.connections.first)
  clock.advance(.seconds(6))
  #expect(!f.link.current(receipt: h.session.receipt, attempt: h.attempt))
  #expect(!connection.active())
  clock.advance(.seconds(-6))
  #expect(!f.link.current(receipt: h.session.receipt, attempt: h.attempt))
  f.device.publish(consent: true)
  #expect(await f.gateway.requested == 0)
  f.device.check()
  #expect(!f.device.active)
}
