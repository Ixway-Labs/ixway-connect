import Foundation
import Testing

@testable import ConnectDeviceControl
@testable import ConnectReport

/// Synthetic decisions only. No reads of real devices, workers or network.
private final class LocalReview: RuntimeReview, @unchecked Sendable {
  let digest = String(repeating: "e", count: 64)
  let boot = UUID()
  private let lock = NSLock()
  private var time = ContinuousClock.now
  private var permitted = true
  private var canWithdraw = true
  func rejectWithdrawal() { lock.withLock { canWithdraw = false } }
  private var actions = [String]()
  var history: [String] { lock.withLock { actions } }

  func read() -> ContinuousClock.Instant { lock.withLock { time } }
  func advance(_ seconds: Int) { lock.withLock { time += .seconds(seconds) } }
  func deny() { lock.withLock { permitted = false } }

  func plan(session: DeviceSession, policy: ApprovedPolicy, inventorySHA256: String) throws
    -> RuntimePlan
  {
    try RuntimePlan(
      digest: digest, directory: "/test/owned", stage: "/test/stage", port: 45308,
      inventorySHA256: inventorySHA256, policySHA256: policy.sha256,
      receiptSHA256: sha256(session.receipt))
  }

  func current(_ plan: RuntimePlan, action: RuntimeAction, session: DeviceSession) -> Bool {
    lock.withLock {
      permitted && plan.digest == digest && plan.receiptSHA256 == sha256(session.receipt)
    }
  }

  func deployment(for plan: RuntimePlan, policy: ApprovedPolicy, residentBytes: Int64) throws
    -> ReviewedDeployment
  {
    #expect(residentBytes == 450_000_000)
    return try ReviewedDeployment(
      policy: policy, expectedPolicySHA256: plan.policySHA256, runtimeBootID: boot,
      deploymentID: "synthetic", desiredGeneration: 1, revisionSHA256: RuntimePlan.revisionSHA256,
      evidenceSHA256: String(repeating: "a", count: 64), validUntilMS: nowMS() + 600_000,
      memoryRequired: RuntimePlan.estimatedBytes)
  }

  func signals(plan: RuntimePlan, identity: Data) -> DeviceSignals {
    lock.withLock {
      DeviceSignals(personalContention: false, authorityCurrent: permitted, reconciled: permitted)
    }
  }

  func publish(_ sample: ReportBundle, plan: RuntimePlan, identity: Data, manual: Bool) -> Bool {
    lock.withLock {
      actions.append(manual ? "manual" : "sample")
      return permitted && sample.reason == .idle && sample.availability != nil
    }
  }

  func withdraw(receipt: Data, reason: DeviceWithdrawal) -> Bool {
    return lock.withLock {
      actions.append("withdraw")
      return canWithdraw
    }
  }
}

@MainActor private func commission(
  _ review: LocalReview, _ mode: InstalledChild.Behavior = .runtime
) async throws -> InstalledScenario {
  let f = try InstalledScenario(
    mode, authority: InstalledAuthority(clock: review.read), runtime: review)
  let h = try await f.pair()
  #expect(h.state == .paused)
  #expect(!h.deploymentBound)
  f.device.publish(consent: true)
  try await f.waitFor { f.device.inventoryDelivery != .pending }
  try #require(f.device.inventoryDelivery == .acknowledged(1))
  return f
}

@Test @MainActor func runtimeNeedsAnExactPlanAndSeparateOwnerChoices() async throws {
  let source = LocalReview()
  let f = try await commission(source)
  let d = f.device
  let h = try #require(d.handoff)
  let digest = source.digest
  await d.prepareRuntime(.install(digest), consent: true)
  #expect(d.runtimeStep == .inactive)
  #expect(d.problem == .runtimeReview)
  await d.prepareRuntime(.preview)
  let plan = try #require(d.runtimePlan)
  let report = try #require(await f.gateway.exchanges.first)
  #expect(plan.inventorySHA256 == sha256(report))
  #expect(d.runtimeStep == .reviewed)
  await d.prepareRuntime(.install(digest))
  #expect(d.problem == .noConsent)
  await d.prepareRuntime(.install(String(repeating: "c", count: 64)), consent: true)
  #expect(d.runtimeStep == .reviewed)
  #expect(await !f.child.operations.contains("apply"))
  await d.prepareRuntime(.install(digest), consent: true)
  #expect(d.runtimeStep == .installed)
  await d.prepareRuntime(.load(digest))
  #expect(d.problem == .noConsent)
  #expect(await !f.child.operations.contains("load"))
  await d.prepareRuntime(.load(digest), consent: true)
  #expect(d.runtimeStep == .loaded)
  await d.prepareRuntime(.doctor)
  let resident = try #require(d.residentBytes)
  #expect(resident == 450_000_000)
  #expect(d.runtimeStep == .checked)
  #expect(d.proposedDeployment == nil)
  await d.prepareRuntime(.bind(digest), consent: true)
  #expect(!h.deploymentBound)
  #expect(await !f.child.operations.contains("bind"))

  let deployment = try source.deployment(for: plan, policy: h.policy, residentBytes: resident)
  await f.gateway.approve(deployment.identity)
  d.sendFreshInventory()
  try await f.waitFor { d.inventoryDelivery != .pending }
  let proposal = try #require(d.proposedDeployment)
  #expect(proposal.identity == deployment.identity)
  await d.prepareRuntime(.bind(digest), consent: true)
  #expect(!h.deploymentBound)
  await d.prepareRuntime(.bind(proposal.digest), consent: true)
  #expect(d.runtimeStep == .bound)
  #expect(h.state == .paused)
  #expect(h.reviewedIdentity == proposal.identity)
  #expect(await !f.child.operations.contains("resume"))
  try await f.waitFor {
    f.link.signals(identity: proposal.identity, attempt: h.attempt).authorityCurrent
  }
  d.resumeWhenIdle()
  #expect(h.state == .waiting)
  d.check()
  try await f.waitFor { h.state == .offering }
  #expect(h.state == .offering)
  #expect(source.history.last == "manual")
  d.pause()
  #expect(h.state == .paused)
  #expect(source.history.last == "withdraw")
  #expect(!h.allowsNewWork(identity: proposal.identity))
  source.deny()
  d.resumeWhenIdle()
  #expect(h.state != .offering)
  d.stop()
  #expect(!d.active)
  #expect(d.runtimePlan == nil)
  let operations = await f.child.operations
  for action in ["preview", "apply", "load", "doctor", "bind", "resume"] {
    #expect(operations.filter { $0 == action }.count == 1)
  }
}

@Test @MainActor func runtimeRejectsChangedCapabilitiesAndPlan() async throws {
  for behavior in [InstalledChild.Behavior.badCapability, .healthy] {
    let scenario = try InstalledScenario(behavior, runtime: LocalReview())
    await scenario.start()
    await scenario.device.finish()
    #expect(scenario.device.handoff == nil)
    #expect(!scenario.device.active)
    #expect(await !scenario.child.operations.contains("preview"))
  }
  for behavior in [InstalledChild.Behavior.badPlan, .drift] {
    let f = try await commission(LocalReview(), behavior)
    await f.device.prepareRuntime(.preview)
    #expect(f.device.problem == .runtimeUnknown)
    #expect(!f.device.active)
    #expect(f.device.runtimePlan == nil)
    #expect(await !f.child.operations.contains("apply"))
  }
}

@Test @MainActor func runtimeChecksTheBoundedUnpublishedInstallAndNeverRetries() async throws {
  for outcome in ["pause", "drain", "stop", "deadline", "signal", "ok"] {
    let review = LocalReview()
    let f = try await commission(review, .holdApply)
    let d = f.device
    let h = try #require(d.handoff)
    await d.prepareRuntime(.preview)
    let action = Task {
      await d.prepareRuntime(.install(review.digest), consent: true)
    }
    try await f.waitFor { await f.child.waiting }
    review.advance(22)
    d.check()
    #expect(d.active)
    #expect(h.state == .paused)
    #expect(!h.allowsNewWork(identity: Data()))
    d.sendFreshInventory()
    #expect(await f.gateway.exchanges.count == 1)
    switch outcome {
    case "pause": d.pause()
    case "drain": d.drain()
    case "stop": d.stop()
    case "deadline": review.advance(50)
    case "signal": review.deny()
    default: break
    }
    if ["pause", "drain", "stop"].contains(outcome) {
      #expect(!d.active)
      #expect(d.problem == .runtimeUnknown)
      #expect(await !f.child.connections[0].active())
    }
    await f.child.release()
    await action.value
    d.check()
    #expect(d.active == (outcome == "ok"))
    if outcome == "ok" {
      #expect(d.runtimeStep == .installed)
      review.advance(6)
      d.check()
      #expect(!d.active)
    }
    #expect(await f.child.operations.filter { $0 == "apply" }.count == 1)
    #expect(await !f.child.operations.contains("load"))
  }
}

@Test func runtimeRequiresBoundedLocalDisclosures() throws {
  let digest = String(repeating: "1", count: 64)
  for path in [
    "/", "../external", "/stage/../new", "/stage/child", "/private\nfolder", "/tmp//folder",
  ] {
    #expect(throws: EnrollmentError.invalidPolicy) {
      try RuntimePlan(
        digest: digest, directory: path, stage: "/stage", port: 40001,
        inventorySHA256: digest, policySHA256: digest, receiptSHA256: digest)
    }
  }
}

@MainActor private func prepareForBind(_ review: LocalReview) async throws -> (
  InstalledScenario, Data, String
) {
  let f = try await commission(review)
  let d = f.device
  let h = try #require(d.handoff)
  await d.prepareRuntime(.preview)
  await d.prepareRuntime(.install(review.digest), consent: true)
  await d.prepareRuntime(.load(review.digest), consent: true)
  await d.prepareRuntime(.doctor)
  let plan = try #require(d.runtimePlan)
  let remote = try review.deployment(
    for: plan, policy: h.policy, residentBytes: #require(d.residentBytes))
  await f.gateway.approve(remote.identity)
  d.sendFreshInventory()
  try await f.waitFor { d.inventoryDelivery != .pending }
  let proposed = try #require(d.proposedDeployment)
  return (f, proposed.identity, proposed.digest)
}

@MainActor private func bindForTest(_ review: LocalReview) async throws -> (InstalledScenario, Data)
{
  let (f, identity, digest) = try await prepareForBind(review)
  let d = f.device
  let h = try #require(d.handoff)
  await d.prepareRuntime(.bind(digest), consent: true)
  try #require(h.deploymentBound)
  try await f.waitFor { f.link.signals(identity: identity, attempt: h.attempt).authorityCurrent }
  return (f, identity)
}

@Test @MainActor func withdrawalFencesLateAcknowledgement() async throws {
  for mode in ["pause", "drain", "stop", "denied", "pressure", "lostChild"] {
    let reviewer = LocalReview()
    let (f, identity) = try await bindForTest(reviewer)
    let d = f.device
    let h = try #require(d.handoff)
    await f.child.delayNext("resume")
    d.resumeWhenIdle()
    d.check()
    try await f.waitFor { await f.child.waiting }
    switch mode {
    case "pause": d.pause()
    case "drain": d.drain()
    case "stop": d.stop()
    case "denied": reviewer.deny()
    case "pressure": f.readings.pressure = false
    default: await f.child.connections[0].close()
    }
    #expect(!h.allowsNewWork(identity: identity))
    d.check()
    await f.child.release()
    await Task.yield()
    d.resumeWhenIdle()
    d.check()
    #expect(!h.allowsNewWork(identity: identity))
    #expect(await f.child.operations.filter { $0 == "resume" }.count == 1)
    #expect(await !f.child.operations.contains("sample"))
    d.stop()
  }
}

@Test @MainActor func installConsentLossRetiresWorkerBeforeReply() async throws {
  let reviewer = LocalReview()
  let f = try await commission(reviewer, .holdApply)
  let d = f.device
  await d.prepareRuntime(.preview)
  let action = Task { await d.prepareRuntime(.install(reviewer.digest), consent: true) }
  try await f.waitFor { await f.child.waiting }
  reviewer.deny()
  reviewer.advance(35)
  d.check()
  #expect(!d.active)
  #expect(await !f.child.connections[0].active())
  #expect(reviewer.history.last == "withdraw")
  await f.child.release()
  await action.value
  #expect(!d.active)
  #expect(d.problem == .runtimeUnknown)
  #expect(await !f.child.operations.contains("load"))
  #expect(await !f.child.operations.contains("bind"))
  #expect(await !f.child.operations.contains("resume"))
  d.stop()
}

@Test @MainActor func workerRefusalNeverOpensAdmission() async throws {
  let reviewer = LocalReview()
  let (f, identity) = try await bindForTest(reviewer)
  let d = f.device
  let h = try #require(d.handoff)
  await f.child.denyNext("resume")
  d.resumeWhenIdle()
  d.check()
  try await f.waitFor { await !f.child.connections[0].active() }
  #expect(!h.allowsNewWork(identity: identity))
  #expect(h.state != .offering)
  d.check()
  #expect(!d.active)
  #expect(!h.allowsNewWork(identity: identity))
  #expect(await f.child.operations.filter { $0 == "resume" }.count == 1)
  d.stop()
}

@Test @MainActor func delayedWorkerAcknowledgementsDoNotOverlap() async throws {
  let reviewer = LocalReview()
  let (f, identity) = try await bindForTest(reviewer)
  let d = f.device
  let h = try #require(d.handoff)
  await f.child.delayNext("resume")
  d.resumeWhenIdle()
  d.check()
  try await f.waitFor { await f.child.waiting }
  #expect(h.state != .offering, "Resume remains pending until the worker confirms it")
  #expect(!h.allowsNewWork(identity: identity), "A pending decision cannot admit work")
  // Simulate the next local timer tick while the worker reply is still withheld.
  d.check()
  #expect(d.active)
  #expect(h.state == .confirming)
  await f.child.release()
  try await f.waitFor { h.state == .offering }
  #expect(h.allowsNewWork(identity: identity))
  await f.child.delayNext("sample")
  d.check()
  try await f.waitFor { await f.child.waiting }
  d.check()
  #expect(d.active)
  #expect(await f.child.operations.filter { $0 == "resume" }.count == 1)
  #expect(await f.child.operations.filter { $0 == "sample" }.count == 1)
  f.readings.idle = false
  d.check()
  await f.child.release()
  #expect(!h.allowsNewWork(identity: identity))
  d.stop()
}

@Test @MainActor func inventoryStaysCurrentDuringInstall() async throws {
  let reviewer = LocalReview()
  let f = try await commission(reviewer, .holdApply)
  let d = f.device
  await d.prepareRuntime(.preview)
  let action = Task { await d.prepareRuntime(.install(reviewer.digest), consent: true) }
  try await f.waitFor { await f.child.waiting }
  #expect(d.inventoryDelivery != .expired, "The inventory has not expired")
  await f.child.release()
  await action.value
  d.stop()
}

@Test @MainActor func reauthorizeAfterQueueingResume() async throws {
  let reviewer = LocalReview()
  let (f, _) = try await bindForTest(reviewer)
  let d = f.device
  d.resumeWhenIdle()
  d.check()
  reviewer.deny()
  try await f.waitFor { await !f.child.connections[0].active() }
  let attempts = await f.child.operations.filter { $0 == "resume" }.count
  #expect(attempts == 0, "Recheck local authority before queued resume")
  d.stop()
}
