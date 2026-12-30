import Foundation
import Testing

@testable import ConnectDeviceControl
@testable import ConnectReport

/// Local decisions for a single in-memory test site. No model or network.
private final class IdleSite: IdleRuntimeReview, @unchecked Sendable {
  private let lock = NSLock()
  private var instant = ContinuousClock.now
  private var observation = DeviceSignals(
    personalContention: false, authorityCurrent: true, reconciled: true)
  private var path = "/test/offline"
  private var request: IdleRequest?
  private var confirmation: IdleConfirmation?
  private let boot = UUID()
  private var reports = [Bool]()
  private let expires = nowMS() + 800_000

  var pending: IdleRequest? { lock.withLock { request } }
  var publications: [Bool] { lock.withLock { reports } }
  func read() -> ContinuousClock.Instant { lock.withLock { instant } }
  func advance(_ seconds: Int) { lock.withLock { instant += .seconds(seconds) } }
  func changePath() { lock.withLock { path += "-changed" } }
  func observe(_ signal: DeviceSignals) { lock.withLock { observation = signal } }

  func plan(session: DeviceSession, policy: ApprovedPolicy, inventorySHA256: String) throws
    -> RuntimePlan
  {
    try RuntimePlan(
      digest: String(repeating: "e", count: 64), directory: lock.withLock { path },
      stage: "/test/stage", port: 46125, inventorySHA256: inventorySHA256,
      policySHA256: policy.sha256, receiptSHA256: sha256(session.receipt))
  }

  func current(_ plan: RuntimePlan, action: RuntimeAction, session: DeviceSession) -> Bool {
    lock.withLock { path == plan.directory && observation.authorityCurrent }
      && session.current && sha256(session.receipt) == plan.receiptSHA256
  }

  func preparationSignals(plan: RuntimePlan, session: DeviceSession) -> DeviceSignals {
    lock.withLock { observation }
  }

  func confirmation(for request: IdleRequest) -> IdleConfirmation? {
    lock.withLock {
      self.request = request
      return confirmation
    }
  }

  func approve(_ confirmation: IdleConfirmation?) {
    lock.withLock { self.confirmation = confirmation }
  }

  func deployment(for plan: RuntimePlan, policy: ApprovedPolicy, residentBytes: Int64) throws
    -> ReviewedDeployment
  {
    #expect(residentBytes == 450_000_000)
    return try ReviewedDeployment(
      policy: policy, expectedPolicySHA256: plan.policySHA256, runtimeBootID: boot,
      deploymentID: "measured", desiredGeneration: 1, revisionSHA256: RuntimePlan.revisionSHA256,
      evidenceSHA256: String(repeating: "a", count: 64), validUntilMS: expires,
      memoryRequired: RuntimePlan.estimatedBytes)
  }

  func signals(plan: RuntimePlan, identity: Data) -> DeviceSignals {
    lock.withLock { observation }
  }

  func publish(_ sample: ReportBundle, plan: RuntimePlan, identity: Data, manual: Bool) -> Bool {
    lock.withLock {
      reports.append(manual)
      return confirmation?.identitySHA256 == sha256(identity)
        && sample.reason == .idle && sample.availability != nil
    }
  }

  func withdraw(receipt: Data, reason: DeviceWithdrawal) -> Bool { true }
}

private func idleChoices(activate: Bool = true) -> IdleChoices {
  var choices = IdleChoices()
  choices.install = true
  choices.licenses = true
  choices.loopback = true
  choices.storage = true
  choices.launch = true
  choices.load = true
  choices.refresh = true
  choices.bind = activate
  choices.offer = activate
  return choices
}

@MainActor private func idleScenario(_ site: IdleSite, _ mode: InstalledChild.Behavior = .runtime)
  async throws -> (InstalledScenario, DeviceHandoff, RuntimePlan)
{
  let scene = try InstalledScenario(
    mode, authority: InstalledAuthority(clock: site.read), runtime: site, sessionMS: 899_000,
    clock: site.read)
  scene.readings.idle = false
  let d = scene.device
  let handoff = try await scene.pair()
  d.publish(consent: true)
  try await scene.waitFor { d.inventoryDelivery != .pending }
  try #require(d.inventoryDelivery == .acknowledged(1))
  d.describeRuntime()
  let plan = try #require(d.idlePlan)
  #expect(await !scene.child.operations.contains("preview"))
  return (scene, handoff, plan)
}

@Test @MainActor func deferredRuntimeNeedsEveryChoiceAndTheOriginalPlan() async throws {
  let site = IdleSite()
  let (scene, _, plan) = try await idleScenario(site)
  let d = scene.device
  for key in [
    \IdleChoices.install, \.licenses, \.loopback, \.storage, \.launch, \.load,
    \.refresh, \.bind, \.offer,
  ] {
    var incomplete = idleChoices()
    incomplete[keyPath: key] = false
    d.queueRuntime(plan, choices: incomplete)
    #expect(d.problem == .noConsent)
    #expect(d.idleStage == nil)
  }
  await d.prepareRuntime(.preview)
  site.changePath()
  d.queueRuntime(plan, choices: idleChoices())
  #expect(d.problem == .runtimeReview)
  #expect(d.idlePlan == nil)
  #expect(d.idleStage == nil)
  #expect(await !scene.child.operations.contains("preview"))
  #expect(await scene.gateway.exchanges.count == 1)
  d.stop()
}

@Test @MainActor func oneIdleWindowNeedsAnIndependentDecisionForTheMeasuredBoot() async throws {
  let site = IdleSite()
  let (scene, handoff, plan) = try await idleScenario(site)
  let d = scene.device
  d.queueRuntime(plan, choices: idleChoices())
  for second in stride(from: 2, through: 600, by: 2) {
    site.advance(2)
    try #require(await scene.link.poll(attempt: handoff.attempt))
    scene.readings.idle = second >= 600
    d.check()
    if second < 600 {
      try #require(d.idleStage == .waiting && handoff.state == .paused)
      try #require(await !scene.child.operations.contains("preview"))
      try #require(await scene.gateway.exchanges.count == 1)
    }
  }
  try await scene.waitFor { site.pending != nil || !d.active }
  let request = try #require(site.pending)
  #expect(request.plan == plan)
  #expect(request.ownerID == d.account)
  #expect(request.residentBytes == 450_000_000)
  #expect(d.idleStage == .awaitingApproval)
  #expect(handoff.state == .paused)
  #expect(await scene.gateway.exchanges.count == 2)
  #expect(await !scene.child.operations.contains("bind"))
  let deployment = try site.deployment(
    for: plan, policy: handoff.policy, residentBytes: request.residentBytes)
  await scene.gateway.approve(deployment.identity)
  d.check()
  #expect(await !scene.child.operations.contains("bind"))
  site.approve(
    IdleConfirmation(
      request: request, identitySHA256: sha256(deployment.identity),
      validUntilMS: handoff.session.expiresAtMS - 1))
  try await scene.waitFor { d.idleStage == .offered || !d.active }
  try #require(d.idleStage == .offered)
  #expect(handoff.state == .offering)
  #expect(handoff.reviewedIdentity == deployment.identity)
  #expect(await scene.gateway.exchanges.count == 3)
  #expect(site.publications == [true])
  d.pause()
  d.resumeWhenIdle()
  d.check()
  #expect(handoff.state == .paused)
  d.stop()
  let seen = await scene.child.operations
  for action in ["preview", "apply", "load", "doctor", "bind", "resume"] {
    #expect(seen.filter { $0 == action }.count == 1)
  }
}

@Test @MainActor func preparingOnlyNeverBindsOrOffers() async throws {
  let site = IdleSite()
  let (scene, handoff, plan) = try await idleScenario(site)
  let d = scene.device
  d.queueRuntime(plan, choices: idleChoices(activate: false))
  scene.readings.idle = true
  d.check()
  d.check()
  try await scene.waitFor { d.idleStage == .prepared || !d.active }
  #expect(d.idleStage == .prepared)
  #expect(handoff.state == .paused)
  d.queueRuntime(plan, choices: idleChoices())
  d.resumeWhenIdle()
  d.sendFreshInventory()
  d.check()
  #expect(await scene.gateway.exchanges.count == 2)
  #expect(site.pending == nil && site.publications.isEmpty)
  #expect(await !scene.child.operations.contains("bind"))
  d.stop()
}

@Test @MainActor func idleWaitCannotSurviveWithdrawalExpiryOrLossOfAuthority() async throws {
  for event in ["pause", "drain", "stop", "expired", "missed", "clock", "missing", "revoked"] {
    let site = IdleSite()
    let (scene, _, plan) = try await idleScenario(site)
    let d = scene.device
    d.queueRuntime(plan, choices: idleChoices())
    d.check()
    switch event {
    case "pause": d.pause()
    case "drain": d.drain()
    case "stop": d.stop()
    case "expired": site.advance(900)
    case "missed": site.advance(6)
    case "clock": site.advance(-1)
    case "missing":
      site.observe(DeviceSignals(personalContention: nil, authorityCurrent: true, reconciled: true))
    default:
      site.observe(
        DeviceSignals(personalContention: false, authorityCurrent: false, reconciled: true))
    }
    scene.readings.idle = true
    d.check()
    #expect(!d.active && d.idleChoices == nil)
    #expect(await scene.gateway.exchanges.count == 1)
    #expect(await !scene.child.operations.contains("preview"))
  }
}

@Test @MainActor func preparationLosesIdleClearanceDuringTheFirstRefresh() async throws {
  let site = IdleSite()
  let (scene, _, plan) = try await idleScenario(site)
  let d = scene.device
  d.queueRuntime(plan, choices: idleChoices())
  await scene.gateway.set(.holdReport)
  scene.readings.idle = true
  d.check()
  try await scene.waitFor { await scene.gateway.waiting }
  scene.readings.pressure = false
  d.check()
  #expect(!d.active)
  #expect(d.inventoryDelivery == .uncertain)
  await scene.gateway.release()
  d.check()
  #expect(await !scene.child.operations.contains("preview"))
  #expect(site.publications.isEmpty)
}

@Test @MainActor func latePreparationCannotContinueOrReopenTheSession() async throws {
  for action in ["preview", "apply", "load", "doctor"] {
    let site = IdleSite()
    let (scene, handoff, plan) = try await idleScenario(site)
    let d = scene.device
    await scene.child.delayNext(action)
    d.queueRuntime(plan, choices: idleChoices())
    scene.readings.idle = true
    d.check()
    try await scene.waitFor { await scene.child.waiting }
    scene.readings.idle = false
    d.check()
    #expect(!d.active)
    #expect(d.problem == .runtimeUnknown)
    await scene.child.release()
    scene.readings.idle = true
    d.check()
    let operations = await scene.child.operations
    #expect(operations.last == action)
    #expect(operations.filter { $0 == action }.count == 1)
    #expect(handoff.state == .stopped)
    #expect(site.publications.isEmpty)
    #expect(await scene.gateway.exchanges.count == 2)
  }
}

@Test @MainActor func onlyFreshIndependentPostBootEvidenceCanBind() async throws {
  for fault in ["nonce", "owner", "memory", "expiry", "identity", "gateway", "timedOut"] {
    let site = IdleSite()
    let (scene, handoff, plan) = try await idleScenario(site)
    let d = scene.device
    d.queueRuntime(plan, choices: idleChoices())
    scene.readings.idle = true
    d.check()
    try await scene.waitFor { site.pending != nil }
    let seen = try #require(site.pending)
    let approved = try site.deployment(
      for: plan, policy: handoff.policy, residentBytes: seen.residentBytes)
    if fault != "gateway" { await scene.gateway.approve(approved.identity) }
    let request = IdleRequest(
      nonce: fault == "nonce" ? UUID() : seen.nonce,
      ownerID: fault == "owner" ? UUID() : seen.ownerID, plan: plan,
      residentBytes: seen.residentBytes + (fault == "memory" ? 1 : 0))
    if fault == "timedOut" {
      for _ in 1...15 {
        site.advance(2)
        try #require(await scene.link.poll(attempt: handoff.attempt))
      }
    } else {
      site.approve(
        IdleConfirmation(
          request: request,
          identitySHA256: fault == "identity"
            ? String(repeating: "f", count: 64)
            : sha256(approved.identity),
          validUntilMS: fault == "expiry" ? nowMS() - 1 : handoff.session.expiresAtMS - 1))
    }
    try await scene.waitFor { !d.active }
    #expect(d.idleStage == nil)
    #expect(await scene.gateway.exchanges.count == (fault == "gateway" ? 3 : 2))
    #expect(await !scene.child.operations.contains("bind"))
    #expect(site.publications.isEmpty)
  }
}

@Test @MainActor func lossOfPostBootApprovalWhileBindingCannotOffer() async throws {
  for action in ["bind", "pause"] {
    let site = IdleSite()
    let (scene, handoff, plan) = try await idleScenario(site)
    let d = scene.device
    d.queueRuntime(plan, choices: idleChoices())
    scene.readings.idle = true
    d.check()
    try await scene.waitFor { site.pending != nil }
    let request = try #require(site.pending)
    let deployment = try site.deployment(
      for: plan, policy: handoff.policy, residentBytes: request.residentBytes)
    await scene.gateway.approve(deployment.identity)
    await scene.child.delayNext(action)
    site.approve(
      IdleConfirmation(
        request: request, identitySHA256: sha256(deployment.identity),
        validUntilMS: handoff.session.expiresAtMS - 1))
    try await scene.waitFor { await scene.child.waiting }
    site.approve(nil)
    await scene.child.release()
    try await scene.waitFor { !d.active }
    #expect(await !scene.child.operations.contains("resume"))
    #expect(site.publications.isEmpty)
    #expect(handoff.state == .stopped)
  }
}
