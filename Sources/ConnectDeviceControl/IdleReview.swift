import ConnectPreview
import ConnectReport
import Foundation
import Observation

/// These choices are never saved or applied to a replacement session.
/// The owner can prepare a runtime without ever connecting it.
package struct IdleChoices: Equatable, Sendable {
  package var install = false
  package var licenses = false
  package var loopback = false
  package var storage = false
  package var launch = false
  package var load = false
  package var refresh = false
  package var bind = false
  package var offer = false

  package init() {}
  package var ready: Bool {
    install && licenses && loopback && storage && launch && load && refresh && bind == offer
  }
}

package enum IdleStage: Equatable, Sendable {
  case waiting, refreshing, checking, installing, loading, measuring
  case awaitingApproval, confirming, connecting, arming, prepared, offered
}

/// A site must check a separate, authenticated owner decision for this
/// measured boot AND the current operator review. A pre-install choice,
/// status or desired-state response alone cannot supply this decision.
/// The site verifies both signatures, expiry, request nonce and withdrawal
/// independently on every call. This interface reads local evidence only.
package protocol IdleRuntimeReview: RuntimeReview {
  func preparationSignals(plan: RuntimePlan, session: DeviceSession) -> DeviceSignals
  func confirmation(for request: IdleRequest) -> IdleConfirmation?
}

package struct IdleRequest: Equatable, Sendable {
  package let nonce: UUID
  package let ownerID: UUID
  package let plan: RuntimePlan
  package let residentBytes: Int64
}

package struct IdleConfirmation: Equatable, Sendable {
  package let request: IdleRequest
  package let identitySHA256: String
  package let validUntilMS: Int64

  package init(request: IdleRequest, identitySHA256: String, validUntilMS: Int64) {
    self.request = request
    self.identitySHA256 = identitySHA256
    self.validUntilMS = validUntilMS
  }
}

/// Owns one foreground decision. There is no persisted queue or retry.
@MainActor @Observable final class IdleReview {
  let plan: RuntimePlan
  let choices: IdleChoices
  private(set) var stage: IdleStage = .waiting
  private let handoff: DeviceHandoff
  private let link: InstalledDeviceLink
  private let review: any IdleRuntimeReview
  private let readings: DeviceReadings
  private let clock: @Sendable () -> ContinuousClock.Instant
  private let sessionLimit: ContinuousClock.Instant
  private var last: ContinuousClock.Instant
  private var lastWall: Date
  private var approval: IdleConfirmation?
  private var consentDeadline: ContinuousClock.Instant?
  private var expires: ContinuousClock.Instant?
  private var closed = false
  private var task: Task<Void, Never>?

  init(
    plan: RuntimePlan, choices: IdleChoices, handoff: DeviceHandoff,
    link: InstalledDeviceLink, readings: DeviceReadings,
    clock: @escaping @Sendable () -> ContinuousClock.Instant = { .now }
  ) throws {
    guard choices.ready, handoff.state == .paused, !handoff.deploymentBound,
      let review = link.idleReview, let owner = handoff.session.approval,
      plan == (try link.localPlan(inventorySHA256: plan.inventorySHA256)),
      plan.receiptSHA256 == sha256(handoff.session.receipt),
      owner.ownerID != .zero
    else { throw EnrollmentError.noConsent }
    self.plan = plan
    self.choices = choices
    self.handoff = handoff
    self.link = link
    self.review = review
    self.readings = readings
    self.clock = clock
    let start = clock()
    last = start
    let startDate = Date()
    lastWall = startDate
    let remaining = handoff.session.expiresAtMS - Int64(startDate.timeIntervalSince1970 * 1000)
    guard (1...900_000).contains(remaining) else { throw EnrollmentError.expired }
    sessionLimit = start + .milliseconds(remaining)
  }

  var unfinished: Bool { stage != .offered && stage != .prepared }

  func cancel() {
    closed = true
    task?.cancel()
    task = nil
  }

  /// Keep the existing status heartbeat running while waiting. Once this
  /// idle interval ends, no future reading may start this job again.
  func check(failed: @escaping @MainActor (Error) -> Void) throws {
    guard unfinished else { return }
    if stage != .waiting {
      try requireIdle()
      return
    }
    switch try readiness() {
    case .active: return
    case .idle: break
    default: throw EnrollmentError.unavailable
    }
    try capacity(storage: true)
    stage = .refreshing
    task = Task { @MainActor [weak self] in
      guard let self, !closed else { return }
      defer { task = nil }
      do { try await perform() } catch { if !closed { failed(error) } }
    }
  }

  private func checkTime() throws {
    let now = clock()
    let wall = Date()
    guard !closed, !Task.isCancelled, now >= last, now < sessionLimit, wall >= lastWall,
      handoff.currentSession(receipt: handoff.session.receipt)
    else { throw EnrollmentError.stale }
    last = now
    lastWall = wall
    if let expires, now >= expires { throw EnrollmentError.expired }
    if let approval {
      guard let consentDeadline, now < consentDeadline,
        Double(approval.validUntilMS) > wall.timeIntervalSince1970 * 1000
      else { throw EnrollmentError.denied }
    }
  }

  private func readiness() throws -> AvailabilityReason {
    let session = handoff.session
    try checkTime()
    guard handoff.state == .paused || stage == .arming || stage == .offered
    else { throw EnrollmentError.stale }
    let signals = review.preparationSignals(plan: plan, session: session)
    guard signals.authorityCurrent, signals.reconciled, signals.personalContention == false
    else { throw EnrollmentError.denied }
    return try readings.readiness(session.policy, signals.personalContention)
  }

  private func capacity(storage: Bool) throws {
    let policy = handoff.session.policy
    let sample = try readings.inspect(policy)
    guard sample.local.policyFits == true,
      let bytes = sample.local.usableNowBytes, bytes >= RuntimePlan.estimatedBytes,
      let disk = sample.disclosure.inventory.resources.first?.freeStorageBytes.value,
      disk >= policy.minimumFreeStorageBytes,
      !storage || disk - policy.minimumFreeStorageBytes >= RuntimePlan.additionalFreeBytes
    else { throw EnrollmentError.invalidPolicy }
  }

  private func requireIdle() throws {
    guard try readiness() == .idle else { throw EnrollmentError.unavailable }
    if let approval, review.confirmation(for: approval.request) != approval {
      throw EnrollmentError.denied
    }
    // A synchronous site callback can return at or beyond a cutoff.
    try checkTime()
    if let approval, let consentDeadline {
      // Cap the encoded observation too. Preserve the earlier cutoff
      // when wall time and the continuous clock have advanced differently.
      let wall = Int64(Date().timeIntervalSince1970 * 1000)
      let time = clock()
      guard time >= last, time < consentDeadline else { throw EnrollmentError.expired }
      let parts = time.duration(to: consentDeadline).components
      let remainingMS = parts.seconds * 1000 + parts.attoseconds / 1_000_000_000_000_000
      let limit = min(approval.validUntilMS, wall + remainingMS)
      guard limit > wall else { throw EnrollmentError.expired }
      handoff.restrictAvailability(untilMS: limit)
    }
  }

  private func wait(until ready: () -> Bool) async throws {
    let limit = clock() + .seconds(6)
    while true {
      let available = ready()
      try requireIdle()
      guard clock() < limit else { throw EnrollmentError.expired }
      if available { return }
      try await Task.sleep(for: .milliseconds(100))
    }
  }

  private func sendInventory() async throws {
    try requireIdle()
    try handoff.sendFreshInventory()
    try await wait { link.delivery != .pending }
    guard case .acknowledged = link.delivery else { throw EnrollmentError.uncertain }
  }

  private func run(_ action: RuntimeAction, _ next: IdleStage) async throws {
    try await wait { link.pipeReady }
    if action == .install(plan.digest) || action == .load(plan.digest) {
      try capacity(storage: action == .install(plan.digest))
    }
    stage = next
    try await link.prepareRuntime(action, for: handoff, reviewed: plan)
    try requireIdle()
  }

  private func perform() async throws {
    try await wait { link.pipeReady }
    guard await link.poll(attempt: handoff.attempt) else { throw EnrollmentError.stale }
    try await sendInventory()
    try await run(.preview, .checking)
    try await run(.install(plan.digest), .installing)
    try await run(.load(plan.digest), .loading)
    // The load only requests one minute of residency. Leave margin for
    // latency, and check live residency independently at the worker.
    expires = clock() + .seconds(50)
    try await run(.doctor, .measuring)
    guard choices.bind && choices.offer else {
      stage = .prepared
      return
    }

    let decision = try await confirm()
    stage = .confirming
    try await sendInventory()
    guard let proposal = link.proposal(),
      sha256(proposal.identity) == decision.identitySHA256
    else { throw EnrollmentError.denied }
    try await run(.bind(decision.identitySHA256), .connecting)
    guard handoff.reviewedIdentity == proposal.identity else { throw EnrollmentError.denied }
    // Binding imposes a pause barrier. Wait for the worker to acknowledge
    // it before issuing this one manual resume. Never arm a later window.
    try await wait { link.pipeReady }
    stage = .arming
    try handoff.arm { [weak self] in
      guard let self, self.approval == decision,
        self.handoff.reviewedIdentity == proposal.identity,
        (try? self.requireIdle()) != nil
      else { return false }
      // Require the matching inventory through the first resume response.
      // The independent confirmation must remain current for every sample.
      return self.stage == .offered
        || (self.stage == .arming && self.link.matchesReceipt(proposal))
    }
    handoff.check()
    guard handoff.state == .confirming || handoff.state == .offering
    else { throw EnrollmentError.denied }
    try await wait { handoff.state != .confirming }
    guard handoff.state == .offering, link.matchesReceipt(proposal) else {
      throw EnrollmentError.denied
    }
    // The startup margin no longer applies. Live worker probes guard
    // residency, and the approval and session deadlines stay in force.
    expires = nil
    stage = .offered
  }

  private func confirm() async throws -> IdleConfirmation {
    guard let owner = handoff.session.approval?.ownerID,
      let bytes = link.residentBytes
    else { throw EnrollmentError.denied }
    stage = .awaitingApproval
    // Generate the challenge only after this boot's measured result.
    let request = IdleRequest(nonce: UUID(), ownerID: owner, plan: plan, residentBytes: bytes)
    let deadline = clock() + .seconds(30)
    while clock() < deadline {
      try requireIdle()
      let start = clock()
      let wall = Date()
      guard start < deadline else { throw EnrollmentError.expired }
      if let decision = review.confirmation(for: request) {
        let remaining = Double(decision.validUntilMS) - wall.timeIntervalSince1970 * 1000
        guard decision.request == request, remaining >= 1, remaining <= 900_000,
          decision.validUntilMS <= handoff.session.expiresAtMS,
          InstalledBytes.isDigest(decision.identitySHA256),
          let local = try? review.deployment(
            for: plan, policy: handoff.policy, residentBytes: bytes),
          !local.operatorAutoResume, sha256(local.identity) == decision.identitySHA256
        else { throw EnrollmentError.denied }
        consentDeadline = start + .milliseconds(Int64(remaining))
        approval = decision
        try requireIdle()
        guard clock() < deadline else { throw EnrollmentError.expired }
        return decision
      }
      try await Task.sleep(for: .milliseconds(200))
    }
    throw EnrollmentError.expired
  }
}
