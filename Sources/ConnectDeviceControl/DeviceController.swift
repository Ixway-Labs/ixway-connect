import ConnectPreview
import ConnectReport
import Foundation
import Observation

@MainActor struct DeviceReadings {
  typealias Invalidation = @MainActor @Sendable () -> Void
  let setIdleInvalidation: @MainActor (Invalidation?) -> Void
  let inspect: @MainActor (OwnerPolicy) throws -> OfflinePreview
  let inventory: @MainActor (DeviceReports, OwnerPolicy) throws -> ReportBundle
  let readiness: @MainActor (OwnerPolicy, Bool?) throws -> AvailabilityReason
  let sample: @MainActor (DeviceReports, OwnerPolicy, DeviceSignals) throws -> ReportBundle
  let allowsWork: @MainActor (DeviceReports, OwnerPolicy, Data, DeviceSignals) -> Bool

  static func local() -> Self {
    var invalidateIdle: Invalidation?
    let probe = MacPreview { invalidateIdle?() }
    return Self(
      setIdleInvalidation: { invalidateIdle = $0 },
      inspect: { try probe.inspect(policy: $0) },
      inventory: { reports, _ in
        try reports.sample(personalContention: nil, authorityCurrent: false, reconciled: false)
      },
      readiness: { policy, contention in
        try probe.inspect(
          policy: policy, consent: true, paused: false, personalContention: contention
        )
        .disclosure.availability.reason
      },
      sample: { reports, _, fresh in
        try reports.sample(
          personalContention: fresh.personalContention,
          authorityCurrent: fresh.authorityCurrent, reconciled: fresh.reconciled)
      },
      allowsWork: { reports, _, identity, fresh in
        reports.allowsNewWork(
          identity: identity, personalContention: fresh.personalContention,
          authorityCurrent: fresh.authorityCurrent, reconciled: fresh.reconciled)
      })
  }
}

public enum DeviceProblem: Equatable, Sendable {
  case unavailable, noConsent, expired, unknown, approvalPending, denied
  case invalidPolicy, credentials, stored, changed, localReview, noWorker, runtimeReview,
    runtimeUnknown

  public var guidance: String {
    switch self {
    case .unavailable:
      "Check the approved gateway, issuer, connection and certificate trust. Sharing is off."
    case .noConsent:
      "Review the exact limits and confirm your choice before continuing."
    case .expired:
      "The review expired or session authority is unavailable. Check your enrollment before starting a fresh review."
    case .unknown:
      "Pairing may have completed. Check your enrollment in the browser before requesting a new session."
    case .approvalPending:
      "Owner consent and operator approval are both required. Complete both reviews before trying again."
    case .denied:
      "The gateway refused this request. Verify membership, approval and revocation in the browser."
    case .invalidPolicy:
      "Check the reserve, limits and UTC hours. A current Apple silicon inventory must fit these limits."
    case .credentials:
      "Use the approved signed device app and unlock this Mac. If the device key is lost, revoke it before pairing again."
    case .stored:
      "A registration already exists. Load it and review the approved limits before continuing."
    case .changed:
      "Identity, installation, policy or session changed. Stop and verify the existing enrollment with your operator."
    case .localReview:
      "Review a fresh inventory before sharing. Nothing was sent."
    case .runtimeReview:
      "Check the local plan, idle policy and independent approvals. Send fresh inventory if the review has expired. Admission remains closed."
    case .runtimeUnknown:
      "Sharing is off on this Mac. The worker did not confirm the outcome. Do not retry. Check the local runtime and reconcile unfinished work with your operator before requesting a fresh session."
    case .noWorker:
      "A current worker, reviewed deployment and reconciled prior work are required. Admission remains closed."
    }
  }

  init(_ error: Error) {
    switch error {
    case EnrollmentError.signingIdentity, EnrollmentError.missingKey,
      EnrollmentError.keyUnavailable:
      self = .credentials
    case EnrollmentError.alreadyExists: self = .stored
    case EnrollmentError.untrustedPeer, EnrollmentError.invalidReply, EnrollmentError.stale:
      self = .changed
    case EnrollmentError.awaitingApproval: self = .approvalPending
    case EnrollmentError.uncertain: self = .unknown
    case EnrollmentError.denied: self = .denied
    case EnrollmentError.expired: self = .expired
    case EnrollmentError.noConsent: self = .noConsent
    case EnrollmentError.invalidPolicy, is PreviewError: self = .invalidPolicy
    default: self = .unavailable
    }
  }
}

/// Foreground controls only. Startup never prepares keys, dials a peer,
/// reads a login, publishes local state or activates a worker.
@MainActor @Observable public final class DeviceController {
  public let trust: DeviceTrust?
  public private(set) var preview: OfflinePreview?
  public private(set) var review: EnrollmentReview?
  public private(set) var account: UUID?
  public private(set) var handoff: DeviceHandoff?
  public private(set) var inventory: ReportBundle?
  public private(set) var busy = false
  public private(set) var problem: DeviceProblem?
  public var configured: Bool { trust != nil && link != nil }
  package var inventoryDelivery: InstalledInventoryStatus? {
    (link as? InstalledDeviceLink)?.delivery
  }
  private var installed: InstalledDeviceLink? { link as? InstalledDeviceLink }
  package var supportsRuntime: Bool { installed?.runtime != nil }
  package var canQueueRuntime: Bool { installed?.idleReview != nil }
  package private(set) var idlePlan: RuntimePlan?
  package var idleStage: IdleStage? { idleReview?.stage }
  package var idleChoices: IdleChoices? { idleReview?.choices }
  private var idleReview: IdleReview?

  package func describeRuntime() {
    guard !busy, idleReview == nil, let installed, let handoff,
      handoff.state == .paused, !handoff.deploymentBound, inventory == nil
    else { return }
    do {
      idlePlan = try installed.localPlan()
      problem = nil
    } catch {
      idlePlan = nil
      problem = .runtimeReview
    }
  }

  package func queueRuntime(_ plan: RuntimePlan, choices: IdleChoices) {
    guard !busy, idleReview == nil, let installed, let handoff, inventory == nil else { return }
    guard plan == idlePlan, choices.ready else {
      problem = .noConsent
      return
    }
    do {
      let job = try IdleReview(
        plan: plan, choices: choices, handoff: handoff, link: installed, readings: readings,
        clock: idleClock)
      idleReview = job
      problem = nil
      // A paused handoff has no offer to interrupt. Cancel this review
      // on delivery, even if the next reading has already recovered.
      readings.setIdleInvalidation { [weak self, weak job] in
        guard let self, let job, self.idleReview === job, job.unfinished else { return }
        self.endIdleReview(EnrollmentError.unavailable)
      }
    } catch {
      idlePlan = nil
      problem = .runtimeReview
    }
  }

  private var runtimeOutcomePending: Bool {
    runtimeAction != nil || handoff?.awaitingAvailability == true
  }

  private func endIdleReview(_ error: Error) {
    let uncertain = runtimeOutcomePending || error as? EnrollmentError == .uncertain
    let pending = inventoryDelivery == .pending || inventoryDelivery == .uncertain
    close(.stopped)
    problem = pending ? .unknown : (uncertain ? .runtimeUnknown : .runtimeReview)
  }
  package var runtimeStep: RuntimeStep { installed?.step ?? .inactive }
  package var runtimePlan: RuntimePlan? { installed?.plan }
  package var residentBytes: Int64? { installed?.residentBytes }
  package var runtimeAction: RuntimeAction? { installed?.operation }
  package var proposedDeployment: (identity: Data, digest: String)? {
    guard case .acknowledged = inventoryDelivery, let local = installed?.proposal() else {
      return nil
    }
    return (local.identity, sha256(local.identity))
  }

  /// Installation and model loading each require a fresh decision about
  /// the exact displayed plan. Neither decision gives permission to serve.
  package func prepareRuntime(_ action: RuntimeAction, consent: Bool = false) async {
    guard idleReview == nil, !canQueueRuntime, let installed, installed.runtime != nil,
      let token = attempt, !busy,
      let handoff, inventory == nil, handoff.state == .paused, !handoff.deploymentBound
    else { return }
    switch action {
    case .install, .load, .bind:
      guard consent else {
        problem = .noConsent
        return
      }
    default: break
    }
    busy = true
    defer { busy = false }
    do {
      try await installed.prepareRuntime(action, for: handoff)
      if attempt == token { problem = nil }
    } catch {
      guard attempt == token else { return }
      if error as? EnrollmentError == .uncertain {
        close(.stopped)
        problem = .runtimeUnknown
      } else {
        problem = .runtimeReview
      }
    }
  }

  public var registered: Bool { record != nil }
  public var savedBudget: DeviceBudget? { record?.budget }
  public var savedOrigin: String? { record?.origin }
  public var matchesRegistration: Bool {
    guard let record, let trust else { return false }
    return record.matches(trust)
  }
  public var renewing: Bool { record?.proofSubmitted == true }
  public var fingerprint: String? { record?.fingerprint }
  public var active: Bool { attempt != nil }

  private let vault: any IdentityVault
  private let link: (any DeviceLink)?
  private let readings: DeviceReadings
  private let idleClock: @Sendable () -> ContinuousClock.Instant
  private var attempt: UUID?
  private var record: Registration?
  private var enrollment: Enrollment?
  private var awaitingReceipt = false
  private var inspected: DeviceBudget?
  private var captured: ContinuousClock.Instant?
  private var observed: Date?

  public convenience init(trust: DeviceTrust?, link: (any DeviceLink)?) {
    self.init(trust: trust, link: link, vault: DeviceVault(), readings: .local())
  }

  init(
    trust: DeviceTrust?, link: (any DeviceLink)?, vault: any IdentityVault,
    readings: DeviceReadings,
    idleClock: @escaping @Sendable () -> ContinuousClock.Instant = { .now }
  ) {
    self.idleClock = idleClock
    self.trust = trust
    self.link = link
    self.vault = vault
    self.readings = readings
  }

  /// Explicit local read. Restoring metadata cannot reconnect or start work.
  public func restore() async {
    guard !busy, !active else { return }
    removalReview = nil
    busy = true
    defer { busy = false }
    resetPreview()
    do {
      record = try await vault.load()
      if let record, trust.map(record.matches) != true { problem = .changed }
    } catch {
      problem = DeviceProblem(error)
    }
  }

  public func resetPreview() {
    guard !active else { return }
    inspected = nil
    preview = nil
    problem = nil
  }

  public func inspect(_ budget: DeviceBudget) {
    guard !active, !busy else { return }
    resetPreview()
    do {
      let local = try readings.inspect(budget.policy())
      preview = local
      guard local.local.policyFits == true, local.disclosure.inventory.platform == "apple_silicon",
        local.disclosure.resourcePolicy?.policy == (try budget.policy())
      else { throw EnrollmentError.invalidPolicy }
      if let record, budget != record.budget { throw EnrollmentError.stale }
      inspected = budget
    } catch {
      problem = DeviceProblem(error)
    }
  }

  public func canPrepare(_ budget: DeviceBudget) -> Bool {
    guard !busy, !active, inspected == budget, configured,
      preview?.disclosure.inventory.isFresh() == true, let trust
    else { return false }
    return record?.matches(trust) ?? true
  }

  public func prepare(_ budget: DeviceBudget, consent: Bool) async {
    guard !busy, !active else { return }
    removalReview = nil
    guard consent else {
      problem = .noConsent
      return
    }
    guard let link, let trust else {
      problem = .unavailable
      return
    }
    guard canPrepare(budget) else {
      problem = .localReview
      return
    }
    let token = UUID()
    attempt = token
    busy = true
    problem = nil
    defer { busy = false }
    do {
      let row = try await registration(trust: trust, budget: budget, token: token)
      let leaf = try await link.prepare(
        binding: row.binding, fingerprint: row.fingerprint, attempt: token)
      try ensure(token)
      let point = sha256(leaf.point)
      guard point != row.fingerprint, point != row.lastPoint,
        leaf.digest == nil || leaf.digest != row.lastLeaf
      else {
        throw EnrollmentError.untrustedPeer
      }
      var prepared = row
      prepared.lastLeaf = leaf.digest
      prepared.lastPoint = point
      prepared.revision = UUID()
      try await persist(prepared, token: token)
      let client = try await vault.enrollment(prepared, leaf: leaf, trust: trust)
      try ensure(token)
      enrollment = client
      let challenge = try await client.begin(
        prepared.proofSubmitted ? .session : .pair, consent: true)
      try ensure(token)
      guard challenge.binding == (try prepared.binding),
        challenge.fingerprint == prepared.fingerprint,
        challenge.policy == (try prepared.budget.policy()), challenge.browserURL == trust.browserURL
      else { throw EnrollmentError.stale }
      review = challenge
    } catch {
      fail(error, token: token)
    }
  }

  private func registration(trust: DeviceTrust, budget: DeviceBudget, token: UUID) async throws
    -> Registration
  {
    let stored = try await vault.load()
    try ensure(token)
    guard stored == record else { throw EnrollmentError.alreadyExists }
    if let stored { return stored }
    let created = try await vault.create(trust: trust, budget: budget)
    try ensure(token)
    record = created
    return created
  }

  private func ensure(_ token: UUID) throws {
    guard attempt == token, !Task.isCancelled else { throw EnrollmentError.stale }
  }

  private func persist(_ next: Registration, token: UUID) async throws {
    guard let record else { throw EnrollmentError.stale }
    try await vault.save(next, replacing: record)
    try ensure(token)
    self.record = next
  }

  /// Only a user action submits proof. An unknown outcome is never replayed.
  public func finish() async {
    guard !busy, let token = attempt, let enrollment, review != nil,
      var row = record, let link
    else { return }
    busy = true
    problem = nil
    defer { busy = false }
    do {
      if !row.proofSubmitted {
        row.proofSubmitted = true
        row.revision = UUID()
        try await persist(row, token: token)
      }
      awaitingReceipt = true
      let session = try await enrollment.finishWithApproval()
      try ensure(token)
      if let issued = session.issuedCertificate {
        guard row.lastLeaf == nil, sha256(issued) == session.channelSHA256 else {
          throw EnrollmentError.stale
        }
        row.lastLeaf = session.channelSHA256
      }
      review = nil
      let response = try await link.confirm(session: session, attempt: token)
      try ensure(token)
      guard link.current(receipt: session.receipt, attempt: token) else {
        throw EnrollmentError.denied
      }
      let (policy, next) = try row.approved(response, session: session)
      try await persist(next, token: token)
      awaitingReceipt = false
      let control = DeviceHandoff(
        attempt: token, session: session, policy: policy, link: link, readings: readings)
      account = response.ownerID
      handoff = control
      refreshInventory()
    } catch EnrollmentError.awaitingApproval where attempt == token && review != nil {
      awaitingReceipt = false
      problem = .approvalPending
    } catch {
      fail(error, token: token)
    }
  }

  public func refreshInventory() {
    guard let handoff, handoff.state == .paused, let token = attempt,
      inventory != nil || captured == nil
    else { return }
    do {
      guard handoff.session.current,
        link?.current(receipt: handoff.session.receipt, attempt: token) == true
      else { throw EnrollmentError.expired }
      captured = .now
      observed = Date()
      inventory = try handoff.previewInventory()
      problem = nil
    } catch {
      fail(error, token: token)
    }
  }

  /// Publish the exact bytes reviewed, once. Recollect after 15 seconds.
  public func publish(consent: Bool) {
    guard !busy, let handoff, let inventory, let token = attempt else { return }
    guard consent else {
      problem = .noConsent
      return
    }
    guard let captured, let observed, ContinuousClock.now - captured < .seconds(15),
      (0..<15).contains(Date().timeIntervalSince(observed))
    else {
      problem = .localReview
      return
    }
    do {
      try handoff.install(inventory)
      self.inventory = nil
      problem = nil
    } catch {
      fail(error, token: token)
    }
  }

  /// A new inventory report under the same consent, while waiting for
  /// deployment review. It cannot include a positive availability verdict.
  public func sendFreshInventory() {
    guard idleReview == nil, !busy, inventoryDelivery != .pending, let handoff, inventory == nil,
      let token = attempt,
      !handoff.deploymentBound, handoff.state == .paused
    else { return }
    do {
      idlePlan = nil
      try handoff.sendFreshInventory()
      problem = nil
    } catch {
      fail(error, token: token)
    }
  }

  public func resumeWhenIdle() {
    guard idleReview == nil, !busy, let handoff, inventory == nil else { return }
    do {
      try handoff.arm()
      problem = nil
    } catch {
      problem = .noWorker
    }
  }

  public func pause() { suspend(drain: false) }
  public func drain() { suspend(drain: true) }

  private func suspend(drain: Bool) {
    // A blocked installer cannot acknowledge a pause on the same pipe.
    // Retire the unpublished worker immediately and keep its outcome open.
    if runtimeAction != nil || idleReview?.unfinished == true {
      stop()
    } else {
      idlePlan = nil
      // Pause clears the pending sequence. Preserve the owner's withdrawal
      // choice at the site even if the worker cannot confirm the report.
      let interrupted = handoff?.awaitingAvailability == true
      handoff?.pause(drain: drain)
      if interrupted {
        close(.stopped)
        problem = .runtimeUnknown
      }
    }
  }

  /// Invoke locally while the foreground controller exists. No session
  /// refresh, automatic activation or re-enrollment runs from this timer.
  public func check() {
    if let handoff, let token = attempt {
      if let job = idleReview, job.unfinished {
        do {
          try job.check { [weak self, weak job] error in
            if let self, let job, self.idleReview === job { self.endIdleReview(error) }
          }
        } catch {
          endIdleReview(error)
          return
        }
      }
      handoff.check()
      if handoff.state == .stopped || !handoff.session.current
        || installed?.operationCurrent == false
        || link?.current(receipt: handoff.session.receipt, attempt: token) != true
      {
        if busy && supportsRuntime && inventory == nil {
          close(.stopped)
          problem = .runtimeUnknown
        } else {
          fail(EnrollmentError.expired, token: token)
        }
      }
    } else if let review, let token = attempt, !busy,
      Date().timeIntervalSince1970 * 1000 >= Double(review.expiresAtMS)
    {
      fail(EnrollmentError.expired, token: token)
    }
  }

  private func fail(_ error: Error, token: UUID) {
    guard attempt == token else {
      // An issuer or approval may have completed after local withdrawal.
      // Close only that operation, never a newer session.
      link?.withdraw(.stopped, attempt: token)
      return
    }
    let issue = DeviceProblem(error)
    close(issue == .denied ? .revoked : issue == .expired ? .expired : .stopped)
    problem = issue
  }

  public func stop() {
    let uncertain = awaitingReceipt || inventoryDelivery == .pending
    // Closing the window can call Stop again after the session closed.
    let pending = runtimeOutcomePending || problem == .runtimeUnknown
    close(.stopped)
    if uncertain { problem = .unknown }
    if pending { problem = .runtimeUnknown }
  }

  private func close(_ reason: DeviceWithdrawal) {
    removalReview = nil
    readings.setIdleInvalidation(nil)
    idleReview?.cancel()
    idleReview = nil
    idlePlan = nil
    awaitingReceipt = false
    let current = attempt
    attempt = nil
    if let handoff {
      handoff.stop(reason)
    } else if let current {
      link?.withdraw(reason, attempt: current)
    }
    if let enrollment { Task { await enrollment.stop() } }
    handoff = nil
    inventory = nil
    captured = nil
    observed = nil
    account = nil
    enrollment = nil
    review = nil
    resetPreview()
  }

  /// A UI review covers one gesture for the exact saved registration. Keep the
  /// identity private and invalidate the gesture before any asynchronous work.
  package struct RemovalReview: Equatable, Sendable {
    fileprivate let id = UUID()
    fileprivate let revision: UUID
  }

  package private(set) var removalReview: RemovalReview?

  package func reviewRemoval(_ reviewed: Bool) {
    guard reviewed, !busy, !active, let record else {
      removalReview = nil
      return
    }
    removalReview = RemovalReview(revision: record.revision)
  }

  /// For callers making an immediate decision about the current record.
  /// A deferred UI confirmation must instead present its original review.
  public func forget(revocationReviewed: Bool) async {
    guard !busy, !active, record != nil else { return }
    reviewRemoval(revocationReviewed)
    guard let removalReview else {
      problem = .noConsent
      return
    }
    await forget(review: removalReview)
  }

  /// A local deletion is never proof of remote revocation or terminal work.
  package func forget(review: RemovalReview) async {
    guard review == removalReview else { return }
    removalReview = nil
    guard !busy, !active, let record, record.revision == review.revision else { return }
    busy = true
    defer { busy = false }
    do {
      try await vault.remove(record)
      self.record = nil
      resetPreview()
    } catch {
      problem = DeviceProblem(error)
    }
  }
}
