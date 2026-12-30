import ConnectReport
import ConnectWire
import ConnectWorkerPipe
import Foundation
import Observation

package enum InstalledInventoryStatus: Equatable, Sendable {
  case local, pending
  case acknowledged(Int64)
  case expired, refused, uncertain
}

/// One foreground commissioning attempt. An optional reviewed host can
/// prepare its own worker. The permanent key stays in the device app.
@MainActor @Observable final class InstalledDeviceLink: DeviceLink {
  typealias Open = @Sendable (@escaping @Sendable () -> Void) async throws -> InstalledControl
  typealias Reporter =
    @Sendable (
      DeviceSession, ApprovedPolicy, @escaping @Sendable () -> Bool
    ) async throws -> ObservationExchange

  @MainActor private final class Attempt {
    enum Step { case starting, prepared, proving, proved, installing, accepted }
    let id: UUID
    let ticket = UUID()
    let binding: DeviceBinding
    let fingerprint: String
    var step: Step = .starting
    var wire: InstalledControl?
    var point: Data?
    var challenge: String?
    var requestHash: String?
    var session: DeviceSession?
    var policy: ApprovedPolicy?
    var reporter: ObservationExchange?
    var sequence: Int64 = 0
    var receipt: ObservationReceipt?
    var watch: Task<Void, Never>?
    var sending: Task<Void, Never>?
    var pausing: Task<Void, Never>?
    var pauseIntent: Bool?
    var checking = false
    var inventorySHA256: String?
    var identity: Data?
    var availability: Task<Void, Never>?
    var candidate: RuntimePlan?

    init(id: UUID, binding: DeviceBinding, fingerprint: String) {
      self.id = id
      self.binding = binding
      self.fingerprint = fingerprint
    }
  }

  private let channel: InstalledChannel
  private let open: Open
  private let reporter: Reporter
  let runtime: (any RuntimeReview)?
  private(set) var operation: RuntimeAction?
  private(set) var plan: RuntimePlan?
  private(set) var step = RuntimeStep.inactive
  private(set) var residentBytes: Int64?
  nonisolated private let authority: InstalledAuthority
  @ObservationIgnored private var live: Attempt?
  // A canceled HTTPS request may still unwind after the UI has stopped.
  // Keep the only submission slot fenced across session replacements.
  @ObservationIgnored private var publication: UUID?
  private var inventoryStatus: InstalledInventoryStatus = .local
  var delivery: InstalledInventoryStatus {
    if case .acknowledged = inventoryStatus {
      guard let active = live, let session = active.session, active.receipt?.current == true,
        current(receipt: session.receipt, attempt: active.id)
      else { return .expired }
    }
    return inventoryStatus
  }

  convenience init(site: InstalledSite) {
    self.init(
      channel: site.channel, runtime: site.runtime,
      open: { closed in
        let pipe = try await WorkerPipe.launch(
          version: site.workerVersion, treeSHA256: site.workerTreeSHA256, teamID: site.teamID,
          onInvalidation: { _ in closed() })
        return InstalledControl(pipe: pipe)
      },
      reporter: { session, policy, current in
        guard current(), !Task.isCancelled else { throw EnrollmentError.stale }
        let key = try DeviceKey.load(session.binding, fingerprint: session.fingerprint)
        guard current(), !Task.isCancelled else { throw EnrollmentError.stale }
        return try ObservationExchange(
          key: key, policy: policy, trustAnchor: site.channel.trust.anchor, authorized: current)
      })
  }

  init(
    channel: InstalledChannel, runtime: (any RuntimeReview)? = nil,
    open: @escaping Open, reporter: @escaping Reporter,
    authority: InstalledAuthority = InstalledAuthority()
  ) {
    self.channel = channel
    self.runtime = runtime
    self.open = open
    self.reporter = reporter
    self.authority = authority
  }

  private func require(_ active: Attempt) throws {
    guard !Task.isCancelled, live === active, active.wire?.isOpen() == true else {
      throw EnrollmentError.stale
    }
  }

  func prepare(binding: DeviceBinding, fingerprint: String, attempt: UUID) async throws
    -> DeviceLeaf
  {
    guard publication == nil else { throw EnrollmentError.unavailable }
    guard live == nil, !Task.isCancelled, attempt != .zero, binding.deviceID != .zero,
      binding.installationID == channel.trust.installationID,
      binding.origin == channel.trust.origin,
      InstalledBytes.isDigest(fingerprint)
    else { throw EnrollmentError.stale }
    let active = Attempt(id: attempt, binding: binding, fingerprint: fingerprint)
    live = active
    inventoryStatus = .local
    let ticket = active.ticket
    do {
      let wire = try await open { [weak self, weak authority] in
        authority?.revoke(ticket)
        Task { @MainActor [weak self] in self?.retire(ticket) }
      }
      guard live === active else {
        wire.invalidate()
        throw EnrollmentError.stale
      }
      active.wire = wire
      try require(active)
      try await wire.greet(runtime: runtime != nil)
      try require(active)
      let point = try await wire.prepare(channel, binding: binding, fingerprint: fingerprint)
      try require(active)
      guard sha256(point) != fingerprint else { throw EnrollmentError.untrustedPeer }
      let registration = try ChannelRegistration(point: point, root: channel.root) {
        [weak self] nonce, digest in
        guard let self else { throw EnrollmentError.stale }
        return try await self.prove(nonce, digest: digest, ticket: ticket)
      }
      active.point = point
      active.step = .prepared
      return DeviceLeaf(registration: registration)
    } catch {
      retire(ticket)
      throw error
    }
  }

  private func prove(_ token: String, digest: String, ticket: UUID) async throws -> Data {
    guard let active = live, active.ticket == ticket, let wire = active.wire else {
      throw EnrollmentError.stale
    }
    do {
      try require(active)
      guard
        active.step == .prepared
          || (active.step == .proved && active.challenge == token && active.requestHash == digest)
      else { throw EnrollmentError.stale }
      active.step = .proving
      let result = try await wire.proof(token, digest: digest)
      try require(active)
      active.challenge = token
      active.requestHash = digest
      active.step = .proved
      return result
    } catch {
      retire(ticket)
      throw error
    }
  }

  func confirm(session: DeviceSession, attempt: UUID) async throws -> DeviceApproval {
    guard let active = live, active.id == attempt, let wire = active.wire else {
      throw EnrollmentError.stale
    }
    do {
      try require(active)
      guard active.step == .proved, session.current, session.binding == active.binding,
        session.fingerprint == active.fingerprint,
        let approval = session.approval, approval.ownerID != .zero,
        approval.runtimeID == "ollama", approval.policyGeneration == session.enrollmentGeneration,
        let point = active.point, let bytes = session.issuedCertificate,
        try DeviceLeaf(certificateDER: bytes, channelPublicPoint: point).digest
          == session.channelSHA256
      else { throw EnrollmentError.stale }
      active.step = .installing
      active.challenge = nil
      active.requestHash = nil
      try await wire.install(bytes, digest: session.channelSHA256)
      try require(active)
      try await wire.accept(session, runtime: runtime != nil)
      try require(active)
      try authority.accept(session, attempt: attempt, ticket: active.ticket, worker: wire)
      active.step = .accepted
      active.session = session
      let ticket = active.ticket
      active.watch = Task { @MainActor [weak self] in
        while !Task.isCancelled {
          do { try await Task.sleep(for: .seconds(2)) } catch { return }
          guard let self, let live = self.live, live.ticket == ticket else { return }
          if live.checking { continue }
          guard await self.poll(attempt: live.id) else { return }
        }
      }
      return DeviceApproval(
        receipt: session.receipt, ownerID: approval.ownerID,
        approvedAtMS: approval.approvedAtMS, policyGeneration: approval.policyGeneration,
        runtimeID: approval.runtimeID)
    } catch {
      retire(active.ticket)
      throw error
    }
  }

  var operationCurrent: Bool {
    guard let operation else { return true }
    guard let active = live, let session = active.session, let candidate = active.candidate
    else { return false }
    return runtime?.current(candidate, action: operation, session: session) == true
  }

  /// The status heartbeat may also be requested before a foreground operation.
  /// A missed deadline cannot be healed by requesting a fresh reading.
  func poll(attempt: UUID) async -> Bool {
    guard let active = live, active.id == attempt, !active.checking,
      let wire = active.wire, let session = active.session
    else { return false }
    let ticket = active.ticket
    do {
      guard current(receipt: session.receipt, attempt: active.id) else {
        throw EnrollmentError.stale
      }
      if operation != nil {
        guard operationCurrent else { throw EnrollmentError.stale }
        return true
      }
      active.checking = true
      defer { active.checking = false }
      try await wire.check(runtime: runtime != nil)
      try require(active)
      guard authority.refresh(ticket) else { throw EnrollmentError.stale }
      if active.receipt?.current == false && active.sending == nil {
        inventoryStatus = .expired
        active.receipt = nil
      }
      return true
    } catch {
      retire(ticket)
      return false
    }
  }

  nonisolated func current(receipt: Data, attempt: UUID) -> Bool {
    authority.current(receipt, attempt: attempt)
  }

  func signals(identity: Data, attempt: UUID) -> DeviceSignals {
    guard let active = live, active.id == attempt, let runtime, let plan, step == .bound,
      active.identity == identity, authority.authorized(active.ticket), operation == nil,
      active.pausing == nil, active.pauseIntent == nil
    else {
      return DeviceSignals(personalContention: nil, authorityCurrent: false, reconciled: false)
    }
    return runtime.signals(plan: plan, identity: identity)
  }

  func install(_ handoff: DeviceHandoff, inventory: ReportBundle) throws {
    guard let active = live, handoff.attempt == active.id else { throw EnrollmentError.stale }
    do {
      guard active.step == .accepted, let session = active.session, let approval = session.approval,
        session.receipt == handoff.session.receipt, handoff.state == .paused,
        !handoff.deploymentBound, active.policy == nil,
        handoff.currentSession(receipt: session.receipt),
        try ApprovedPolicy(
          session: session, runtime: approval.runtimeID, ownerID: approval.ownerID,
          approvedAtMS: approval.approvedAtMS, generation: approval.policyGeneration
        ).document == handoff.policy.document,
        !handoff.policy.autoResume, authority.consent(active.ticket)
      else { throw EnrollmentError.stale }
      active.policy = handoff.policy
      try enqueue(inventory, for: active)
    } catch {
      retire(active.ticket)
      throw error
    }
  }

  func publish(_ sample: ReportBundle, manualResume: Bool, attempt: UUID) throws {
    guard let active = live, active.id == attempt else { throw EnrollmentError.stale }
    do {
      guard active.identity == nil, !manualResume else { throw EnrollmentError.denied }
      try enqueue(sample, for: active)
    } catch {
      retire(active.ticket)
      throw error
    }
  }

  /// Enqueue a single consented sequence. A later receipt is required to
  /// display success. A timeout or lost response never causes replay.
  private func enqueue(_ report: ReportBundle, for active: Attempt) throws {
    try require(active)
    let ticket = active.ticket
    guard operation == nil, authority.authorized(ticket), publication == nil, active.sending == nil,
      let session = active.session, let policy = active.policy,
      report.availability == nil, report.reason == .paused, report.sequence > active.sequence,
      report.resourcePolicy == policy.document,
      let fence = try CheckedJSON.object(session.receipt)["fence"] as? NSDictionary,
      let observed = try CheckedJSON.object(report.inventory)["fence"] as? NSDictionary,
      observed == fence
    else { throw EnrollmentError.stale }
    active.sequence = report.sequence
    active.receipt = nil
    inventoryStatus = .pending
    publication = ticket
    let previous = active.reporter
    let allowed: @Sendable () -> Bool = { [authority] in authority.authorized(ticket) }
    active.sending = Task { @MainActor [weak self, reporter] in
      defer {
        if self?.publication == ticket { self?.publication = nil }
      }
      do {
        guard allowed(), !Task.isCancelled else { throw EnrollmentError.stale }
        let sender: ObservationExchange
        if let previous {
          sender = previous
        } else {
          sender = try await reporter(session, policy, allowed)
        }
        guard let self, let current = self.live, current.ticket == ticket,
          allowed(), !Task.isCancelled
        else {
          await sender.stop()
          self?.retire(ticket)
          return
        }
        current.reporter = sender
        let acknowledgement = try await sender.send(report, consent: true)
        guard self.live === current, allowed(), !Task.isCancelled,
          acknowledgement.current, acknowledgement.sequence == current.sequence
        else { throw EnrollmentError.uncertain }
        // A desired-state echo confers no authority and is never bound here.
        current.inventorySHA256 = sha256(report.inventory)
        current.receipt = acknowledgement
        current.sending = nil
        self.inventoryStatus = .acknowledged(acknowledgement.sequence)
      } catch {
        guard let self, self.live?.ticket == ticket else { return }
        self.inventoryStatus = error as? EnrollmentError == .uncertain ? .uncertain : .refused
        self.retire(ticket)
      }
    }
  }

  func withdraw(_ reason: DeviceWithdrawal, attempt: UUID) {
    guard let active = live, active.id == attempt else { return }
    let closed =
      active.session.map { session in
        runtime?.withdraw(receipt: session.receipt, reason: reason) ?? true
      } ?? true
    guard closed, operation == nil, active.availability == nil,
      reason == .paused || reason == .draining || reason == .bindingBarrier,
      active.sending == nil,
      let session = active.session, let wire = active.wire,
      current(receipt: session.receipt, attempt: attempt)
    else {
      retire(active.ticket)
      return
    }

    // No execution can be admitted. Coalesce repeated button presses into
    // at most one pending mode while the prior acknowledgement is in flight.
    active.pauseIntent = reason == .draining
    guard active.pausing == nil else { return }
    let ticket = active.ticket
    active.pausing = Task { @MainActor [weak self] in
      guard let self, let current = self.live, current.ticket == ticket else { return }
      do {
        while let drain = current.pauseIntent {
          current.pauseIntent = nil
          guard self.current(receipt: session.receipt, attempt: attempt) else {
            throw EnrollmentError.stale
          }
          try await wire.pause(drain: drain)
          try self.require(current)
        }
        current.pausing = nil
      } catch { self.retire(ticket) }
    }
  }

  var idleReview: (any IdleRuntimeReview)? { runtime as? any IdleRuntimeReview }

  func localPlan(inventorySHA256 original: String? = nil) throws -> RuntimePlan {
    guard let active = live, let review = idleReview, let session = active.session,
      let policy = active.policy, let inventory = active.inventorySHA256,
      session.policy.allowWorkWhenIdle, step == .inactive, operation == nil,
      active.identity == nil, active.sending == nil, authority.authorized(active.ticket),
      original != nil || active.receipt?.current == true
    else { throw EnrollmentError.stale }
    let digest = original ?? inventory
    let candidate = try review.plan(session: session, policy: policy, inventorySHA256: digest)
    guard candidate.receiptSHA256 == sha256(session.receipt),
      candidate.policySHA256 == policy.sha256,
      candidate.inventorySHA256 == digest,
      RuntimePlan.storageBytes <= session.policy.storageLimitBytes,
      RuntimePlan.estimatedBytes <= session.policy.memoryLimitBytes
    else { throw EnrollmentError.invalidPolicy }
    return candidate
  }

  var pipeReady: Bool {
    guard let active = live, operation == nil, !active.checking, active.pausing == nil,
      active.pauseIntent == nil, active.sending == nil, active.availability == nil
    else { return false }
    return authority.authorized(active.ticket)
  }

  func matchesReceipt(_ deployment: ReviewedDeployment) -> Bool {
    live?.identity == deployment.identity && live?.receipt?.matches(deployment) == true
  }

  func proposal() -> ReviewedDeployment? {
    guard step == .checked, operation == nil, let active = live, let policy = active.policy,
      let runtime, let plan, let residentBytes, let acknowledgement = active.receipt,
      acknowledgement.current, acknowledgement.hasDesiredDeployment,
      authority.authorized(active.ticket),
      let local = try? runtime.deployment(for: plan, policy: policy, residentBytes: residentBytes),
      !local.operatorAutoResume, acknowledgement.matches(local),
      let fields = try? CheckedJSON.object(local.identity),
      fields["revision_sha256"] as? String == RuntimePlan.revisionSHA256
    else { return nil }
    return local
  }

  // No request can enable the worker. An independently approved release
  // describes this exact local plan and must keep authorizing it on both
  // sides of each bounded operation. Never replay a failed pipe operation.
  func prepareRuntime(
    _ action: RuntimeAction, for handoff: DeviceHandoff, reviewed: RuntimePlan? = nil
  ) async throws {
    guard let active = live, let runtime, let session = active.session, let policy = active.policy,
      active.id == handoff.attempt, session.receipt == handoff.session.receipt,
      session.policy.allowWorkWhenIdle, handoff.state == .paused, !handoff.deploymentBound,
      active.identity == nil, let wire = active.wire, active.sending == nil,
      active.pausing == nil, active.availability == nil, operation == nil, !active.checking,
      authority.authorized(active.ticket)
    else { throw EnrollmentError.unavailable }

    let candidate: RuntimePlan
    var deployment: ReviewedDeployment?
    switch (step, action) {
    case (.inactive, .preview):
      // A new, acknowledged observation checks present authority. It cannot
      // replace the original inventory anchor in the owner's exact plan.
      guard let digest = reviewed?.inventorySHA256 ?? active.inventorySHA256,
        active.receipt?.current == true
      else { throw EnrollmentError.expired }
      candidate = try runtime.plan(session: session, policy: policy, inventorySHA256: digest)
      guard candidate.receiptSHA256 == sha256(session.receipt),
        candidate.policySHA256 == policy.sha256,
        candidate.inventorySHA256 == digest,
        RuntimePlan.storageBytes <= session.policy.storageLimitBytes,
        RuntimePlan.estimatedBytes <= session.policy.memoryLimitBytes
      else { throw EnrollmentError.invalidPolicy }
    case (.reviewed, .install(let digest)), (.installed, .load(let digest)):
      guard let plan, plan.digest == digest else { throw EnrollmentError.noConsent }
      candidate = plan
    case (.loaded, .doctor), (.checked, .doctor):
      guard let plan else { throw EnrollmentError.stale }
      candidate = plan
    case (.checked, .bind(let digest)):
      guard let plan, let local = proposal(), sha256(local.identity) == digest
      else { throw EnrollmentError.invalidPolicy }
      deployment = local
      candidate = plan
    default: throw EnrollmentError.denied
    }

    if let reviewed, candidate != reviewed { throw EnrollmentError.invalidPolicy }
    try require(active)
    guard runtime.current(candidate, action: action, session: session),
      authority.begin(active.ticket, action: action)
    else { throw EnrollmentError.denied }
    active.candidate = candidate
    operation = action
    do {
      let result = try await perform(action, wire: wire, plan: candidate, session: session)
      try require(active)
      try await wire.check(runtime: true)
      try require(active)
      guard operation == action, authority.finish(active.ticket),
        runtime.current(candidate, action: action, session: session), handoff.state == .paused,
        !handoff.deploymentBound
      else { throw EnrollmentError.stale }
      active.candidate = nil
      operation = nil
      plan = candidate
      residentBytes = result.bytes
      step = result.step
      if let deployment {
        guard active.receipt?.matches(deployment) == true else { throw EnrollmentError.stale }
        active.identity = deployment.identity
        try handoff.bind(deployment, initialBarrier: reviewed != nil)
        try require(active)
      }
    } catch {
      retire(active.ticket)
      throw EnrollmentError.uncertain
    }
  }

  private func perform(
    _ action: RuntimeAction, wire: InstalledControl, plan: RuntimePlan, session: DeviceSession
  ) async throws -> (step: RuntimeStep, bytes: Int64?) {
    switch action {
    case .preview:
      guard try await plan.matches(wire.preview()) else { throw EnrollmentError.invalidPolicy }
      return (.reviewed, nil)
    case .install:
      try await wire.apply(planSHA256: plan.digest)
      return (.installed, nil)
    case .load:
      try await wire.load(planSHA256: plan.digest)
      return (.loaded, nil)
    case .doctor:
      let bytes = try await wire.doctor(bound: false)
      guard (1...session.policy.memoryLimitBytes).contains(bytes),
        residentBytes == nil || residentBytes == bytes
      else { throw EnrollmentError.invalidPolicy }
      return (.checked, bytes)
    case .bind:
      try await wire.bind()
      return (.bound, residentBytes)
    }
  }

  // The pipe only requests a fresh report. Nothing on that pipe supplies
  // authority. A queued or failed report must never revive a paused offer.
  func offer(
    _ report: ReportBundle, manualResume manual: Bool, attempt: UUID,
    current canSend: @escaping @MainActor () -> Bool,
    confirmed: @escaping @MainActor (Bool) -> Void
  ) throws {
    guard let active = live, active.id == attempt, let identity = active.identity, canSend(),
      step == .bound, let runtime, let plan, let wire = active.wire,
      let policy = active.policy, active.availability == nil, active.sending == nil,
      active.pausing == nil, active.pauseIntent == nil, report.reason == .idle,
      report.availability != nil, report.resourcePolicy == policy.document,
      report.sequence > active.sequence, authority.authorized(active.ticket),
      runtime.publish(report, plan: plan, identity: identity, manual: manual)
    else { throw EnrollmentError.denied }
    active.sequence = report.sequence
    let ticket = active.ticket
    let sequence = report.sequence
    active.availability = Task { @MainActor [weak self] in
      guard let self, let current = self.live, current.ticket == ticket else { return }
      do {
        try self.require(current)
        guard current.sequence == sequence, self.authority.authorized(ticket), canSend()
        else { throw EnrollmentError.stale }
        try await wire.report(resume: manual)
        try self.require(current)
        guard current.sequence == sequence, self.authority.authorized(ticket), canSend()
        else { throw EnrollmentError.stale }
        current.availability = nil
        confirmed(true)
      } catch {
        self.retire(ticket)
        confirmed(false)
      }
    }
  }

  private func retire(_ ticket: UUID) {
    guard let active = live, active.ticket == ticket else { return }
    authority.revoke(ticket)
    live = nil
    if let session = active.session {
      _ = runtime?.withdraw(receipt: session.receipt, reason: .stopped)
    }
    operation = nil
    step = .inactive
    plan = nil
    residentBytes = nil
    active.availability?.cancel()
    active.sending?.cancel()
    active.pausing?.cancel()
    active.watch?.cancel()
    active.wire?.invalidate()
    if let reporter = active.reporter { Task { await reporter.stop() } }
    switch inventoryStatus {
    case .pending: inventoryStatus = .uncertain
    case .acknowledged, .expired: inventoryStatus = .local
    case .refused, .uncertain, .local: break
    }
  }
}
