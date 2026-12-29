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

/// One foreground commissioning attempt, never a serving backend. The
/// independently approved device key stays in the signed device app.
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

    init(id: UUID, binding: DeviceBinding, fingerprint: String) {
      self.id = id
      self.binding = binding
      self.fingerprint = fingerprint
    }
  }

  private let channel: InstalledChannel
  private let open: Open
  private let reporter: Reporter
  nonisolated private let authority: InstalledAuthority
  @ObservationIgnored private var live: Attempt?
  // A canceled HTTPS request may still unwind after the UI has stopped.
  // Keep the only submission slot fenced across session replacements.
  @ObservationIgnored private var publication: UUID?
  private var inventoryStatus: InstalledInventoryStatus = .local
  var delivery: InstalledInventoryStatus {
    if case .acknowledged = inventoryStatus {
      guard let active = live, active.receipt?.current == true, authority.authorized(active.ticket)
      else { return .expired }
    }
    return inventoryStatus
  }

  convenience init(site: InstalledSite) {
    self.init(
      channel: site.channel,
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
    channel: InstalledChannel, open: @escaping Open, reporter: @escaping Reporter,
    authority: InstalledAuthority = InstalledAuthority()
  ) {
    self.channel = channel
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
      try await wire.greet()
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
      try await wire.accept(session)
      try require(active)
      try authority.accept(session, attempt: attempt, ticket: active.ticket, worker: wire)
      active.step = .accepted
      active.session = session
      let ticket = active.ticket
      active.watch = Task { @MainActor [weak self] in
        while !Task.isCancelled {
          do { try await Task.sleep(for: .seconds(2)) } catch { return }
          guard let self, await self.refresh(ticket) else { return }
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

  private func refresh(_ ticket: UUID) async -> Bool {
    guard let active = live, active.ticket == ticket, let wire = active.wire,
      let session = active.session
    else { return false }
    do {
      guard current(receipt: session.receipt, attempt: active.id) else {
        throw EnrollmentError.stale
      }
      try await wire.check()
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
    DeviceSignals(personalContention: nil, authorityCurrent: false, reconciled: false)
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
      guard !manualResume else { throw EnrollmentError.denied }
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
    guard authority.authorized(ticket), publication == nil, active.sending == nil,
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
    guard reason == .paused || reason == .draining, active.sending == nil,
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

  private func retire(_ ticket: UUID) {
    guard let active = live, active.ticket == ticket else { return }
    authority.revoke(ticket)
    live = nil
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
