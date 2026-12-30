import ConnectPreview
import ConnectReport
import ConnectWire
import Foundation
import Observation

/// This lock guards the synchronous session check from channel callback
/// threads. A closed session can never be reopened by a delayed callback.
private final class SessionLatch: @unchecked Sendable {
  private let lock = NSLock()
  private var installed = false
  private var closed = false
  private let session: DeviceSession
  private let current: @Sendable () -> Bool

  init(session: DeviceSession, current: @escaping @Sendable () -> Bool) {
    self.session = session
    self.current = current
  }

  func open() throws {
    try lock.withLock {
      guard !installed, !closed else { throw EnrollmentError.stale }
      installed = true
    }
  }

  func stop() { lock.withLock { closed = true } }

  func check(_ receipt: Data) -> Bool {
    guard receipt == session.receipt, lock.withLock({ installed && !closed }) else { return false }
    guard session.current, current() else {
      stop()
      return false
    }
    return lock.withLock { !closed && session.current }
  }
}

public enum SharingState: Equatable, Sendable {
  case paused, waiting, confirming, offering, draining, stopped
}

/// One policy, one sequence and one physical capacity gate per approved
/// session. A current session permits control traffic only. Admission always
/// requires fresh local observations and independent worker authorization.
@MainActor @Observable public final class DeviceHandoff {
  public let attempt: UUID
  public let session: DeviceSession
  public let policy: ApprovedPolicy
  public private(set) var state: SharingState = .paused
  public private(set) var reason: AvailabilityReason = .paused
  public private(set) var deploymentID: String?
  public var deploymentBound: Bool { deploymentID != nil }
  public var reviewedIdentity: Data? { identity }
  var awaitingAvailability: Bool { pending != nil }
  private weak var link: (any DeviceLink)?
  private var identity: Data?
  private let latch: SessionLatch
  private let readings: DeviceReadings
  private var installed = false
  private var pending: Int64?
  @ObservationIgnored private var offerCurrent: @MainActor () -> Bool = { true }
  @ObservationIgnored private lazy var reports = DeviceReports(policy: policy) { [weak self] in
    self?.interrupt()
  }

  init(
    attempt: UUID, session: DeviceSession, policy: ApprovedPolicy, link: any DeviceLink,
    readings: DeviceReadings
  ) {
    self.readings = readings
    self.attempt = attempt
    self.session = session
    self.policy = policy
    self.link = link
    latch = SessionLatch(session: session) { [weak link] in
      link?.current(receipt: session.receipt, attempt: attempt) == true
    }
  }

  public nonisolated func currentSession(receipt: Data) -> Bool { latch.check(receipt) }

  func previewInventory() throws -> ReportBundle {
    guard !installed, state != .stopped else { throw EnrollmentError.stale }
    return try readings.inventory(reports, session.policy)
  }

  func install(_ inventory: ReportBundle) throws {
    guard !installed, state != .stopped, inventory.resourcePolicy == policy.document,
      inventory.availability == nil, let link
    else { throw EnrollmentError.stale }
    try latch.open()
    guard currentSession(receipt: session.receipt) else { throw EnrollmentError.stale }
    installed = true
    try link.install(self, inventory: inventory)
    guard currentSession(receipt: session.receipt) else { throw EnrollmentError.stale }
  }

  func sendFreshInventory() throws {
    guard installed, !deploymentBound, state == .paused, let link,
      currentSession(receipt: session.receipt)
    else { throw EnrollmentError.stale }
    let update = try readings.inventory(reports, session.policy)
    guard update.availability == nil, update.resourcePolicy == policy.document,
      currentSession(receipt: session.receipt)
    else { throw EnrollmentError.stale }
    try link.publish(update, manualResume: false, attempt: attempt)
  }

  /// This is supplied by the trusted worker adapter, never by a form field.
  public func bind(_ deployment: ReviewedDeployment) throws {
    try bind(deployment, initialBarrier: false)
  }

  func bind(_ deployment: ReviewedDeployment, initialBarrier: Bool) throws {
    guard currentSession(receipt: session.receipt) else { throw EnrollmentError.stale }
    if initialBarrier {
      guard state == .paused, !deploymentBound, identity == nil, pending == nil, let link
      else { throw EnrollmentError.stale }
      reports.pause()
      link.withdraw(.bindingBarrier, attempt: attempt)
      guard currentSession(receipt: session.receipt) else { throw EnrollmentError.stale }
    } else {
      pause()
    }
    identity = nil
    deploymentID = nil
    guard let name = try CheckedJSON.object(deployment.identity)["deployment_id"] as? String
    else { throw EnrollmentError.invalidReply }
    try reports.bind(deployment)
    identity = deployment.identity
    deploymentID = name
  }

  public func allowsNewWork(identity: Data) -> Bool {
    guard state == .offering, self.identity == identity,
      currentSession(receipt: session.receipt), let link
    else { return false }
    let status = link.signals(identity: identity, attempt: attempt)
    let permitted = readings.allowsWork(reports, session.policy, identity, status)
    guard permitted, offerCurrent() else {
      interrupt()
      return false
    }
    return state == .offering && currentSession(receipt: session.receipt)
  }

  func restrictAvailability(untilMS limit: Int64) {
    reports.restrictAvailability(untilMS: limit)
  }

  /// Arming is an explicit owner decision. The interaction itself makes
  /// this Mac active. Wait for the first fresh idle observation before
  /// issuing the single manual resume to the worker.
  func arm(while current: @escaping @MainActor () -> Bool = { true }) throws {
    guard state == .paused, let identity, let link, session.policy.allowWorkWhenIdle,
      currentSession(receipt: session.receipt)
    else { throw EnrollmentError.stale }
    let status = link.signals(identity: identity, attempt: attempt)
    guard status.authorityCurrent, status.reconciled, current() else {
      throw EnrollmentError.unavailable
    }
    offerCurrent = current
    state = .waiting
    reason = .active
  }

  func check() {
    guard installed, state != .stopped else { return }
    guard currentSession(receipt: session.receipt), let link else {
      stop(.expired)
      return
    }
    guard let identity, state == .waiting || state == .confirming || state == .offering else {
      return
    }
    let fresh = link.signals(identity: identity, attempt: attempt)
    guard fresh.authorityCurrent, fresh.reconciled, offerCurrent() else {
      interrupt()
      return
    }
    guard fresh.personalContention == false else {
      interrupt(fresh.personalContention == nil ? .missingSignal : .contention)
      return
    }

    do {
      if pending != nil {
        let local = try readings.readiness(session.policy, fresh.personalContention)
        if local != .idle { interrupt(local) }
        return
      }
      let manual = state == .waiting
      if manual {
        reason = try readings.readiness(session.policy, fresh.personalContention)
        guard reason == .idle else {
          if reason != .active && reason != .outsideSchedule { interrupt(reason) }
          return
        }
        try reports.resume()
        state = .confirming
      }
      let report = try readings.sample(reports, session.policy, fresh)
      reason = report.reason
      guard report.reason == .idle, report.availability != nil,
        state == (manual ? .confirming : .offering),
        currentSession(receipt: session.receipt)
      else {
        interrupt()
        return
      }
      let sequence = report.sequence
      pending = sequence
      try link.offer(
        report, manualResume: manual, attempt: attempt,
        current: { [weak self] in self?.canConfirm(sequence, identity: identity) == true },
        confirmed: { [weak self] accepted in
          guard let self, self.pending == sequence else { return }
          guard accepted, self.canConfirm(sequence, identity: identity) else {
            self.interrupt()
            return
          }
          self.pending = nil
          self.state = .offering
        })
    } catch {
      interrupt()
    }
  }

  private func canConfirm(_ sequence: Int64, identity: Data) -> Bool {
    guard pending == sequence, self.identity == identity,
      state == .confirming || state == .offering,
      currentSession(receipt: session.receipt), let link
    else { return false }
    let fresh = link.signals(identity: identity, attempt: attempt)
    return fresh.authorityCurrent && fresh.reconciled && fresh.personalContention == false
      && (try? readings.readiness(session.policy, fresh.personalContention)) == .idle
      && offerCurrent()
  }

  func pause(drain: Bool = false) {
    guard state != .stopped else { return }
    pending = nil
    state = drain ? .draining : .paused
    reason = .paused
    reports.pause()
    link?.withdraw(drain ? .draining : .paused, attempt: attempt)
  }

  private func interrupt(_ cause: AvailabilityReason = .blocked) {
    guard state == .offering || state == .confirming || state == .waiting else { return }
    pending = nil
    state = .paused
    reason = cause
    link?.withdraw(.interrupted, attempt: attempt)
  }

  func stop(_ reason: DeviceWithdrawal) {
    guard state != .stopped else { return }
    pending = nil
    latch.stop()
    state = .stopped
    self.reason = .paused
    deploymentID = nil
    identity = nil
    reports.withdraw()
    link?.withdraw(reason, attempt: attempt)
  }
}
