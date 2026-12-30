import ConnectPreview
import ConnectWire
import Foundation

/// Reviewed locally and supplied separately from device pairing. Keep timestamps
/// and identifiers stable between checks, or the reviewed policy digest changes.
public struct ApprovedPolicy: Sendable {
  let session: DeviceSession
  let runtime: String
  let generation: Int64
  let at: Int64
  public let document: Data
  public let sha256: String
  public let autoResume: Bool

  public init(
    session: DeviceSession, runtime: String, ownerID: UUID, approvedAtMS: Int64,
    generation: Int64, ownerAutoResume: Bool = false
  ) throws {
    guard session.current, approvedAtMS > 0, approvedAtMS <= nowMS(),
      (1...maxWire).contains(generation), validID(runtime)
    else { throw EnrollmentError.invalidPolicy }
    let encoder = JSONEncoder()
    var policy = try CheckedJSON.object(encoder.encode(PolicyPreview(policy: session.policy)))
    try identify(&policy, session)
    policy["installation_id"] = session.binding.installationID.wire
    policy["device_id"] = session.binding.deviceID.wire
    policy["generation"] = generation
    policy["approved_by"] = ownerID.wire
    policy["approved_at_ms"] = approvedAtMS
    policy["runtime_id"] = runtime
    self.session = session
    self.runtime = runtime
    self.generation = generation
    self.at = approvedAtMS
    self.document = try encode(policy)
    self.sha256 = try encode([
      "contract": "ixway.inference-device", "kind": "resource_policy", "document": policy,
    ]).digest
    self.autoResume = ownerAutoResume
  }
}

private func validID(_ id: String) -> Bool {
  let isAlphaNumeric: (UInt8) -> Bool = {
    (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0)
  }
  return (1...128).contains(id.utf8.count) && id.utf8.first.map(isAlphaNumeric) == true
    && id.utf8.allSatisfy { isAlphaNumeric($0) || [45, 46, 58, 95].contains($0) }
}

private func digest(_ value: String) -> Bool {
  value.utf8.count == 64
    && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
}

private func identify(_ preview: inout Document, _ session: DeviceSession) throws {
  guard let rows = preview["resources"] as? [Document], rows.count == 1,
    var row = rows.first, row["resource_id"] as? String == InventoryResource.id
  else { throw EnrollmentError.invalidPolicy }
  row["resource_id"] = session.resourceID
  preview["resources"] = [row]
}

/// These values come from separately reviewed evidence and fresh operator
/// approval. An identity on a report never authorizes the device to serve.
public struct ReviewedDeployment: Sendable {
  public let identity: Data
  public let policy: ApprovedPolicy
  public let operatorAutoResume: Bool
  let deadline: Deadline
  let memoryRequired: Int64
  let fence: Data

  public init(
    policy: ApprovedPolicy, expectedPolicySHA256: String, runtimeBootID: UUID,
    deploymentID: String, desiredGeneration: Int64, revisionSHA256: String,
    evidenceSHA256: String, validUntilMS: Int64, memoryRequired: Int64,
    operatorAutoResume: Bool = false
  ) throws {
    let session = policy.session
    guard session.current, policy.sha256 == expectedPolicySHA256,
      (1...maxWire).contains(desiredGeneration), digest(revisionSHA256), digest(evidenceSHA256),
      validID(deploymentID), (1...session.policy.memoryLimitBytes).contains(memoryRequired)
    else { throw EnrollmentError.invalidPolicy }
    deadline = try Deadline(until: validUntilMS, from: nowMS(), start: .now, maximum: 86_400_000)
    var fence = try session.baseFence()
    fence["runtime_id"] = policy.runtime
    fence["runtime_boot_id"] = runtimeBootID.wire
    fence["desired_generation"] = desiredGeneration
    identity = try encode([
      "schema_version": 2, "fence": fence, "public_key_sha256": session.fingerprint,
      "resource_id": session.resourceID, "deployment_id": deploymentID,
      "policy_sha256": policy.sha256,
      "revision_sha256": revisionSHA256, "evidence_sha256": evidenceSHA256,
    ])
    self.fence = try encode(fence)
    self.operatorAutoResume = operatorAutoResume
    self.policy = policy
    self.memoryRequired = memoryRequired
  }
}

extension DeviceSession {
  fileprivate func baseFence() throws -> Document {
    guard let fence = try CheckedJSON.object(receipt)["fence"] as? Document else {
      throw EnrollmentError.invalidReply
    }
    return fence
  }
}

public struct ReportBundle: Sendable {
  public let inventory: Data
  public let resourcePolicy: Data
  public let availability: Data?
  public let reason: AvailabilityReason
  public let sequence: Int64
  let source: InventoryPreview
  // Historical information only. Never supply a cached observation to the worker.
  var reportedAvailable: Bool { availability != nil && reason == .idle }
}

/// Own one per authenticated session. All links share one sequence and local
/// gate. The worker has a separate durable single-flight ledger. Revocation
/// closes this gate permanently without changing any outstanding hold.
@MainActor
public final class DeviceReports {
  private let policy: ApprovedPolicy
  private var deployment: ReviewedDeployment?
  private var sequence: Int64 = 0
  private var revoked = false
  private var paused = true
  private var interrupted = false
  private var lastSample: Date?
  private var availabilityLimit: Int64?
  private var needsNewReading = ContinuousClock.now
  private let invalidate: () -> Void
  private lazy var probe = MacPreview { [weak self] in self?.interrupt() }

  public init(policy: ApprovedPolicy, invalidate: @escaping @MainActor () -> Void) {
    self.policy = policy
    self.invalidate = invalidate
  }

  /// A change in the reviewed deployment always needs a fresh local decision.
  public func bind(_ reviewed: ReviewedDeployment) throws {
    guard !revoked, reviewed.policy.session.receipt == policy.session.receipt,
      reviewed.policy.sha256 == policy.sha256, reviewed.policy.autoResume == policy.autoResume,
      reviewed.policy.session.policy == policy.session.policy, policy.session.current,
      reviewed.deadline.current()
    else { throw EnrollmentError.invalidPolicy }
    deployment = reviewed
    pause()
  }

  public func pause() {
    paused = true
    interrupt()
  }
  public func withdraw() {
    revoked = true
    deployment = nil
    pause()
  }

  public func interrupt() {
    interrupted = true
    needsNewReading = .now
    invalidate()
  }

  /// Shorten future observations for this session. A later sample or
  /// rebind cannot extend the independent consent used to create them.
  package func restrictAvailability(untilMS limit: Int64) {
    availabilityLimit = min(availabilityLimit ?? limit, limit)
  }

  /// A manual resume requests a new observation. It never reactivates a report.
  public func resume() throws {
    guard !revoked, let deployment, deployment.deadline.current(), policy.session.current else {
      throw EnrollmentError.expired
    }
    paused = false
    interrupted = false
    needsNewReading = .now
  }

  /// Call at both reservation and engine handoff on the agent's control
  /// queue. The caller must check live authority and outstanding custody too.
  public func allowsNewWork(
    identity: Data, personalContention: Bool?, authorityCurrent: Bool, reconciled: Bool
  ) -> Bool {
    guard !revoked, !paused, authorityCurrent, reconciled, let deployment,
      deployment.identity == identity
    else { return false }
    return
      (try? sample(
        personalContention: personalContention, authorityCurrent: authorityCurrent,
        reconciled: reconciled
      ).reportedAvailable) == true
  }

  /// Call synchronously before every admission, even if the gateway has
  /// just received a positive report. No previous verdict is consulted.
  public func sample(
    personalContention: Bool?, authorityCurrent: Bool,
    reconciled: Bool
  ) throws -> ReportBundle {
    do {
      let preview = try probe.inspect(
        policy: policy.session.policy, consent: !revoked,
        paused: paused, personalContention: personalContention)
      return try record(preview, authorityCurrent: authorityCurrent, reconciled: reconciled)
    } catch {
      interrupt()
      throw error
    }
  }

  func record(_ preview: OfflinePreview, authorityCurrent: Bool, reconciled: Bool) throws
    -> ReportBundle
  {
    let sample = preview.disclosure
    let verdict = sample.availability
    let session = policy.session
    guard !revoked, session.current, sequence < maxWire else { throw EnrollmentError.expired }
    guard sample.inventory.isFresh(), verdict.isFresh(), sample.inventory.observedAtMS >= policy.at,
      sample.inventory.taken(after: needsNewReading), sample.inventory.platform == "apple_silicon",
      sample.resourcePolicy?.policy == session.policy
    else { throw EnrollmentError.stale }
    let instant = Date(timeIntervalSince1970: Double(verdict.observedAtMS) / 1000)
    guard lastSample.map({ instant >= $0 }) ?? true else { throw EnrollmentError.stale }
    lastSample = instant
    needsNewReading = .now
    sequence += 1
    var inventory = try CheckedJSON.object(JSONEncoder().encode(sample.inventory))
    try identify(&inventory, session)
    inventory["sequence"] = sequence
    inventory["fence"] = try session.baseFence()
    var report: Data?
    var reason = AvailabilityReason.paused
    if let deployment {
      guard deployment.deadline.current() else { throw EnrollmentError.expired }
      inventory["fence"] = try CheckedJSON.object(deployment.fence)
      let canResume = policy.autoResume && deployment.operatorAutoResume
      let ready =
        authorityCurrent && reconciled
        && (preview.local.usableNowBytes ?? 0) >= deployment.memoryRequired
      if paused {
        reason = .paused
      } else if !verdict.available {
        reason = verdict.reason
      } else if !ready {
        reason = .blocked
      } else if interrupted && !canResume {
        reason = .paused
      } else {
        reason = .idle
      }
      if reason != .idle {
        interrupt()
      } else {
        interrupted = false
      }
      // The worker accepts at most five seconds of local evidence. Preserve
      // the original observation and shorten it at every earlier deadline.
      let cutoff = min(
        verdict.expiresAtMS, verdict.observedAtMS + 5_000,
        session.expiresAtMS, deployment.deadline.limit, availabilityLimit ?? maxWire)
      guard cutoff > nowMS() else { throw EnrollmentError.stale }
      report = try encode([
        "schema_version": 2, "identity": CheckedJSON.object(deployment.identity),
        "sequence": sequence, "observed_at_ms": verdict.observedAtMS,
        "valid_for_ms": cutoff - verdict.observedAtMS, "available": reason == .idle,
        "reason": reason.rawValue, "owner_resume": policy.autoResume,
        "operator_resume": deployment.operatorAutoResume,
      ])
    }
    return try ReportBundle(
      inventory: encode(inventory), resourcePolicy: policy.document,
      availability: report, reason: reason, sequence: sequence, source: sample.inventory)
  }
}
