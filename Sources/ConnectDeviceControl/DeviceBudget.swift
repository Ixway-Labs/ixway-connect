import ConnectPreview
import ConnectReport
import Foundation

/// Whole MiB. Daily UTC windows never depend on local timezone changes.
public struct DeviceBudget: Equatable, Codable, Sendable {
  public var memoryMiB = 3072
  public var reserveMiB = 8192
  public var storageMiB = 2048
  public var minimumFreeMiB = 8192
  public var idleAllowed = false
  public var startHourUTC = 0
  public var endHourUTC = 24

  public init() {}

  public func policy() throws -> OwnerPolicy {
    guard (0...23).contains(startHourUTC), (1...24).contains(endHourUTC),
      startHourUTC < endHourUTC
    else { throw PreviewError.invalidSchedule }
    let days = try (1...7).map {
      try UTCWindow(weekday: $0, startMinuteUTC: 60 * startHourUTC, endMinuteUTC: 60 * endHourUTC)
    }
    return try OwnerPolicy(
      memoryLimitBytes: bytes(memoryMiB), reserveMemoryBytes: bytes(reserveMiB),
      storageLimitBytes: bytes(storageMiB), minimumFreeStorageBytes: bytes(minimumFreeMiB),
      schedule: idleAllowed ? .scheduled(days) : .paused, allowWorkWhenIdle: idleAllowed)
  }

  private func bytes(_ value: Int) throws -> Int64 {
    guard (1...8_589_934_591).contains(value) else { throw PreviewError.invalidLimit }
    return Int64(value) * 1_048_576
  }
}

struct AccountBinding: Codable, Equatable, Sendable {
  let ownerID: UUID
  let policyGeneration: Int64
  let approvedAtMS: Int64
  let runtimeID: String
  let enrollmentGeneration: Int64
  let policySHA256: String
}

struct Registration: Codable, Equatable, Sendable {
  let origin: String
  let installationID: UUID
  let deviceID: UUID
  let fingerprint: String
  let trustAnchorID: String?
  let budget: DeviceBudget
  var revision = UUID()
  var lastPoint: String?
  var lastLeaf: String?
  var proofSubmitted = false
  var account: AccountBinding?
  var sessionGeneration: Int64 = 0

  var binding: DeviceBinding {
    get throws {
      try DeviceBinding(origin: origin, installationID: installationID, deviceID: deviceID)
    }
  }

  func matches(_ trust: DeviceTrust) -> Bool {
    origin == trust.origin && installationID == trust.installationID
      && trustAnchorID == trust.anchorID
  }

  func approved(_ response: DeviceApproval, session: DeviceSession) throws -> (
    ApprovedPolicy, Registration
  ) {
    guard session.current, let approval = session.approval, approval.ownerID == response.ownerID,
      approval.approvedAtMS == response.approvedAtMS,
      approval.policyGeneration == response.policyGeneration,
      approval.runtimeID == response.runtimeID,
      response.receipt == session.receipt, session.binding == (try binding),
      session.fingerprint == fingerprint, session.channelSHA256 == lastLeaf,
      session.sessionGeneration > sessionGeneration, session.policy == (try budget.policy()),
      response.runtimeID == "ollama", response.ownerID != UUID.zero
    else { throw EnrollmentError.stale }

    let policy = try ApprovedPolicy(
      session: session, runtime: response.runtimeID, ownerID: response.ownerID,
      approvedAtMS: response.approvedAtMS, generation: response.policyGeneration)
    let accepted = AccountBinding(
      ownerID: response.ownerID, policyGeneration: response.policyGeneration,
      approvedAtMS: response.approvedAtMS, runtimeID: response.runtimeID,
      enrollmentGeneration: session.enrollmentGeneration, policySHA256: policy.sha256)
    guard account == nil || account == accepted else { throw EnrollmentError.stale }
    var updated = self
    updated.revision = UUID()
    updated.account = accepted
    updated.sessionGeneration = session.sessionGeneration
    return (policy, updated)
  }
}

extension UUID {
  static var zero: UUID {
    UUID(uuid: (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
  }
}
