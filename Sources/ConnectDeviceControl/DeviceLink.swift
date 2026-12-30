import ConnectPreview
import ConnectReport
import ConnectWire
import CryptoKit
import Foundation
import Security

/// Provisioned by the release's gateway integration. No pin, installation,
/// certification key or alternate endpoint is accepted from the browser.
public struct DeviceTrust: Sendable {
  public let origin: String
  public let installationID: UUID
  public let browserURL: URL
  let anchor: Data?
  var anchorID: String? { anchor.map(sha256) }

  public init(origin: String, installationID: UUID, trustAnchor: Data? = nil) throws {
    _ = try Gateway(origin: origin, trustAnchor: trustAnchor)
    guard installationID != .zero, let browser = URL(string: origin + "/me/devices/pair")
    else { throw EnrollmentError.untrustedPeer }
    browserURL = browser
    self.origin = origin
    self.installationID = installationID
    self.anchor = trustAnchor
  }
}

func sha256(_ data: Data) -> String {
  SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
}

/// The issuer and worker independently verify the short-lived Tether leaf.
/// Check the actual worker public point against its DER before enrollment.
public struct DeviceLeaf: Sendable {
  let certificate: Data
  let pending: ChannelRegistration?
  let point: Data
  var digest: String? { pending == nil ? sha256(certificate) : nil }

  /// Defer local installation until the gateway has checked both browser
  /// decisions and independently authenticated both keys.
  public init(registration: ChannelRegistration) {
    self.pending = registration
    self.point = registration.point
    self.certificate = Data()
  }

  public init(certificateDER: Data, channelPublicPoint: Data) throws {
    guard (1...16_384).contains(certificateDER.count), channelPublicPoint.count == 65,
      channelPublicPoint.first == 4,
      let leaf = SecCertificateCreateWithData(nil, certificateDER as CFData),
      SecCertificateCopyData(leaf) as Data == certificateDER,
      let key = SecCertificateCopyKey(leaf),
      SecKeyCopyExternalRepresentation(key, nil) as Data? == channelPublicPoint
    else { throw EnrollmentError.untrustedPeer }
    pending = nil
    certificate = certificateDER
    point = channelPublicPoint
  }
}

/// A separate authenticated response attests the owner of this exact receipt.
/// The six-field enrollment receipt alone never identifies the owner.
public struct DeviceApproval: Sendable {
  let receipt: Data
  let ownerID: UUID
  let approvedAtMS: Int64
  let policyGeneration: Int64
  let runtimeID: String

  public init(
    receipt: Data, ownerID: UUID, approvedAtMS: Int64, policyGeneration: Int64,
    runtimeID: String
  ) {
    self.receipt = receipt
    self.ownerID = ownerID
    self.approvedAtMS = approvedAtMS
    self.policyGeneration = policyGeneration
    self.runtimeID = runtimeID
  }
}

public enum DeviceWithdrawal: Sendable, Equatable {
  /// Close all admission while binding an unoffered, separately approved
  /// idle deployment. This is distinct from an owner pressing Pause.
  case bindingBarrier
  case paused, draining, interrupted, stopped, expired, revoked
}

/// Positive claims must be current at the call site. Never infer a completed
/// turn or an empty queue from these fields.
public struct DeviceSignals: Sendable {
  let personalContention: Bool?
  let authorityCurrent: Bool
  let reconciled: Bool

  public init(personalContention: Bool?, authorityCurrent: Bool, reconciled: Bool) {
    self.personalContention = personalContention
    self.authorityCurrent = authorityCurrent
    self.reconciled = reconciled
  }
}

/// Trusted, in-process boundary. Prepare a new one-session key for each
/// attempt. All synchronous methods are bounded local checks or nonblocking
/// commands. Never pass the permanent enrollment key to this adapter.
@MainActor public protocol DeviceLink: AnyObject, Sendable {
  func prepare(binding: DeviceBinding, fingerprint: String, attempt: UUID) async throws
    -> DeviceLeaf
  func confirm(session: DeviceSession, attempt: UUID) async throws -> DeviceApproval
  func install(_ handoff: DeviceHandoff, inventory: ReportBundle) throws
  nonisolated func current(receipt: Data, attempt: UUID) -> Bool
  func signals(identity: Data, attempt: UUID) -> DeviceSignals
  func publish(_ sample: ReportBundle, manualResume: Bool, attempt: UUID) throws
  /// Check local conditions immediately before sending and only confirm
  /// the exact worker acknowledgement. Never queue or retry an offer.
  func offer(
    _ sample: ReportBundle, manualResume: Bool, attempt: UUID,
    current: @escaping @MainActor () -> Bool,
    confirmed: @escaping @MainActor (Bool) -> Void
  ) throws
  func withdraw(_ reason: DeviceWithdrawal, attempt: UUID)
}
