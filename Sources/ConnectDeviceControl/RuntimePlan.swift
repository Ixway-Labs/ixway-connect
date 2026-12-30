import ConnectReport
import ConnectWire
import Foundation

/// Material from the reviewed, independently authenticated local runtime
/// configuration. The application displays these paths but never opens
/// them or passes them to the child. The worker verifies its own copy.
package struct RuntimePlan: Equatable, Sendable {
  package static let recipeSHA256 =
    "4f5575c2e3323017e088025c29f1b2ac0eaebc56e328e400b6b5a3a05794eeab"
  package static let revisionSHA256 =
    "c03d5445d8348e90d09ac07725e171c4ac3e626b842aca3f8b125a8d672d2fa4"
  package static let manifestSHA256 =
    "a8b0c51577010a279d933d14c2a8ab4b268079d44c5c8830c0a93900f1827c67"
  package static let estimatedBytes: Int64 = 1_106_247_680
  package static let additionalFreeBytes: Int64 =
    645_329_103 + 397_822_176 + 199_141_603 + 67_108_864
  package static let storageBytes: Int64 = 199_141_603 + 397_822_176 + additionalFreeBytes
  package let digest: String
  package let directory: String
  package let stage: String
  package let port: UInt16
  package let inventorySHA256: String
  package let policySHA256: String
  package let receiptSHA256: String

  package init(
    digest: String, directory: String, stage: String, port: UInt16,
    inventorySHA256: String, policySHA256: String, receiptSHA256: String
  ) throws {
    guard
      [digest, inventorySHA256, policySHA256, receiptSHA256].allSatisfy(InstalledBytes.isDigest),
      [directory, stage].allSatisfy(Self.path),
      !(directory + "/").hasPrefix(stage + "/"), !(stage + "/").hasPrefix(directory + "/"),
      port > 1024, port != 11434
    else { throw EnrollmentError.invalidPolicy }
    self.digest = digest
    self.directory = directory
    self.stage = stage
    self.port = port
    self.inventorySHA256 = inventorySHA256
    self.policySHA256 = policySHA256
    self.receiptSHA256 = receiptSHA256
  }

  private static func path(_ value: String) -> Bool {
    value.hasPrefix("/") && (2...1024).contains(value.utf8.count)
      && value.utf8.allSatisfy { (32...126).contains($0) }
      && value.dropFirst().split(separator: "/", omittingEmptySubsequences: false).allSatisfy {
        !$0.isEmpty && $0 != "." && $0 != ".."
      }
  }

  func matches(_ preview: WorkerPreview) -> Bool {
    digest == preview.planSHA256 && Self.storageBytes == preview.storageBytes
      && Self.additionalFreeBytes == preview.additionalFreeBytes
  }
}

package enum RuntimeAction: Equatable, Sendable {
  case preview
  case install(String)
  case load(String)
  case doctor
  case bind(String)
  var limit: Duration {
    switch self {
    case .preview: .seconds(8)
    case .install: .seconds(68)
    case .load: .seconds(38)
    case .doctor: .seconds(21)
    case .bind: .seconds(28)
    }
  }
}

package enum RuntimeStep: Equatable, Sendable {
  case inactive, reviewed, installed, loaded, checked, bound
}

/// Supplied only by an approved site release. Every call is a bounded local
/// operation, never a network request. A receipt, worker reply, desired-state
/// echo or button press alone is insufficient. Never supply a default permit.
/// Close admission synchronously before returning true from withdraw.
/// Only the initial bindingBarrier may retain an unused independent decision
/// for the same measured boot. Any other withdrawal ends that consent.
/// End all permission on parent loss, expiry or a missing local signal.
package protocol RuntimeReview: Sendable {
  func plan(session: DeviceSession, policy: ApprovedPolicy, inventorySHA256: String) throws
    -> RuntimePlan
  func current(_ plan: RuntimePlan, action: RuntimeAction, session: DeviceSession) -> Bool
  func deployment(for plan: RuntimePlan, policy: ApprovedPolicy, residentBytes: Int64) throws
    -> ReviewedDeployment
  func signals(plan: RuntimePlan, identity: Data) -> DeviceSignals
  func publish(_ sample: ReportBundle, plan: RuntimePlan, identity: Data, manual: Bool) -> Bool
  func withdraw(receipt: Data, reason: DeviceWithdrawal) -> Bool
}
