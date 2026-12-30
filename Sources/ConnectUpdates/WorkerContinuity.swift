import ConnectWire
import CryptoKit
import Foundation

/// The local operator-approved check. Use the exact assignment, turn and
/// authority fingerprints used by the worker's journal. Never infer them
/// from the result of the check or from a gateway receipt.
public struct WorkerAttempt: Codable, Equatable, Sendable {
  /// The native bridge records its first delivered bytes before completion.
  /// A direct journal check can record only complete delivery. Choose the
  /// expected path before reconnect so no extra commit is ever tolerated.
  public enum Delivery: String, Codable, Sendable { case complete, partialThenComplete }

  public let id: String
  public let assignmentSHA256: String
  public let turnSHA256: String
  public let delivery: Delivery
  let fence: Fence

  public init(
    id: String, assignmentSHA256: String, turnSHA256: String,
    resourceSHA256: String, identitySHA256: String, ownerEpoch: UInt64,
    enrollment: UInt64, session: UInt64, desired: UInt64, delivery: Delivery
  ) throws {
    self.id = id
    self.assignmentSHA256 = assignmentSHA256
    self.turnSHA256 = turnSHA256
    self.delivery = delivery
    self.fence = Fence(
      resource: resourceSHA256, identity: identitySHA256, epoch: ownerEpoch,
      enrollment: enrollment, session: session, desired: desired)
    guard valid else { throw UpdateError.incompatibleCustody }
  }

  var valid: Bool {
    validID(id) && hex(assignmentSHA256, 64) && hex(turnSHA256, 64) && fence.valid
  }
}

/// A single publication from the independent local checkpoint custodian.
/// Capture the complete frame synchronously at publication, before another
/// journal commit. Supply the published sequence and digest independently.
public struct WorkerPublication: Sendable {
  let sequence: UInt64
  let sha256: String
  let frame: Data

  public init(sequence: UInt64, sha256: String, frame: Data) {
    self.sequence = sequence
    self.sha256 = sha256
    self.frame = frame
  }
}

/// Read the complete local attempts.v1 frame and a fresh, independent
/// checkpoint in a single custody observation. The digest in the drain
/// must be the witnessed checkpoint SHA-256. No remote checkpoint or
/// authority supplied by the reconnect callback is sufficient.
public struct WorkerWitness: Sendable {
  let drain: Drain
  let sequence: UInt64
  let frame: Data

  var publication: WorkerPublication {
    WorkerPublication(sequence: sequence, sha256: drain.journalDigest, frame: frame)
  }

  public init(drain: Drain, sequence: UInt64, frame: Data) {
    self.drain = drain
    self.sequence = sequence
    self.frame = frame
  }
}

private let maximum: UInt64 = 9_007_199_254_740_991

private func validID(_ id: String) -> Bool {
  guard (1...128).contains(id.utf8.count) else { return false }
  return id.utf8.enumerated().allSatisfy { index, byte in
    (48...57).contains(byte) || (65...90).contains(byte) || (97...122).contains(byte)
      || (index > 0 && [45, 46, 58, 95].contains(byte))
  }
}

private func integer(_ value: Any?) -> UInt64? {
  guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(),
    ["i", "q", "s", "l"].contains(String(cString: number.objCType)),
    number.int64Value >= 0, number.uint64Value <= maximum
  else { return nil }
  return number.uint64Value
}

struct Fence: Codable, Equatable, Sendable {
  let resource: String
  let identity: String
  let epoch: UInt64
  let enrollment: UInt64
  let session: UInt64
  let desired: UInt64

  var valid: Bool {
    hex(resource, 64) && hex(identity, 64)
      && [epoch, enrollment, session, desired].allSatisfy { (1...maximum).contains($0) }
  }

  func covers(_ prior: Self) -> Bool {
    resource == prior.resource && epoch >= prior.epoch && enrollment >= prior.enrollment
      && session >= prior.session && desired >= prior.desired
      && (identity == prior.identity || enrollment > prior.enrollment || session > prior.session
        || desired > prior.desired)
  }
}

/// The only publications permitted during one reviewed check. The journal
/// can erase an earlier cancellation reason on finish, so a final receipt
/// and commit count alone cannot distinguish these paths.
private enum Transition {
  case activate, admit, submit, accept, partial, deliver, finish

  func check(_ row: [String: Any], attempt: WorkerAttempt) throws {
    let expected: (phase: String, reason: String, delivery: String)
    switch self {
    case .activate: throw UpdateError.incompatibleCustody
    case .admit: expected = ("pending", "pending", "none")
    case .submit: expected = ("submitted", "uncertain", "none")
    case .accept: expected = ("accepted", "none", "none")
    case .partial: expected = ("accepted", "none", "partial")
    case .deliver: expected = ("accepted", "none", "complete")
    case .finish: expected = ("completed", "none", "complete")
    }
    guard row.count == 7, row["sha"] as? String == attempt.assignmentSHA256,
      row["turn"] as? String == attempt.turnSHA256, row["proof"] as? String == "",
      row["phase"] as? String == expected.phase, row["reason"] as? String == expected.reason,
      row["delivery"] as? String == expected.delivery,
      let resolved = integer(row["resolved"]), (resolved > 0) == (self == .finish)
    else { throw UpdateError.incompatibleCustody }
  }
}

/// Compare every published frame to the original quiet ledger. Only the
/// approved attempt can be nonterminal, and only at its expected step.
struct WorkerLedger {
  private let initial: Snapshot
  let drain: Drain

  init(_ witness: WorkerWitness) throws {
    try witness.drain.requireQuiet()
    self.initial = try Snapshot(witness.publication)
    self.drain = witness.drain
  }

  func checkBefore(_ original: Drain, attempt: WorkerAttempt) throws {
    try drain.check(original)
    // The worker reserves the last slot for missing records.
    guard attempt.valid, drain.generation > 0,
      initial.sequence + UInt64(transitions(for: attempt).count) <= maximum,
      initial.entries.count < 4095, initial.entries[attempt.id] == nil,
      !initial.entries.values.contains(where: {
        $0.sha == attempt.assignmentSHA256 || $0.turn == attempt.turnSHA256
      }),
      initial.fence.map(attempt.fence.covers) ?? true
    else { throw UpdateError.incompatibleCustody }
  }

  private func transitions(for attempt: WorkerAttempt) -> [Transition] {
    var path: [Transition] = []
    if initial.fence != attempt.fence { path.append(.activate) }
    path += [.admit, .submit, .accept]
    if attempt.delivery == .partialThenComplete { path.append(.partial) }
    return path + [.deliver, .finish]
  }

  /// Consume at most seven frames and one end marker, then independently
  /// confirm the last committed head while admission is still closed.
  func confirm(
    _ attempt: WorkerAttempt, nextPublication: () throws -> WorkerPublication?,
    observe: () throws -> WorkerWitness
  ) throws -> Drain {
    var lastDigest: String?
    var sequence = initial.sequence
    for step in transitions(for: attempt) {
      sequence += 1
      guard let publication = try nextPublication(), publication.sequence == sequence
      else { throw UpdateError.incompatibleCustody }
      let snapshot = try Snapshot(publication, transition: (step, attempt))
      guard snapshot.nonce == initial.nonce, snapshot.fence == attempt.fence,
        snapshot.entries == initial.entries
      else { throw UpdateError.incompatibleCustody }
      lastDigest = publication.sha256
    }
    guard try nextPublication() == nil else { throw UpdateError.incompatibleCustody }
    let final = try WorkerLedger(observe())
    guard final.initial.sequence == sequence, final.drain.journalDigest == lastDigest,
      final.drain.generation >= drain.generation, final.drain.revocation == drain.revocation
    else { throw UpdateError.incompatibleCustody }
    return final.drain
  }
}

/// Decode a bounded attempts.v1 frame. Retain only the terminal rows for
/// comparison, after checking and removing the single expected probe row.
private struct Snapshot {
  let nonce: String
  let fence: Fence?
  let entries: [String: Receipt]
  let sequence: UInt64

  init(_ publication: WorkerPublication, transition: (Transition, WorkerAttempt)? = nil) throws {
    let frame = publication.frame
    guard (37..<4_194_304).contains(frame.count), frame.starts(with: [73, 88, 74, 1])
    else { throw UpdateError.incompatibleCustody }
    let bytes = frame.dropFirst(36)
    let hash = SHA256.hash(data: bytes)
    guard frame.dropFirst(4).prefix(32).elementsEqual(hash),
      hash.map({ String(format: "%02x", $0) }).joined() == publication.sha256,
      let object = try? CheckedJSON.object(bytes), object.count == 6,
      integer(object["schema"]) == 1, integer(object["sequence"]) == publication.sequence,
      let blocked = object["blocked"] as? NSNumber,
      CFGetTypeID(blocked) == CFBooleanGetTypeID(), !blocked.boolValue,
      let nonce = object["nonce"] as? String, hex(nonce, 64),
      let source = object["fence"] as? [String: Any],
      var rows = object["entries"] as? [String: [String: Any]], rows.count <= 4096,
      rows.keys.allSatisfy(validID)
    else { throw UpdateError.incompatibleCustody }
    if source.isEmpty {
      guard rows.isEmpty, publication.sequence == 0 else { throw UpdateError.incompatibleCustody }
      self.fence = nil
    } else {
      guard source.count == 6, let resource = source["resource"] as? String,
        let identity = source["identity"] as? String, let epoch = integer(source["epoch"]),
        let enrollment = integer(source["enrollment"]), let session = integer(source["session"]),
        let desired = integer(source["desired"]), publication.sequence > 0
      else { throw UpdateError.incompatibleCustody }
      let binding = Fence(
        resource: resource, identity: identity, epoch: epoch,
        enrollment: enrollment, session: session, desired: desired)
      guard binding.valid else { throw UpdateError.incompatibleCustody }
      self.fence = binding
    }
    if let (step, attempt) = transition, step != .activate {
      guard let row = rows.removeValue(forKey: attempt.id) else {
        throw UpdateError.incompatibleCustody
      }
      try step.check(row, attempt: attempt)
    }
    self.entries = try rows.mapValues(Receipt.init)
    self.nonce = nonce
    self.sequence = publication.sequence
  }
}

private struct Receipt: Equatable {
  let sha: String
  let turn: String
  let phase: String
  let reason: String
  let delivery: String
  let resolved: UInt64
  let proof: String

  init(_ row: [String: Any]) throws {
    guard row.count == 7, let sha = row["sha"] as? String, hex(sha, 64),
      let proof = row["proof"] as? String, proof.isEmpty || hex(proof, 64),
      let turn = row["turn"] as? String, hex(turn, 64) || (turn.isEmpty && !proof.isEmpty),
      let phase = row["phase"] as? String, let reason = row["reason"] as? String,
      let delivery = row["delivery"] as? String,
      ["none", "partial", "complete"].contains(delivery),
      let resolved = integer(row["resolved"]), resolved > 0
    else { throw UpdateError.incompatibleCustody }
    switch (phase, reason) {
    case ("completed", "none"), ("cancelled", "confirmed"): break
    case ("refused_before_start", _)
    where delivery == "none"
      && [
        "invalid_request", "capacity", "deadline", "unsupported", "unavailable", "not_authorized",
      ].contains(reason):
      break
    default: throw UpdateError.incompatibleCustody
    }
    self.sha = sha
    self.turn = turn
    self.phase = phase
    self.reason = reason
    self.delivery = delivery
    self.resolved = resolved
    self.proof = proof
  }
}
