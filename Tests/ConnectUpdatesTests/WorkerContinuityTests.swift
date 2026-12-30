import CryptoKit
import Foundation
import Testing

@testable import ConnectUpdates

/// A synthetic attempts.v1 journal with an independent approval and a
/// publication for every change, including intermediate holds.
struct SyntheticJournal {
  var sequence: UInt64 = 0
  var nonce = digest(Data("journal".utf8))
  var fence: [String: Any] = [:]
  var entries: [String: [String: Any]] = [:]
  var blocked = false
  var generation: UInt64 = 4
  var revocation: UInt64 = 1
  var revoked = false
  var unresolved: UInt64 = 0

  func approve(
    _ number: Int? = nil, session: UInt64 = 1, delivery: WorkerAttempt.Delivery = .complete
  ) throws -> WorkerAttempt {
    let index = number ?? (entries.count + 1)
    return try WorkerAttempt(
      id: "check-\(index)", assignmentSHA256: digest(Data("assignment-\(index)".utf8)),
      turnSHA256: digest(Data("turn-\(index)".utf8)),
      resourceSHA256: digest(Data("resource".utf8)),
      identitySHA256: digest(Data("identity-\(session)".utf8)),
      ownerEpoch: session, enrollment: 1, session: session, desired: 1, delivery: delivery)
  }

  var publications: [WorkerPublication] = []

  mutating func nextPublication() -> WorkerPublication? {
    publications.isEmpty ? nil : publications.removeFirst()
  }

  private mutating func publish() throws {
    sequence += 1
    let next = try observe().publication
    publications.append(next)
  }

  mutating func complete(_ attempt: WorkerAttempt, lateCancel: Bool = false) throws {
    publications.removeAll()
    let next = attempt.fence
    if fence["identity"] as? String != next.identity {
      fence = [
        "resource": next.resource, "identity": next.identity, "epoch": next.epoch,
        "enrollment": next.enrollment, "session": next.session, "desired": next.desired,
      ]
      try publish()
    }
    var events = [
      ("pending", "pending", "none"), ("submitted", "uncertain", "none"),
      ("accepted", "none", "none"),
    ]
    if attempt.delivery == .partialThenComplete && !lateCancel {
      events.append(("accepted", "none", "partial"))
    }
    events.append(("accepted", "none", "complete"))
    // Same final row and write count as an approved partial delivery.
    if lateCancel { events.append(("accepted", "cancel_requested", "complete")) }
    events.append(("completed", "none", "complete"))
    for (phase, reason, delivery) in events {
      entries[attempt.id] = [
        "sha": attempt.assignmentSHA256, "turn": attempt.turnSHA256, "phase": phase,
        "delivery": delivery, "reason": reason, "proof": "",
        "resolved": phase == "completed" ? 1_800_000_000_000 : 0,
      ]
      try publish()
    }
  }

  func observe(_ modify: (inout [String: Any]) -> Void = { _ in }) throws -> WorkerWitness {
    var ledger: [String: Any] = [
      "schema": 1, "sequence": sequence, "nonce": nonce, "fence": fence, "entries": entries,
      "blocked": blocked,
    ]
    modify(&ledger)
    let bytes = try JSONSerialization.data(withJSONObject: ledger, options: [.sortedKeys])
    let drain = Drain(
      closed: true, executing: 0, unresolved: unresolved, journalDigest: digest(bytes),
      generation: generation, revocation: revocation, revoked: revoked)
    let frame = Data([73, 88, 74, 1]) + Data(SHA256.hash(data: bytes)) + bytes
    return WorkerWitness(drain: drain, sequence: sequence, frame: frame)
  }
}

extension Local {
  func finishWorker(_ stage: StagedInstaller, _ current: Installed) throws {
    let approved = try worker.approve()
    try canary.finishWorker(
      stage.manifest, installed: current, approved: approved,
      observe: { try self.worker.observe() },
      nextPublication: { self.worker.nextPublication() },
      reconnect: { claim in
        #expect(claim == approved)
        try self.worker.complete(claim)
        return fullCheck
      })
  }

  fileprivate func prepareUpgrade() throws -> (StagedInstaller, Installed, StagedInstaller) {
    let old = try install()
    let target = try stage(descriptor("2.0.0", 2))
    let installed = try Installed(target.manifest.release)
    try canary.begin(target, current: old, approval: .install(sha256: installed.digest)) {
      try self.worker.observe().drain
    }
    let rollback = try stage(descriptor("1.0.0", 3, from: installed.digest))
    return (target, installed, rollback)
  }
}

@Test func workerClaimPrecedesObservationAndRejectsCompetingRollback() throws {
  let t = try Local()
  let (target, current, rollback) = try t.prepareUpgrade()
  let original = try t.worker.observe().drain
  let approved = try t.worker.approve(session: 2, delivery: .partialThenComplete)
  var observations = 0
  var dispatched = 0

  func competingUpdate() throws {
    // Reconstruct a second updater over the same persisted checkpoint.
    let other = t.canary
    #expect(throws: UpdateError.halted) { try other.requireCurrent(current) }
    #expect(throws: UpdateError.blocked) {
      try other.begin(
        rollback, current: current,
        approval: .rollback(from: current.digest, to: rollback.manifest.release.sha256)
      ) {
        Issue.record("A pending or claimed check allowed a competing drain")
        return original
      }
    }
  }

  try competingUpdate()
  #expect(throws: UpdateError.halted) {
    try t.canary.finish(target.manifest, installed: current, drain: original) {
      Issue.record("A self-reported worker check reached reconnect")
      return (fullCheck, original)
    }
  }
  try t.canary.finishWorker(
    target.manifest, installed: current, approved: approved,
    observe: {
      try competingUpdate()
      let bytes = try #require(try t.store.read(.worker))
      let mark = try #require(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
      #expect(mark["status"] as? String == "probing")
      let claim = try #require(mark["attempt"] as? [String: Any])
      #expect(claim["assignmentSHA256"] as? String == approved.assignmentSHA256)
      #expect(dispatched == observations)
      observations += 1
      return try t.worker.observe()
    },
    nextPublication: {
      try competingUpdate()
      return t.worker.nextPublication()
    },
    reconnect: { attempt in
      try competingUpdate()
      #expect(throws: UpdateError.halted) { try t.finishWorker(target, current) }
      #expect(attempt == approved)
      dispatched += 1
      try t.worker.complete(attempt)
      return fullCheck
    })
  #expect(observations == 2 && dispatched == 1)
  try t.canary.requireCurrent(current)
  #expect(throws: UpdateError.halted) { try t.finishWorker(target, current) }
}

@Test func interruptedOrRevokedCanaryKeepsAccessAndProhibitsRetry() throws {
  for fault in [
    "revoked", "revocation", "generation", "hold", "journal", "failed", "throw", "lost",
    "credential", "lease", "check", "unobserved", "lateCancel", "lostEnd", "missing", "extra",
  ] {
    let t = try Local()
    let access = try t.install(.access)
    let (target, current, rollback) = try t.prepareUpgrade()
    let original = try t.worker.observe().drain
    let attempt = try t.worker.approve(delivery: .partialThenComplete)
    t.worker.generation = 8
    var dispatched = 0
    #expect(throws: UpdateError.self) {
      try t.canary.finishWorker(
        target.manifest, installed: current, approved: attempt,
        observe: {
          if dispatched > 0 && fault == "lost" { throw UpdateError.storage }
          return try t.worker.observe()
        },
        nextPublication: {
          let publication = t.worker.nextPublication()
          if fault == "lostEnd" && publication == nil { throw UpdateError.storage }
          return publication
        },
        reconnect: { claim in
          dispatched += 1
          if fault == "throw" { throw UpdateError.transport }
          if fault != "unobserved" {
            try t.worker.complete(claim, lateCancel: fault == "lateCancel")
          }
          switch fault {
          case "missing": t.worker.publications.remove(at: 2)
          case "extra": t.worker.publications.append(try t.worker.observe().publication)
          case "revoked": t.worker.revoked = true
          case "revocation": t.worker.revocation += 1
          case "generation": t.worker.generation = original.generation
          case "hold": t.worker.unresolved = 1
          case "journal": t.worker.nonce = digest(Data("replaced".utf8))
          case "failed": return .failed
          case "credential": return .worker(credential: false, freshLease: true, boundedCheck: true)
          case "lease": return .worker(credential: true, freshLease: false, boundedCheck: true)
          case "check": return .worker(credential: true, freshLease: true, boundedCheck: false)
          default: break
          }
          return fullCheck
        })
    }
    #expect(dispatched == 1)
    #expect(throws: UpdateError.halted) { try t.finishWorker(target, current) }
    #expect(throws: UpdateError.halted) { try t.canary.requireCurrent(current) }
    let upgrade = try t.stage(t.descriptor("3.0.0", 4))
    #expect(throws: UpdateError.blocked) {
      try t.canary.begin(
        upgrade, current: current, approval: .install(sha256: upgrade.manifest.release.sha256)
      ) { original }
    }
    for drain in [original, try t.worker.observe().drain] {
      #expect(throws: UpdateError.blocked) {
        try t.canary.begin(
          rollback, current: current,
          approval: .rollback(from: current.digest, to: rollback.manifest.release.sha256)
        ) { drain }
      }
    }
    try t.canary.requireCurrent(access)
  }
}

@Test func refusedInitialObservationPermanentlySpendsTheProbe() throws {
  for fault in ["hold", "replacement", "revoked", "regression", "missing", "duplicate"] {
    let t = try Local()
    let (target, current, _) = try t.prepareUpgrade()
    let approved = try t.worker.approve(fault == "duplicate" ? 1 : 2)
    var witness = t.worker
    switch fault {
    case "hold": witness.unresolved = 1
    case "replacement": witness.nonce = digest(Data("new".utf8))
    case "revoked": witness.revoked = true
    case "regression": witness.generation -= 1
    default: break
    }
    #expect(throws: UpdateError.self) {
      try t.canary.finishWorker(
        target.manifest, installed: current, approved: approved,
        observe: {
          if fault == "missing" { throw UpdateError.storage }
          return try witness.observe()
        },
        nextPublication: {
          Issue.record("An unverified journal requested a publication")
          return nil
        },
        reconnect: { _ in
          Issue.record("An unverified journal permitted a reconnect")
          return fullCheck
        })
    }
    #expect(throws: UpdateError.halted) { try t.finishWorker(target, current) }
    #expect(throws: UpdateError.halted) { try t.canary.requireCurrent(current) }
  }
}

@Test func workerRequiresExactlyOneNewCompletedReceipt() throws {
  var initial = SyntheticJournal()
  try initial.complete(initial.approve())
  let before = try WorkerLedger(initial.observe())
  let approved = try initial.approve()
  var complete = initial
  try complete.complete(approved)
  try before.checkBefore(initial.observe().drain, attempt: approved)
  var valid = complete.publications.makeIterator()
  _ = try before.confirm(
    approved, nextPublication: { valid.next() }, observe: { try complete.observe() })

  func reject(_ change: (inout SyntheticJournal) -> Void) {
    var altered = complete
    change(&altered)
    #expect(throws: UpdateError.incompatibleCustody) {
      let final = try altered.observe()
      var stream = (complete.publications.dropLast() + [final.publication]).makeIterator()
      _ = try before.confirm(
        approved, nextPublication: { stream.next() }, observe: { final })
    }
  }

  reject { $0.sequence += 1 }
  reject { $0.sequence -= 1 }
  reject { $0.blocked = true }
  reject { $0.entries["check-1"] = nil }
  reject { $0.entries["check-1"]?["resolved"] = 1 }
  reject { $0.entries["check-3"] = $0.entries["check-1"] }
  reject { $0.entries["check-3"] = $0.entries.removeValue(forKey: approved.id) }
  reject { $0.entries[approved.id]?["proof"] = approved.assignmentSHA256 }
  reject { $0.entries[approved.id]?["delivery"] = "partial" }
  reject { $0.entries[approved.id]?["sha"] = approved.turnSHA256 }
  reject { $0.entries[approved.id]?["turn"] = approved.assignmentSHA256 }
  reject { $0.entries[approved.id]?["reason"] = "disconnected" }
  reject { $0.entries[approved.id]?["resolved"] = 0 }
  reject { $0.entries[approved.id]?["unknown"] = true }
  reject { $0.fence["identity"] = approved.assignmentSHA256 }
  reject { $0.fence["epoch"] = 2 }
  reject { $0.fence["resource"] = approved.turnSHA256 }
  reject {
    $0.entries[approved.id]?["phase"] = "cancelled"
    $0.entries[approved.id]?["reason"] = "confirmed"
  }
  reject {
    $0.entries["check-1"]?["phase"] = "submitted"
    $0.entries["check-1"]?["reason"] = "uncertain"
    $0.entries["check-1"]?["resolved"] = 0
  }
}

@Test func workerVerifiesFrameAndWitnessIndependently() throws {
  var journal = SyntheticJournal()
  try journal.complete(journal.approve(session: 2))
  let head = try journal.observe()
  let prior = try WorkerLedger(head)
  #expect(throws: UpdateError.incompatibleCustody) {
    try prior.checkBefore(head.drain, attempt: journal.approve(session: 1))
  }
  var exhausted = journal
  exhausted.sequence = 9_007_199_254_740_990
  let last = try exhausted.observe()
  #expect(throws: UpdateError.incompatibleCustody) {
    try WorkerLedger(last).checkBefore(last.drain, attempt: exhausted.approve(session: 2))
  }
  for mutation: (inout [String: Any]) -> Void in [
    { $0["schema"] = true }, { $0["sequence"] = 2 }, { $0["blocked"] = 0 },
    { $0["nonce"] = "bad" }, { $0["ignored"] = 1 }, { $0["fence"] = [:] },
  ] {
    #expect(throws: UpdateError.incompatibleCustody) {
      _ = try WorkerLedger(journal.observe(mutation))
    }
  }
  var forged = head.frame
  forged[4] ^= 1
  for invalid in [
    WorkerWitness(drain: head.drain, sequence: head.sequence, frame: forged),
    WorkerWitness(drain: head.drain, sequence: head.sequence, frame: Data(head.frame.dropLast())),
    WorkerWitness(drain: head.drain, sequence: head.sequence + 1, frame: head.frame),
    WorkerWitness(
      drain: try SyntheticJournal().observe().drain, sequence: head.sequence, frame: head.frame),
  ] {
    #expect(throws: UpdateError.incompatibleCustody) { _ = try WorkerLedger(invalid) }
  }
}

@Test func equalTerminalHeadsCannotConcealLateCancellation() throws {
  var journal = SyntheticJournal()
  try journal.complete(journal.approve())
  let original = try journal.observe()
  let initial = try WorkerLedger(original)
  let attempt = try journal.approve(delivery: .partialThenComplete)
  try initial.checkBefore(original.drain, attempt: attempt)
  var cancelled = journal
  try journal.complete(attempt)
  try cancelled.complete(attempt, lateCancel: true)
  let accepted = try journal.observe()
  let ambiguous = try cancelled.observe()
  #expect(accepted.sequence == ambiguous.sequence)
  #expect(accepted.frame == ambiguous.frame)
  #expect(accepted.drain == ambiguous.drain)
  #expect(journal.publications.count == cancelled.publications.count)
  _ = try initial.confirm(
    attempt, nextPublication: { journal.nextPublication() }, observe: { accepted })
  #expect(throws: UpdateError.incompatibleCustody) {
    _ = try initial.confirm(
      attempt, nextPublication: { cancelled.nextPublication() }, observe: { ambiguous })
  }
}

@Test func everyPublicationMustMatchTheOrderedAttempt() throws {
  var journal = SyntheticJournal()
  try journal.complete(journal.approve())
  let original = try journal.observe()
  let initial = try WorkerLedger(original)
  let attempt = try journal.approve(session: 2, delivery: .partialThenComplete)
  try initial.checkBefore(original.drain, attempt: attempt)
  try journal.complete(attempt)
  let head = try journal.observe()
  let steps = journal.publications
  try #require(steps.count == 7)

  func reject(_ events: [WorkerPublication]) {
    var calls = 0
    var cursor = events.makeIterator()
    #expect(throws: UpdateError.incompatibleCustody) {
      _ = try initial.confirm(
        attempt,
        nextPublication: {
          calls += 1
          return cursor.next()
        },
        observe: { head })
    }
    #expect(calls <= 8)
  }

  reject([])
  reject(steps + steps)
  for i in steps.indices {
    var missing = steps
    missing.remove(at: i)
    reject(missing)
    var reordered = steps
    reordered.swapAt(i, (i + 1) % steps.count)
    reject(reordered)
    var changed = steps
    changed[i] = WorkerPublication(
      sequence: steps[i].sequence, sha256: head.drain.journalDigest, frame: steps[i].frame)
    if i != steps.count - 1 { reject(changed) }
    changed[i] = WorkerPublication(
      sequence: steps[i].sequence + 1, sha256: steps[i].sha256, frame: steps[i].frame)
    reject(changed)
  }

  // Recompute the published digest as well. Every transient change must
  // fail even when the final quiet witness is unmodified.
  func rejectChange(
    at i: Int, _ change: (inout [String: Any], inout [String: [String: Any]]) -> Void
  ) throws {
    var events = steps
    let object = try JSONSerialization.jsonObject(with: events[i].frame.dropFirst(36))
    var document = try #require(object as? [String: Any])
    var rows = try #require(document["entries"] as? [String: [String: Any]])
    change(&document, &rows)
    document["entries"] = rows
    let bytes = try JSONSerialization.data(withJSONObject: document, options: [.sortedKeys])
    let frame = Data([73, 88, 74, 1]) + Data(SHA256.hash(data: bytes)) + bytes
    events[i] = WorkerPublication(sequence: events[i].sequence, sha256: digest(bytes), frame: frame)
    reject(events)
  }
  try rejectChange(at: 0) { document, _ in document["nonce"] = attempt.turnSHA256 }
  try rejectChange(at: 0) { _, rows in rows.removeAll() }
  try rejectChange(at: 1) { _, rows in rows[attempt.id]?["resolved"] = 100 }
  try rejectChange(at: 2) { _, rows in rows[attempt.id]?["turn"] = attempt.assignmentSHA256 }
  try rejectChange(at: 2) { _, rows in rows["check-1"]?["resolved"] = 1 }
  try rejectChange(at: 3) { document, _ in document["blocked"] = true }
  try rejectChange(at: 3) { _, rows in rows[attempt.id]?["reason"] = "cancel_requested" }
  try rejectChange(at: 4) { _, rows in rows[attempt.id]?["sha"] = attempt.turnSHA256 }
  try rejectChange(at: 4) { _, rows in rows["other"] = rows["check-1"] }
  try rejectChange(at: 5) { _, rows in rows[attempt.id]?["reason"] = "disconnected" }
  try rejectChange(at: 5) { _, rows in rows[attempt.id]?["proof"] = attempt.turnSHA256 }
  try rejectChange(at: 6) { _, rows in rows[attempt.id]?["resolved"] = 123 }
}
