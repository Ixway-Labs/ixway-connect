import ConnectReport
import Foundation

/// Only authenticated, current, commissioning sessions may publish inventory.
/// This lock never holds across IPC, a key operation or a network request.
/// A stale response cannot renew an expired snapshot or a replacement.
final class InstalledAuthority: @unchecked Sendable {
  private struct Snapshot {
    let ticket: UUID
    let attempt: UUID
    let session: DeviceSession
    let worker: InstalledControl
    var last: ContinuousClock.Instant
    var consent = false
    var operationDeadline: ContinuousClock.Instant?
  }

  private let lock = NSLock()
  private var accepted: Snapshot?
  private let clock: @Sendable () -> ContinuousClock.Instant

  init(clock: @escaping @Sendable () -> ContinuousClock.Instant = { .now }) {
    self.clock = clock
  }

  func accept(_ session: DeviceSession, attempt: UUID, ticket: UUID, worker: InstalledControl)
    throws
  {
    try lock.withLock {
      guard accepted == nil, session.current, worker.isOpen() else { throw EnrollmentError.stale }
      accepted = Snapshot(
        ticket: ticket, attempt: attempt, session: session, worker: worker, last: clock())
    }
  }

  func revoke(_ ticket: UUID) {
    lock.withLock {
      if accepted?.ticket == ticket { accepted = nil }
    }
  }

  func current(_ receipt: Data, attempt: UUID) -> Bool {
    guard receipt.count <= 8192 else { return false }
    return access { $0.attempt == attempt && $0.session.receipt == receipt }
  }

  func refresh(_ ticket: UUID) -> Bool {
    access { snapshot in
      guard snapshot.ticket == ticket, snapshot.operationDeadline == nil else { return false }
      snapshot.last = clock()
      return true
    }
  }

  func consent(_ ticket: UUID) -> Bool {
    access { snapshot in
      guard snapshot.ticket == ticket, !snapshot.consent else { return false }
      snapshot.consent = true
      return true
    }
  }

  func authorized(_ ticket: UUID) -> Bool {
    access { $0.ticket == ticket && $0.consent && $0.operationDeadline == nil }
  }

  // The single serial pipe cannot answer status during a long install.
  // Keep the enrollment alive only while unbound, prohibit publication
  // and check the same worker again before leaving this state.
  func begin(_ ticket: UUID, action: RuntimeAction) -> Bool {
    access { snapshot in
      guard snapshot.ticket == ticket, snapshot.consent, snapshot.operationDeadline == nil
      else { return false }
      snapshot.operationDeadline = clock() + action.limit
      return true
    }
  }

  func finish(_ ticket: UUID) -> Bool {
    access { snapshot in
      guard snapshot.ticket == ticket, snapshot.operationDeadline != nil else { return false }
      snapshot.operationDeadline = nil
      snapshot.last = clock()
      return true
    }
  }

  private func access(_ use: (inout Snapshot) -> Bool) -> Bool {
    var obsolete: InstalledControl?
    let permitted = lock.withLock {
      guard var candidate = accepted else { return false }
      let now = clock()
      guard candidate.session.current, candidate.worker.isOpen(), now >= candidate.last,
        now < (candidate.operationDeadline ?? (candidate.last + .seconds(6)))
      else {
        obsolete = candidate.worker
        accepted = nil
        return false
      }
      guard use(&candidate) else { return false }
      accepted = candidate
      return true
    }
    obsolete?.invalidate()
    return permitted
  }
}
