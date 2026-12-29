import Foundation

/// Captured locally after closing admission. Do not construct from gateway
/// data. The journal digest covers the durable outstanding work set and
/// receipts. An update cannot acknowledge, expire or discard attempts.
public struct Drain: Codable, Equatable, Sendable {
  public let closed: Bool
  public let executing: UInt64
  public let unresolved: UInt64
  public let journalDigest: String
  public let generation: UInt64
  public let revocation: UInt64
  public let revoked: Bool

  public init(
    closed: Bool, executing: UInt64, unresolved: UInt64, journalDigest: String,
    generation: UInt64, revocation: UInt64, revoked: Bool
  ) {
    self.closed = closed
    self.executing = executing
    self.unresolved = unresolved
    self.journalDigest = journalDigest
    self.generation = generation
    self.revocation = revocation
    self.revoked = revoked
  }

  func requireQuiet() throws {
    guard closed, executing == 0, unresolved == 0 else { throw UpdateError.notDrained }
    guard !revoked, hex(journalDigest, 64) else { throw UpdateError.incompatibleCustody }
  }

  func check(_ previous: Self) throws {
    try requireQuiet()
    guard journalDigest == previous.journalDigest, generation >= previous.generation,
      revocation == previous.revocation
    else { throw UpdateError.incompatibleCustody }
  }
}

/// Produced by the local reconnect probe. Never open general admission for
/// this probe. A check must have its own bounded operator permission.
public enum Probe: Sendable {
  case access(credential: Bool, proxyCheck: Bool)
  case device(enrollment: Bool, approvedWorker: Bool, admissionClosed: Bool)
  case worker(credential: Bool, freshLease: Bool, boundedCheck: Bool)
  case failed

  func require(_ component: Component) throws {
    switch (component, self) {
    case (.access, .access(true, true)),
      (.device, .device(true, true, true)),
      (.worker, .worker(true, true, true)):
      break
    default: throw UpdateError.halted
    }
  }
}

public enum Approval: Sendable {
  case install(sha256: String)
  case rollback(from: String, to: String)
}

private enum Status: String, Codable { case pending, halted, passed }
private struct Checkpoint: Codable {
  let authority: String
  let component: Component
  let floor: BuildVersion
  let sequence: UInt64
  let version: BuildVersion
  let sha256: String
  let manifest: String
  let drain: Drain
  var status: Status
}

/// A durable canary barrier. Reconstruct it after a restart using the
/// original release root. Only finish can authorize a rollout decision.
/// Neither operation reopens admission or starts a different computer.
public struct Canary: Sendable {
  private let authority: String
  private let store: any Checkpoints
  private let check: @Sendable (URL, Release) throws -> Void
  private let clock: @Sendable () -> Int64

  public init(trust: ReleaseTrust) throws {
    self.init(
      trust: trust, store: try KeychainCheckpoints(team: trust.team),
      check: InstallerPolicy.check, clock: { Int64(Date().timeIntervalSince1970) })
  }

  init(
    trust: ReleaseTrust, store: any Checkpoints,
    check: @escaping @Sendable (URL, Release) throws -> Void,
    clock: @escaping @Sendable () -> Int64
  ) {
    self.authority = trust.authority
    self.store = store
    self.check = check
    self.clock = clock
  }

  private func read(_ component: Component) throws -> (Data, Checkpoint) {
    guard let bytes = try store.read(component),
      let mark = try? JSONDecoder().decode(Checkpoint.self, from: bytes),
      mark.authority == authority, mark.component == component,
      mark.version >= mark.floor, hex(mark.sha256, 64), hex(mark.manifest, 64)
    else { throw UpdateError.halted }
    return (bytes, mark)
  }

  /// Only on first installation, with independent approval for this exact
  /// build. Never recreate a missing checkpoint on normal startup.
  public func provision(
    _ candidate: StagedInstaller, installed: Installed,
    approvedDigest: String, drain: Drain
  ) throws {
    let manifest = candidate.manifest
    let release = manifest.release
    guard manifest.authority == authority, approvedDigest == release.sha256,
      release.rollbackFrom.isEmpty, release.sequence == installed.sequence,
      try manifest.assess(current: installed, now: clock()) == .current,
      try store.read(release.component) == nil
    else { throw UpdateError.halted }
    try drain.requireQuiet()
    try candidate.verify(now: clock())
    try check(candidate.file, release)
    try candidate.verify(now: clock())
    try write(manifest, drain: drain, status: .pending, expected: nil)
  }

  /// Persist the stricter floor and the disabled state before returning
  /// control to the system installer. Interruption keeps the barrier closed.
  /// A different attempt needs newer signed instructions and another review.
  public func begin(
    _ candidate: StagedInstaller, current: Installed, approval: Approval,
    closeAndDrain: () throws -> Drain
  ) throws {
    let manifest = candidate.manifest
    let r = manifest.release
    let (bytes, prior) = try read(current.component)
    guard manifest.authority == authority else { throw UpdateError.trust }
    try match(prior, current)
    guard r.sequence > prior.sequence
    else { throw UpdateError.replay }
    guard r.minimum >= prior.floor else { throw UpdateError.blocked }
    switch (try manifest.assess(current: current, now: clock()), approval) {
    case (.upgrade, .install(r.sha256)) where prior.status == .passed: break
    case (.rollback, .rollback(current.digest, r.sha256)): break
    default: throw UpdateError.blocked
    }
    try candidate.verify(now: clock())
    try check(candidate.file, r)
    let drain = try closeAndDrain()
    try drain.requireQuiet()
    guard drain.generation >= prior.drain.generation, drain.revocation >= prior.drain.revocation
    else {
      throw UpdateError.incompatibleCustody
    }
    if prior.status != .passed { try drain.check(prior.drain) }
    try candidate.verify(now: clock())
    try write(manifest, drain: drain, status: .pending, expected: bytes)
  }

  /// Only a fresh local application receipt and scoped reconnect evidence
  /// may complete the canary. A failed or ambiguous probe never retries.
  public func finish(
    _ manifest: VerifiedRelease, installed: Installed, drain: Drain,
    reconnect: () throws -> (Probe, Drain)
  ) throws {
    let (bytes, prior) = try read(installed.component)
    guard prior.status == .pending, prior.manifest == digest(try manifest.release.encoded()),
      manifest.authority == authority,
      try manifest.assess(current: installed, now: clock()) == .current
    else { throw UpdateError.halted }
    // Spend the single probe before reconnecting. A crash, a failed check
    // or revoked permissions during the probe leave a durable halt.
    var halted = prior
    halted.status = .halted
    let claimed = try JSONEncoder().encode(halted)
    try store.replace(installed.component, expected: bytes, with: claimed)
    try match(prior, installed)
    try drain.check(prior.drain)
    let (probe, after) = try reconnect()
    try after.check(drain)
    try probe.require(installed.component)
    try write(manifest, drain: after, status: .passed, expected: claimed)
  }

  /// One condition for admission. Always recheck local consent, current
  /// credentials, generation, revocation, lease and physical holds separately.
  public func requireCurrent(_ installed: Installed) throws {
    let (_, prior) = try read(installed.component)
    guard prior.status == .passed else { throw UpdateError.halted }
    try match(prior, installed)
  }

  private func match(_ mark: Checkpoint, _ installed: Installed) throws {
    guard mark.version == installed.version, mark.sha256 == installed.digest,
      mark.sequence == installed.sequence, mark.floor == installed.floor
    else { throw UpdateError.stale }
  }

  private func write(
    _ manifest: VerifiedRelease, drain: Drain, status: Status, expected: Data?
  ) throws {
    let r = manifest.release
    let mark = Checkpoint(
      authority: authority, component: r.component, floor: r.minimum,
      sequence: r.sequence, version: r.version, sha256: r.sha256,
      manifest: digest(try r.encoded()), drain: drain, status: status)
    try manifest.requireFresh(clock())
    try store.replace(r.component, expected: expected, with: JSONEncoder().encode(mark))
  }
}
