import ConnectWire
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

private enum Status: String, Codable { case pending, probing, passed }

private struct Checkpoint: Codable {
  let format: Int
  let authority: String
  let component: Component
  let floor: BuildVersion
  let sequence: UInt64
  let version: BuildVersion
  let sha256: String
  let manifest: String
  let drain: Drain
  let status: Status
  let attempt: WorkerAttempt?

  func encoded() throws -> Data {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    return try encoder.encode(self)
  }
}

/// A durable canary barrier. Reconstruct it after a restart using the
/// original release root. Only a successful finish or finishWorker can
/// authorize a rollout decision. Neither operation reopens admission.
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
    // Earlier checkpoints cannot establish a single claim and an ordered
    // publication history. Never auto-migrate an earlier pass.
    guard let bytes = try store.read(component), (1...4096).contains(bytes.count),
      (try? CheckedJSON.object(bytes)) != nil,
      let mark = try? JSONDecoder().decode(Checkpoint.self, from: bytes),
      mark.format == 3, bytes == (try? mark.encoded()),
      mark.authority == authority, mark.component == component,
      (1...9_007_199_254_740_991).contains(mark.sequence),
      mark.version >= mark.floor, hex(mark.sha256, 64), hex(mark.manifest, 64),
      (mark.attempt != nil) == (component == .worker && mark.status != .pending),
      mark.attempt?.valid != false
    else { throw UpdateError.halted }
    try mark.drain.requireQuiet()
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
  /// Only a passed canary can start a new upgrade or rollback.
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
    guard prior.status == .passed, r.minimum >= prior.floor else { throw UpdateError.blocked }
    switch (try manifest.assess(current: current, now: clock()), approval) {
    case (.upgrade, .install(r.sha256)): break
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
    try candidate.verify(now: clock())
    try write(manifest, drain: drain, status: .pending, expected: bytes)
  }

  /// Only access and device checks may finish without a worker receipt.
  public func finish(
    _ manifest: VerifiedRelease, installed: Installed, drain: Drain,
    reconnect: () throws -> (Probe, Drain)
  ) throws {
    guard installed.component != .worker else { throw UpdateError.halted }
    let (claimed, original) = try claim(manifest, installed, attempt: nil)
    try drain.check(original)
    let (probe, after) = try reconnect()
    try after.check(drain)
    try probe.require(installed.component)
    try write(manifest, drain: after, status: .passed, expected: claimed)
  }

  /// An independent local custodian must bracket reconnect with quiet
  /// observations and supply every publication in order. Return nil only
  /// at a confirmed end of that interval. Lost observations must throw.
  /// Never repeat an interrupted or unconfirmed check.
  public func finishWorker(
    _ manifest: VerifiedRelease, installed: Installed, approved: WorkerAttempt,
    observe: () throws -> WorkerWitness, nextPublication: () throws -> WorkerPublication?,
    reconnect: (WorkerAttempt) throws -> Probe
  ) throws {
    guard installed.component == .worker, approved.valid else { throw UpdateError.halted }
    let (claimed, original) = try claim(manifest, installed, attempt: approved)
    let before = try WorkerLedger(observe())
    try before.checkBefore(original, attempt: approved)
    try manifest.requireFresh(clock())
    let probe = try reconnect(approved)
    let after = try before.confirm(approved, nextPublication: nextPublication, observe: observe)
    try probe.require(.worker)
    try write(manifest, drain: after, status: .passed, expected: claimed, attempt: approved)
  }

  private func claim(
    _ manifest: VerifiedRelease, _ installed: Installed, attempt: WorkerAttempt?
  ) throws -> (Data, Drain) {
    let (bytes, prior) = try read(installed.component)
    guard prior.status == .pending, prior.manifest == digest(try manifest.release.encoded()),
      manifest.authority == authority,
      try manifest.assess(current: installed, now: clock()) == .current
    else { throw UpdateError.halted }
    try match(prior, installed)
    // Claim before invoking any host callback. Failure, interruption and
    // ambiguity all retain this exact drain and block both update directions.
    let claimed = try write(
      manifest, drain: prior.drain, status: .probing, expected: bytes, attempt: attempt)
    return (claimed, prior.drain)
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

  @discardableResult
  private func write(
    _ manifest: VerifiedRelease, drain: Drain, status: Status, expected: Data?,
    attempt: WorkerAttempt? = nil
  ) throws -> Data {
    let r = manifest.release
    let mark = Checkpoint(
      format: 3, authority: authority, component: r.component, floor: r.minimum,
      sequence: r.sequence, version: r.version, sha256: r.sha256,
      manifest: digest(try r.encoded()), drain: drain, status: status, attempt: attempt)
    let bytes = try mark.encoded()
    try manifest.requireFresh(clock())
    try store.replace(r.component, expected: expected, with: bytes)
    return bytes
  }
}
