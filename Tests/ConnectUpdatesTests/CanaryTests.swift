import CryptoKit
import Foundation
import Testing

@testable import ConnectUpdates

private let team = "A5123BCDEF"
private let origin = "https://releases.example.test"
private let issuer = "https://gateway.example.test"
private let credentials: Set<String> = [issuer]
private let serviceCheck = Probe.access(credential: true, proxyCheck: true)
let fullCheck = Probe.worker(credential: true, freshLease: true, boundedCheck: true)

final class TemporaryStore: Checkpoints, @unchecked Sendable {
  private let lock = NSLock()
  private var values: [Component: Data] = [:]

  func read(_ component: Component) throws -> Data? {
    lock.withLock { values[component] }
  }

  func replace(_ component: Component, expected: Data?, with bytes: Data) throws {
    try lock.withLock {
      guard values[component] == expected else { throw UpdateError.stale }
      values[component] = bytes
    }
  }
}

private func quiet(
  _ executing: UInt64 = 0, unresolved: UInt64 = 0, revoked: Bool = false,
  generation: UInt64 = 4, revocation: UInt64 = 1, journal: String = "quiet"
) -> Drain {
  Drain(
    closed: true, executing: executing, unresolved: unresolved,
    journalDigest: digest(Data(journal.utf8)),
    generation: generation, revocation: revocation, revoked: revoked)
}

final class Local {
  let key = Curve25519.Signing.PrivateKey()
  let recovery = Curve25519.Signing.PrivateKey()
  let endpoint = Curve25519.Signing.PrivateKey()
  let trust: ReleaseTrust
  let directory: URL
  let store = TemporaryStore()
  var worker = SyntheticJournal()

  init() throws {
    self.trust = try ReleaseTrust(
      origin: origin, team: team, signingKey: key.publicKey.rawRepresentation,
      rollbackKey: recovery.publicKey.rawRepresentation, servingOrigins: credentials,
      otherKeys: [endpoint.publicKey.rawRepresentation])
    self.directory = FileManager.default.temporaryDirectory.resolvingSymlinksInPath()
      .appendingPathComponent(UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
  }

  deinit { try? FileManager.default.removeItem(at: directory) }

  var canary: Canary { Canary(trust: trust, store: store, check: { _, _ in }, clock: { 100 }) }

  func descriptor(
    _ version: String = "1.0.0", _ sequence: UInt64 = 1, floor: String = "1.0.0", from: String = "",
    component: Component = .worker, wire: Int? = nil, proto: Int? = nil, journal: Int = 1,
    payload: Data? = nil,
    base: String = origin, signer: String = team,
    connectCommit: String = String(repeating: "a", count: 40),
    gatewayCommit: String = String(repeating: "b", count: 40)
  ) throws -> Release {
    let data = payload ?? Data(version.utf8)
    let usesWorker = component == .worker
    return try Release(
      format: 1, component: component, origin: base, team: signer,
      sequence: sequence, issued: 90, expires: 150, version: BuildVersion(version),
      minimum: BuildVersion(floor),
      rollbackFrom: from, connectCommit: connectCommit, gatewayCommit: gatewayCommit,
      protocolMin: proto ?? (usesWorker ? 2 : 1), protocolMax: proto ?? (usesWorker ? 2 : 1),
      tetherWire: wire ?? (usesWorker ? 6 : 0), journal: journal, sha256: digest(data),
      bytes: data.count)
  }

  func sign(_ raw: Data, recover: Bool = false, now: Int64 = 100) throws -> VerifiedRelease {
    try trust.verify(
      raw, signature: key.signature(for: Release.message(raw)),
      rollback: recover ? recovery.signature(for: Release.rollbackMessage(raw)) : nil, now: now)
  }

  func verify(_ r: Release) throws -> VerifiedRelease {
    try sign(r.encoded(), recover: !r.rollbackFrom.isEmpty)
  }

  func stage(_ r: Release) throws -> StagedInstaller {
    let transfer = try Transfer(verify(r), directory: directory)
    try transfer.receive(Data(r.version.description.utf8))
    return try transfer.finish(now: 100)
  }

  func install(_ component: Component = .worker) throws -> Installed {
    let first = try stage(descriptor(component: component))
    let current = try Installed(first.manifest.release)
    let drain = component == .worker ? try worker.observe().drain : quiet()
    try canary.provision(first, installed: current, approvedDigest: current.digest, drain: drain)
    #expect(throws: UpdateError.halted) { try self.canary.requireCurrent(current) }
    if component == .worker {
      try finishWorker(first, current)
    } else {
      let device = Probe.device(enrollment: true, approvedWorker: true, admissionClosed: true)
      try canary.finish(first.manifest, installed: current, drain: drain) {
        (component == .access ? serviceCheck : device, drain)
      }
    }
    try canary.requireCurrent(current)
    try first.discard()
    return current
  }
}

extension Installed {
  init(_ release: Release) throws {
    try self.init(
      component: release.component, version: release.version, digest: release.sha256,
      sequence: release.sequence, minimum: release.minimum,
      negotiatedProtocol: release.component == .worker ? 2 : 1, journal: 1)
  }
}

@Test func trustRootsAndMacSignerAreIndependent() throws {
  let t = try Local()
  let key = t.key.publicKey.rawRepresentation
  let other = t.recovery.publicKey.rawRepresentation
  let sameHost: Set<String> = ["https://releases.example.test:8244"]
  for service in [Set<String>(), [origin], sameHost] {
    #expect(throws: UpdateError.trust) {
      _ = try ReleaseTrust(
        origin: origin, team: team, signingKey: key,
        rollbackKey: other, servingOrigins: service, otherKeys: [])
    }
  }
  for (second, third) in [(key, other), (other, key), (other, other)] {
    #expect(throws: UpdateError.trust) {
      _ = try ReleaseTrust(
        origin: origin, team: team, signingKey: key,
        rollbackKey: second, servingOrigins: credentials, otherKeys: [third])
    }
  }
  let raw = try t.descriptor().encoded()
  #expect(throws: UpdateError.trust) {
    _ = try t.trust.verify(
      raw, signature: t.endpoint.signature(for: Release.message(raw)), now: 100)
  }
  let good = "source=Notarized Developer ID\norigin=Developer ID Installer: Test (\(team))"
  #expect(InstallerPolicy.accepts(good, team: team))
  for invalid in [
    good + "\norigin=unknown", good + "\nsource=other",
    good.replacingOccurrences(of: "Notarized ", with: ""),
    good.replacingOccurrences(of: "Installer", with: "Application"),
  ] {
    #expect(!InstallerPolicy.accepts(invalid, team: team))
  }
  #expect(!InstallerPolicy.accepts(good, team: "ABCD123456"))
}

@Test func unsignedProcessCannotOpenTheUpdateStore() throws {
  let t = try Local()
  #expect(throws: UpdateError.trust) { _ = try Canary(trust: t.trust) }
}

@Test func canonicalCompleteManifestAndDeadlineRequired() throws {
  let t = try Local()
  let raw = try t.descriptor().encoded()
  let valid = try t.sign(raw)
  #expect(valid.url.absoluteString == origin + "/connect/worker/" + valid.release.sha256 + ".pkg")
  for extra in [#"{"ignored":true,"#, #"{"format":1,"#] {
    #expect(throws: UpdateError.invalidManifest) {
      _ = try t.sign(Data(extra.utf8) + raw.dropFirst())
    }
  }
  #expect(throws: UpdateError.invalidManifest) { _ = try t.sign(raw + Data([10])) }
  for malformed in try [
    t.descriptor(base: issuer), t.descriptor(signer: "OTHER12345"),
    t.descriptor("1.0.0", 0), t.descriptor("1.0.0", 2, floor: "1.1.0"),
  ] {
    #expect(throws: UpdateError.invalidManifest) { _ = try t.verify(malformed) }
  }
  for time: Int64 in [89, 150, 151] {
    #expect(throws: UpdateError.expired) { _ = try t.sign(raw, now: time) }
  }
  for bad in ["0.0.0", "01.0.0", "1.1", "1.2.3-rc", "+1.0.1", "1.0.1000000"] {
    #expect(throws: UpdateError.invalidManifest) { _ = try BuildVersion(bad) }
  }
}
@Test func skippedReleasesCompatibilityAndImmutableArtifacts() throws {
  let t = try Local()
  let current = try t.install()
  let next = try t.verify(t.descriptor("1.10.0", 32))
  #expect(try next.assess(current: current, now: 100) == .upgrade)
  #expect(try next.assess(current: Installed(next.release), now: 100) == .current)
  for bad in try [
    t.descriptor("1.10.0", 32, proto: 3), t.descriptor("1.10.0", 32, journal: 0),
    t.descriptor("1.10.0", 32, wire: 7), t.descriptor("1.10.0", 32, component: .access),
  ] {
    #expect(throws: UpdateError.incompatible) {
      _ = try t.verify(bad).assess(current: current, now: 100)
    }
  }
  for bad in try [
    t.descriptor("1.0.0", 2, payload: Data([1, 2])), t.descriptor("2.0.0", 1),
    t.descriptor("2.0.0", 2, payload: Data("1.0.0".utf8)),
  ] {
    #expect(throws: UpdateError.replay) { _ = try t.verify(bad).assess(current: current, now: 100) }
  }
}

@Test func interruptedStaleAndCorruptDownloadsAreNotInstallers() throws {
  let t = try Local()
  let start = ContinuousClock.now
  let candidate = try t.verify(t.descriptor())
  let content = Data("1.0.0".utf8)
  func transfer() throws -> Transfer {
    try Transfer(candidate, directory: t.directory, start: start)
  }

  do {
    let partial = try transfer()
    try partial.receive(content.prefix(2), at: start)
    #expect(throws: UpdateError.incomplete) { _ = try partial.finish(now: 100) }
    #expect(throws: UpdateError.transport) { try partial.receive(content) }
  }
  do {
    let stale = try transfer()
    #expect(throws: UpdateError.transport) { try stale.receive(content, at: start + .seconds(15)) }
    #expect(throws: UpdateError.transport) { try stale.receive(content, at: start) }
  }
  do {
    let expired = try transfer()
    try expired.receive(content)
    #expect(throws: UpdateError.expired) { _ = try expired.finish(now: 150) }
  }
  do {
    let duplicate = try transfer()
    try duplicate.receive(content)
    #expect(throws: UpdateError.corrupt) { try duplicate.receive(content) }
  }
  do {
    let corrupt = try transfer()
    try corrupt.receive(Data("1.0.1".utf8))
    #expect(throws: UpdateError.corrupt) { _ = try corrupt.finish(now: 100) }
  }
  let slow = try t.verify(t.descriptor(payload: Data(repeating: 1, count: 24)))
  do {
    let writer = try Transfer(slow, directory: t.directory, start: start)
    for n in 0...21 { try writer.receive(Data([1]), at: start + .seconds(14 * n)) }
    #expect(throws: UpdateError.transport) {
      try writer.receive(Data([1]), at: start + .seconds(300))
    }
  }
  #expect(try FileManager.default.contentsOfDirectory(atPath: t.directory.path).isEmpty)
}

@Test func fileDriftLinksAndOtherFilesCannotBeRemoved() throws {
  let t = try Local()
  let candidate = try t.stage(t.descriptor())
  let other = candidate.file.deletingLastPathComponent().appendingPathComponent("notes")
  let manager = FileManager.default
  try Data([8]).write(to: other)
  try candidate.discard()
  #expect(try Data(contentsOf: other) == Data([8]))
  let modified = try t.stage(t.descriptor())
  try Data("0.1.0".utf8).write(to: modified.file)
  #expect(throws: UpdateError.corrupt) { try modified.verify(now: 100) }
  #expect(throws: UpdateError.corrupt) { try modified.discard() }
  try manager.removeItem(at: modified.file)
  try manager.createSymbolicLink(at: modified.file, withDestinationURL: other)
  #expect(throws: UpdateError.storage) { try modified.discard() }
  #expect(try Data(contentsOf: other) == Data([8]))
  let link = try t.stage(t.descriptor())
  try manager.linkItem(at: link.file, to: t.directory.appendingPathComponent("hardlink"))
  #expect(throws: UpdateError.stale) { try link.discard() }
}

@Test func rollbackRequiresBothKeysExactSourceAndMonotonicFloor() throws {
  let t = try Local()
  let current = try t.install()
  let next = try t.stage(t.descriptor("3.0.0", 12, floor: "1.5.0"))
  let candidate = try Installed(next.manifest.release)
  try t.canary.begin(next, current: current, approval: .install(sha256: candidate.digest)) {
    try t.worker.observe().drain
  }
  try t.finishWorker(next, candidate)
  let lower = try t.stage(t.descriptor("1.0.0", 13, from: candidate.digest))
  #expect(throws: UpdateError.blocked) {
    _ = try lower.manifest.assess(current: candidate, now: 100)
  }
  let recipe = try t.descriptor("2.0.0", 14, floor: "1.5.0", from: candidate.digest)
  let raw = try recipe.encoded()
  #expect(throws: UpdateError.rollbackDenied) { _ = try t.sign(raw) }
  #expect(throws: UpdateError.rollbackDenied) {
    _ = try t.trust.verify(
      raw, signature: t.key.signature(for: Release.message(raw)),
      rollback: t.key.signature(for: Release.rollbackMessage(raw)), now: 100)
  }
  for from in ["", current.digest] {
    let wrong = try t.verify(t.descriptor("2.0.0", 14, floor: "1.5.0", from: from))
    #expect(throws: UpdateError.rollbackDenied) {
      _ = try wrong.assess(current: candidate, now: 100)
    }
  }
  let rollback = try t.stage(recipe)
  let previous = try Installed(recipe)
  #expect(throws: UpdateError.blocked) {
    try t.canary.begin(rollback, current: candidate, approval: .install(sha256: previous.digest)) {
      quiet()
    }
  }
  try t.canary.begin(
    rollback, current: candidate, approval: .rollback(from: candidate.digest, to: previous.digest)
  ) { try t.worker.observe().drain }
  try t.finishWorker(rollback, previous)
  try t.canary.requireCurrent(previous)
  #expect(throws: UpdateError.replay) { _ = try next.manifest.assess(current: previous, now: 100) }
  #expect(throws: UpdateError.stale) { try t.canary.requireCurrent(current) }
}

@Test func closedDrainAndSignerRequiredBeforeHandoff() throws {
  let t = try Local()
  let old = try t.install()
  let next = try t.stage(t.descriptor("1.1.0", 2))
  let approval = Approval.install(sha256: next.manifest.release.sha256)
  for state in [
    quiet(1), quiet(unresolved: 1), quiet(revoked: true), quiet(generation: 3),
    quiet(revocation: 0),
  ] {
    #expect(throws: UpdateError.self) {
      try t.canary.begin(next, current: old, approval: approval) { state }
    }
    try t.canary.requireCurrent(old)
  }
  let other = try Local()
  let wrong = try other.stage(other.descriptor("1.1.0", 2))
  #expect(throws: UpdateError.trust) {
    try t.canary.begin(wrong, current: old, approval: approval) { quiet() }
  }
  let real = Canary(trust: t.trust, store: t.store, check: InstallerPolicy.check, clock: { 100 })
  #expect(throws: UpdateError.trust) {
    try real.begin(next, current: old, approval: approval) { quiet() }
  }
  try t.canary.requireCurrent(old)
}

@Test func releaseOwnerBindsPackageBytesAndChecksAppleTrustIndependently() throws {
  let t = try Local()
  let staged = try t.stage(t.descriptor())
  let raw = try staged.manifest.release.encoded()
  var metadata = try #require(JSONSerialization.jsonObject(with: raw) as? [String: Any])
  metadata.removeValue(forKey: "bytes")
  metadata.removeValue(forKey: "sha256")
  let input = try JSONSerialization.data(withJSONObject: metadata)
  let result = try t.trust.makeInput(
    metadata: input, package: staged.file, now: 100, check: { _, _ in })
  #expect(result == raw)
  #expect(throws: UpdateError.trust) {
    _ = try t.trust.signingInput(metadata: input, package: staged.file, now: 100)
  }
  #expect(throws: UpdateError.trust) {
    try staged.manifest.verifyInstaller(at: staged.file, now: 100)
  }
  #expect(throws: UpdateError.invalidManifest) {
    _ = try t.trust.makeInput(metadata: raw, package: staged.file, now: 100, check: { _, _ in })
  }
}

private func workerInventory() -> [String] {
  var paths = [
    "LICENSE", "Notices", "Notices/README.md", "Notices/Apache-2.0.txt", "Notices/PCRE2.LICENCE",
    "Notices/Ryu.LICENSE", "Notices/Tether.LICENSE", "Notices/Unicode-3.0.txt",
    "Notices/Zstandard.LICENSE", "Notices/public_key.NOTICE", "Notices/telemetry.NOTICE",
    "Notices/zlib.LICENSE", "bin", "bin/ixway-worker", "bin/ixway-connect-attachment",
    "erts-17.1.4", "erts-17.1.4/bin", "erts-17.1.4/bin/beam.smp", "erts-17.1.4/bin/erlexec",
    "erts-17.1.4/bin/erl_child_setup", "erts-17.1.4/bin/inet_gethost",
    "releases", "releases/start_erl.data", "releases/1.0.0", "releases/1.0.0/start.boot",
    "releases/1.0.0/sys.config", "releases/1.0.0/vm.args", "releases/1.0.0/consolidated",
    "releases/1.0.0/consolidated/Elixir.Inspect.beam", "lib",
    "lib/asn1-5.5.3/priv", "lib/asn1-5.5.3/priv/lib", "lib/asn1-5.5.3/priv/lib/asn1rt_nif.so",
    "lib/crypto-5.11/priv", "lib/crypto-5.11/priv/lib", "lib/crypto-5.11/priv/lib/crypto.so",
    "lib/ixway_worker-1.0.0/ebin/Elixir.IxwayWorker.Application.beam",
    "lib/ixway_worker-1.0.0/ebin/Elixir.IxwayWorker.Journal.beam",
    "lib/tether-0.1.0/ebin/Elixir.Tether.beam",
  ]
  for library in [
    "asn1-5.5.3", "compiler-10.0.10", "crypto-5.11", "elixir-1.20.5", "iex-1.20.5",
    "ixway_worker-1.0.0", "kernel-11.0.6", "logger-1.20.5", "public_key-1.21.10",
    "sasl-4.4", "ssl-11.8.1", "stdlib-8.1.3", "telemetry-1.4.3", "tether-0.1.0",
  ] {
    let name = String(library.prefix(while: { $0 != "-" }))
    let app = "lib/" + library + "/ebin"
    paths += ["lib/" + library, app, app + "/" + name + ".app", app + "/" + name + ".beam"]
  }
  return [".", "./1.0.0"] + paths.map { "./1.0.0/" + $0 }
}

private func checkSourceMarker(
  _ release: Release, metadata: String, files: [String], claims: [String] = [],
  directory: String, misplaced: String
) throws {
  func check(_ entries: [String], signed: Bool = true) throws {
    try InstallerPolicy.validate(
      metadata: Data(metadata.utf8), bom: entries.joined(separator: "\n"), release: release,
      requireProfiles: signed)
  }
  let connect = release.connectCommit
  let gateway = release.gatewayCommit
  let other = String(repeating: "0", count: 40)
  let name = "Sources-\(connect)-\(gateway).txt"
  let expected = directory + "/" + name
  let sidecar = directory + "/._" + name
  let payload = files + claims
  let wrongConnect = directory + "/Sources-\(other)-\(gateway).txt"
  for markers in [
    [], [sidecar], [wrongConnect], [directory + "/Sources-\(connect)-\(other).txt"],
    [directory + "/Sources-\(gateway)-\(connect).txt"], [misplaced + "/" + name],
    [expected, expected], [expected, wrongConnect], [expected, misplaced + "/" + name],
  ] {
    #expect(throws: UpdateError.invalidManifest, "Unexpected markers \(markers)") {
      try check(payload + markers)
    }
  }
  try check(files, signed: false)
  #expect(throws: UpdateError.invalidManifest) { try check(files + [expected], signed: false) }
  if !claims.isEmpty {
    #expect(throws: UpdateError.invalidManifest) { try check(files + [expected]) }
  }
  for required in claims + [directory + "/LICENSE"] {
    #expect(throws: UpdateError.invalidManifest, "Missing \(required)") {
      try check(payload.filter { $0 != required } + [expected])
    }
  }
  try check(payload + [expected])
  try check(payload + [expected, sidecar])
}

private let workerPackageInfo = """
  <pkg-info identifier="ai.ixway.connect.worker" version="1.0.0" postinstall-action="none" relocatable="false" install-location="/Library/Application Support/Ixway Connect/Workers"/>
  """

@Test func workerPackageRequiresReleaseSources() throws {
  let t = try Local()
  let connect = String(repeating: "c1", count: 20)
  let gateway = String(repeating: "d2", count: 20)
  let files = workerInventory()
  try checkSourceMarker(
    t.descriptor(connectCommit: connect, gatewayCommit: gateway), metadata: workerPackageInfo,
    files: files, directory: "./1.0.0", misplaced: "./1.0.0/releases/1.0.0")
  for (source, server) in [
    (connect.uppercased(), gateway), (connect, gateway.uppercased()),
    (String(connect.dropLast()), gateway), (connect, gateway + "0"),
  ] {
    let release = try t.descriptor(connectCommit: source, gatewayCommit: server)
    let names = files + ["./1.0.0/Sources-\(source)-\(server).txt"]
    #expect(throws: UpdateError.invalidManifest) {
      try InstallerPolicy.validate(
        metadata: Data(workerPackageInfo.utf8), bom: names.joined(separator: "\n"),
        release: release, requireProfiles: true)
    }
  }
}

@Test func signedMetadataMustIdentifyThePackageAndDestination() throws {
  let t = try Local()
  let r = try t.descriptor()
  let xml = workerPackageInfo
  let inventory = workerInventory()
  let files = inventory.joined(separator: "\n")
  for absent in [
    "LICENSE", "Notices/Tether.LICENSE", "Notices/telemetry.NOTICE", "Notices/PCRE2.LICENCE",
    "bin/ixway-connect-attachment", "erts-17.1.4/bin/beam.smp", "releases/1.0.0/vm.args",
    "lib/crypto-5.11/priv/lib/crypto.so",
    "lib/ixway_worker-1.0.0/ebin/Elixir.IxwayWorker.Journal.beam",
  ] {
    let incomplete = inventory.filter { $0 != "./1.0.0/" + absent }.joined(separator: "\n")
    #expect(throws: UpdateError.invalidManifest) {
      try InstallerPolicy.validate(metadata: Data(xml.utf8), bom: incomplete, release: r)
    }
  }
  try InstallerPolicy.validate(metadata: Data(xml.utf8), bom: files, release: r)
  for (a, b) in [
    ("Workers", "Helpers"), ("1.0.0", "1.0.1"), ("worker", "access"), ("false", "true"),
  ] {
    let invalid = Data(xml.replacingOccurrences(of: a, with: b).utf8)
    #expect(throws: UpdateError.invalidManifest) {
      try InstallerPolicy.validate(metadata: invalid, bom: files, release: r)
    }
  }
  for extra in [
    "./Other", "./1.0.0/../foreign", "./1.0.0//app", "/tmp/foo", "./1.0.0",
    "./1.0.0/._foreign", "./1.0.0/erts-99.0", "./1.0.0/bin/epmd", "./1.0.0/lib/foreign-2",
    "./1.0.0/Notices/ixway-worker", "./1.0.0/releases/COOKIE",
  ] {
    #expect(throws: UpdateError.invalidManifest) {
      try InstallerPolicy.validate(metadata: Data(xml.utf8), bom: files + "\n" + extra, release: r)
    }
  }
  let bumped = try t.verify(t.descriptor("1.0.0", 2))
  #expect(throws: UpdateError.replay) { _ = try bumped.assess(current: Installed(r), now: 100) }
}

@Test func deviceCustodyAndProbeAreSeparate() throws {
  let t = try Local()
  let access = try t.install(.access)
  let device = try t.install(.device)
  let worker = try t.install(.worker)
  for value in [access, device, worker] {
    try t.canary.requireCurrent(value)
  }
  #expect(device.negotiatedProtocol == 1 && device.tetherWire == 0)
  for probe: Probe in [
    serviceCheck, fullCheck, .failed,
    .device(enrollment: false, approvedWorker: true, admissionClosed: true),
    .device(enrollment: true, approvedWorker: false, admissionClosed: true),
    .device(enrollment: true, approvedWorker: true, admissionClosed: false),
  ] {
    #expect(throws: UpdateError.halted) { try probe.require(.device) }
  }
  let preview = Probe.device(enrollment: true, approvedWorker: true, admissionClosed: true)
  #expect(throws: UpdateError.halted) { try preview.require(.worker) }
  #expect(throws: UpdateError.halted) { try preview.require(.access) }
  let next = try t.verify(t.descriptor("1.1.0", 8, component: .device))
  #expect(throws: UpdateError.incompatible) { _ = try next.assess(current: access, now: 100) }
  #expect(throws: UpdateError.incompatible) { _ = try next.assess(current: worker, now: 100) }
}

@Test func devicePackageAllowsOnlyTheExpectedApplication() throws {
  let t = try Local()
  let release = try t.descriptor(component: .device)
  let xml = """
    <pkg-info identifier="ai.ixway.connect.device" version="1.0.0" postinstall-action="none" relocatable="false" install-location="/Applications">
    <bundle id="ai.ixway.connect.device" path="./Ixway Connect Device.app" CFBundleVersion="1.0.0" CFBundleShortVersionString="1.0.0"/>
    </pkg-info>
    """
  let base = "./Ixway Connect Device.app"
  let contents = base + "/Contents"
  let files = [
    ".", base, "./._Ixway Connect Device.app", contents, contents + "/Info.plist",
    contents + "/MacOS", contents + "/Resources", contents + "/Resources/VERSION",
    contents + "/Resources/LICENSE", contents + "/MacOS/ixway-connect-device",
    contents + "/MacOS/._ixway-connect-device",
  ]
  let claims = [
    contents + "/_CodeSignature", contents + "/_CodeSignature/CodeResources",
    contents + "/embedded.provisionprofile",
  ]
  func check(_ names: [String], metadata: String) throws {
    try InstallerPolicy.validate(
      metadata: Data(metadata.utf8), bom: names.joined(separator: "\n"), release: release)
  }
  try checkSourceMarker(
    release, metadata: xml, files: files, claims: claims, directory: contents + "/Resources",
    misplaced: contents)
  for extra in [
    claims[0], contents + "/._unrelated", contents + "/Library/LaunchAgents/agent.plist",
    contents + "/Helpers/ixway-worker", contents + "/MacOS/ixway-connect",
  ] {
    #expect(throws: UpdateError.invalidManifest) { try check(files + [extra], metadata: xml) }
  }
  for (from, to) in [
    ("Device", "Service"), ("device", "access"), ("1.0.0", "1.0.1"),
    ("/Applications", "/Library"),
  ] {
    #expect(throws: UpdateError.invalidManifest) {
      try check(files, metadata: xml.replacingOccurrences(of: from, with: to))
    }
  }
}

@Test func legacyAndIncompleteCheckpointsCannotAuthorizeAnyUpdate() throws {
  let t = try Local()
  let current = try t.install()
  let bytes = try #require(try t.store.read(.worker))
  let original = try #require(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
  let target = try t.stage(t.descriptor("2.0.0", 2))
  for key in ["format", "attempt", "status", "legacy", "snapshotsOnly"] {
    var damaged = original
    if key == "snapshotsOnly" {
      damaged["format"] = 2
    } else if key == "legacy" {
      damaged.removeValue(forKey: "format")
      damaged.removeValue(forKey: "attempt")
      damaged["status"] = "halted"
    } else {
      damaged.removeValue(forKey: key)
    }
    let invalid = try JSONSerialization.data(withJSONObject: damaged, options: [.sortedKeys])
    try t.store.replace(.worker, expected: bytes, with: invalid)
    #expect(throws: UpdateError.halted) { try t.canary.requireCurrent(current) }
    #expect(throws: UpdateError.halted) {
      try t.canary.begin(
        target, current: current, approval: .install(sha256: target.manifest.release.sha256)
      ) { try t.worker.observe().drain }
    }
    try t.store.replace(.worker, expected: invalid, with: bytes)
  }
}

@Test func personalAccessAndDeviceCannotMoveTheJournal() throws {
  for component: Component in [.access, .device] {
    for prior in [false, true] {
      let t = try Local()
      let current = try t.install(component)
      let target = try t.stage(t.descriptor("2.0.0", 2, component: component))
      let installed = try Installed(target.manifest.release)
      let changed = quiet(journal: "changed")
      let device = Probe.device(enrollment: true, approvedWorker: true, admissionClosed: true)
      try t.canary.begin(target, current: current, approval: .install(sha256: installed.digest)) {
        quiet()
      }
      var probes = 0
      #expect(throws: UpdateError.incompatibleCustody) {
        try t.canary.finish(
          target.manifest, installed: installed, drain: prior ? changed : quiet()
        ) {
          probes += 1
          return (component == .access ? serviceCheck : device, changed)
        }
      }
      #expect(probes == (prior ? 0 : 1))
      #expect(throws: UpdateError.halted) { try t.canary.requireCurrent(installed) }
      #expect(throws: UpdateError.halted) {
        try t.canary.finish(target.manifest, installed: installed, drain: quiet()) {
          (component == .access ? serviceCheck : device, quiet())
        }
      }
    }
  }
}

@Test func accessPackageRequiresOnlyTheAppAndItsCompleteService() throws {
  let release = try Local().descriptor(component: .access)
  let app = "./Ixway Connect.app"
  let contents = app + "/Contents"
  let service = contents + "/Helpers/Ixway Connect Service.app"
  let helper = service + "/Contents"
  let xml = """
    <pkg-info identifier="ai.ixway.connect.access" version="1.0.0" postinstall-action="none" relocatable="false" install-location="/Applications">
    <bundle id="ai.ixway.connect" path="\(app)" CFBundleVersion="1.0.0" CFBundleShortVersionString="1.0.0"/>
    <bundle id="ai.ixway.connect.service" path="\(service)" CFBundleVersion="1.0.0" CFBundleShortVersionString="1.0.0"/>
    </pkg-info>
    """
  let files = [
    ".", app, contents, contents + "/Info.plist", contents + "/Helpers", contents + "/MacOS",
    contents + "/MacOS/ixway-connect", contents + "/Resources", contents + "/Resources/VERSION",
    contents + "/Resources/LICENSE", contents + "/Library", contents + "/Library/LaunchAgents",
    contents + "/Library/LaunchAgents/ai.ixway.connect.service.plist", service, helper,
    helper + "/Info.plist", helper + "/MacOS", helper + "/MacOS/ixway-connect-service",
  ]
  func signatures(_ path: String) -> [String] {
    [
      path + "/_CodeSignature", path + "/_CodeSignature/CodeResources",
      path + "/embedded.provisionprofile",
    ]
  }
  func check(_ items: [String]) throws {
    try InstallerPolicy.validate(
      metadata: Data(xml.utf8), bom: items.joined(separator: "\n"), release: release)
  }
  try checkSourceMarker(
    release, metadata: xml, files: files, claims: signatures(contents) + signatures(helper),
    directory: contents + "/Resources", misplaced: helper + "/Resources")
  for extras in [
    signatures(contents), signatures(helper), [contents + "/Helpers/ixway-worker"],
    [helper + "/MacOS/ixway-connect-device"], [contents + "/._unknown"],
  ] {
    #expect(throws: UpdateError.invalidManifest) { try check(files + extras) }
  }
  for missing in [
    contents + "/Resources/LICENSE", contents + "/Resources/VERSION", helper + "/Info.plist",
  ] {
    #expect(throws: UpdateError.invalidManifest) { try check(files.filter { $0 != missing }) }
  }
}
