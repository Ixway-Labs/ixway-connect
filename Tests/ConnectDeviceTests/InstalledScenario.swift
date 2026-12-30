import ConnectWire
import CryptoKit
import Foundation
import Testing

@testable import ConnectDeviceControl
@testable import ConnectReport

private struct InstalledVault: IdentityVault {
  let memory: MemoryVault

  func load() async -> Registration? { await memory.load() }
  func create(trust: DeviceTrust, budget: DeviceBudget) async throws -> Registration {
    try await memory.create(trust: trust, budget: budget)
  }
  func save(_ next: Registration, replacing previous: Registration) async throws {
    try await memory.save(next, replacing: previous)
  }
  func remove(_ record: Registration) async throws { try await memory.remove(record) }
  func enrollment(_ record: Registration, leaf: DeviceLeaf, trust: DeviceTrust) async throws
    -> Enrollment
  {
    guard await memory.load() == record, let key = await memory.signer, let pending = leaf.pending
    else { throw EnrollmentError.stale }
    return try Enrollment(
      signer: key, registration: pending, policy: record.budget.policy(), endpoint: memory.server)
  }
}

final class InstalledSwitch: @unchecked Sendable {
  private let lock = NSLock()
  private var open = true
  private let closed: @Sendable () -> Void
  init(_ closed: @escaping @Sendable () -> Void) { self.closed = closed }
  func active() -> Bool { lock.withLock { open } }
  func close() {
    let wasOpen = lock.withLock {
      let was = open
      open = false
      return was
    }
    if wasOpen { closed() }
  }
  func lateClose() { closed() }
}

actor InstalledChild {
  enum Behavior {
    case healthy, serving, wrongDigest, unavailable, lostStatus, wrongSignature, holdInstall
    case runtime, holdApply, drift, badCapability, badPlan
  }
  private let mode: Behavior
  private let root: Data
  private var context = [String]()
  private var key = P256.Signing.PrivateKey()
  private var leaf: String?
  private var deferred: String?
  private var declined: String?
  func delayNext(_ operation: String) { deferred = operation }
  func denyNext(_ operation: String) { declined = operation }
  private var hold: CheckedContinuation<Void, Never>?
  var waiting: Bool { hold != nil }
  private(set) var operations = [String]()
  private(set) var receipt: Data?
  private(set) var connections = [InstalledSwitch]()

  init(_ root: Data, mode: Behavior) {
    self.root = root
    self.mode = mode
  }

  func connect(_ closed: @escaping @Sendable () -> Void) -> InstalledControl {
    let connection = InstalledSwitch(closed)
    connections.append(connection)
    return InstalledControl(
      isOpen: { connection.active() }, invalidate: { connection.close() },
      request: {
        op, data, ms in
        try await self.answer(op.rawValue, data, ms)
      })
  }

  func release() {
    let pending = hold
    hold = nil
    pending?.resume()
  }

  private func answer(_ operation: String, _ body: Data, _ timeout: Int) async throws -> Data {
    operations.append(operation)
    if deferred == operation {
      deferred = nil
      await withCheckedContinuation { hold = $0 }
    }
    if declined == operation {
      declined = nil
      throw EnrollmentError.denied
    }
    let fields = try CheckedJSON.object(body)
    let serving = [.runtime, .holdApply, .drift, .badCapability, .badPlan].contains(mode)
    let timeouts = [
      "pause": 2000, "drain": 2000, "status": 2000, "apply": 65_000,
      "load": 35_000, "doctor": 18_000, "bind": 25_000, "resume": 2000, "sample": 2000,
    ]
    #expect(timeout == timeouts[operation, default: 5_000])
    switch operation {
    case "hello":
      #expect(fields.isEmpty)
      return try encode(["enrollment": true, "runtime": mode == .serving || serving, "version": 1])
    case "prepare":
      #expect(fields.count == 8)
      #expect(fields["root"] as? String == root.base64url)
      #expect(fields["server"] as? String == "worker.example.invalid")
      #expect(fields["server_sha256"] as? String == Data("server".utf8).digest)
      #expect(fields["ip"] as? [Int] == [127, 0, 0, 1])
      #expect(integer(fields["port"]) == 46501)
      context = try ["installation_id", "device_id", "public_key_sha256"].map {
        try #require(fields[$0] as? String)
      }
      key = P256.Signing.PrivateKey()
      leaf = nil
      return try encode(["point": key.publicKey.x963Representation.base64url])
    case "certification":
      #expect(fields.count == 2)
      let challenge = try #require(fields["challenge"] as? String)
      let digest = try #require(fields["request_sha256"] as? String)
      let parts = ["ixway.channel-proof.v1"] + context + [challenge, digest]
      let signer = mode == .wrongSignature ? P256.Signing.PrivateKey() : key
      let proof = try signer.signature(for: Data(parts.joined(separator: "\n").utf8))
      return try encode(["signature": proof.derRepresentation.base64url])
    case "install":
      #expect(fields.count == 1)
      let encoded = try #require(fields["certificate"] as? String)
      let cert = try InstalledBytes.decode(encoded, count: 1...4096)
      #expect(leaf == nil)
      leaf = cert.digest
      if mode == .holdInstall { await withCheckedContinuation { hold = $0 } }
      return try encode(["channel_sha256": mode == .wrongDigest ? "" : cert.digest])
    case "session":
      #expect(fields.count == 1)
      let value = try #require(fields["receipt"] as? Document)
      #expect(value.count == 6)
      #expect(value["scopes"] as? [String] == ["inventory:write", "desired:read"])
      #expect(value["channel_sha256"] as? String == leaf)
      receipt = try encode(value)
      return try encode([
        "runtime": serving && mode != .badCapability, "current": mode != .unavailable,
      ])
    case "status":
      #expect(fields.isEmpty)
      return try encode(["runtime": serving && mode != .drift, "current": mode != .lostStatus])
    case "preview" where serving:
      #expect(fields.isEmpty)
      return try encode([
        "plan_sha256": String(repeating: mode == .badPlan ? "d" : "e", count: 64),
        "storage_bytes": RuntimePlan.storageBytes,
        "additional_free_bytes": RuntimePlan.additionalFreeBytes,
      ])
    case "apply" where serving, "load" where serving:
      #expect(fields.count == 1)
      #expect(fields["plan_sha256"] as? String == String(repeating: "e", count: 64))
      if mode == .holdApply && operation == "apply" { await withCheckedContinuation { hold = $0 } }
      return try encode(["phase": operation == "apply" ? "started" : "loaded"])
    case "doctor" where serving:
      #expect(fields.isEmpty)
      return try encode(["phase": "loaded", "resident_bytes": 450_000_000])
    case "bind" where serving, "sample" where serving, "resume" where serving:
      #expect(fields.isEmpty)
      return try encode([:])
    case "pause", "drain":
      #expect(fields.isEmpty)
      return try encode([:])
    default:
      Issue.record("Unexpected commissioning operation")
      throw EnrollmentError.denied
    }
  }
}

@MainActor struct InstalledScenario {
  let device: DeviceController
  let gateway: InstalledGateway
  let child: InstalledChild
  let link: InstalledDeviceLink
  let memory: MemoryVault
  let readings = TestReadings()

  init(
    _ behavior: InstalledChild.Behavior = .healthy,
    authority: InstalledAuthority = InstalledAuthority(),
    runtime: (any RuntimeReview)? = nil,
    sessionMS: Int64 = 300_000,
    clock: @escaping @Sendable () -> ContinuousClock.Instant = { .now }
  ) throws {
    let issuer = InstalledFixtureIssuer()
    let trust = try DeviceTrust(
      origin: "https://device.example.invalid", installationID: UUID(),
      trustAnchor: testCertificate(0))
    let root = try issuer.certificate()
    let channel = try InstalledChannel(
      trust: trust, root: root, server: "worker.example.invalid",
      serverSHA256: Data("server".utf8).digest, ip: "127.0.0.1", port: 46501)
    let gateway = InstalledGateway(trust, issuer, sessionMS: sessionMS)
    let memory = MemoryVault(gateway)
    let child = InstalledChild(root, mode: behavior)
    let link = InstalledDeviceLink(
      channel: channel, runtime: runtime, open: { await child.connect($0) },
      reporter: { session, policy, current in
        guard current(), let key = await memory.signer else { throw EnrollmentError.stale }
        return try ObservationExchange(
          signer: key, policy: policy, endpoint: gateway, authorized: current)
      }, authority: authority)
    self.memory = memory
    self.child = child
    self.gateway = gateway
    self.link = link
    device = DeviceController(
      trust: trust, link: link, vault: InstalledVault(memory: memory),
      readings: readings.input(), idleClock: clock)
  }

  func start() async {
    var limits = DeviceBudget()
    limits.idleAllowed = device.supportsRuntime
    device.inspect(limits)
    await device.prepare(limits, consent: true)
  }

  func pair() async throws -> DeviceHandoff {
    await start()
    try #require(device.review != nil)
    await device.finish()
    return try #require(device.handoff)
  }

  func waitFor(_ condition: @MainActor () async -> Bool) async throws {
    let deadline = ContinuousClock.now + .seconds(5)
    while !(await condition()) {
      try #require(ContinuousClock.now < deadline)
      try await Task.sleep(for: .milliseconds(5))
    }
  }
}
