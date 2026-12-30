import ConnectWire
import CryptoKit
import Foundation
import Testing

@testable import ConnectDeviceControl
@testable import ConnectPreview
@testable import ConnectReport

struct TestSigner: DeviceSigner {
  let binding: DeviceBinding
  private let key = P256.Signing.PrivateKey()
  var point: Data { key.publicKey.x963Representation }

  init(binding: DeviceBinding) { self.binding = binding }

  func prove(_ message: Data) throws -> Data {
    try key.signature(for: message).derRepresentation
  }
}

enum Outcome {
  case success, wait, unknown, denied, repeatedSession, changedGeneration, wrongInstallation
}

actor Endpoint: EnrollmentEndpoint {
  let trust: DeviceTrust
  var result = Outcome.success
  var operations = [String]()
  var proofs = 0
  private var request: [String: Any] = [:]
  private var generation = 0
  private var digest = ""
  private let challenge = Data(repeating: 113, count: 32).base64url

  let owner: UUID
  let approved: Int64
  init(_ trust: DeviceTrust, owner: UUID, approved: Int64) {
    self.trust = trust
    self.owner = owner
    self.approved = approved
  }
  func set(_ value: Outcome) { result = value }

  func fetch(_ path: String, body: Data?) throws -> (Int, Data) {
    switch path {
    case "/v1/ixway/devices/installation":
      return try (
        200,
        encode([
          "schema_version": 1, "origin": trust.origin,
          "installation_id": result == .wrongInstallation ? UUID().wire : trust.installationID.wire,
        ])
      )
    case "/v1/ixway/devices/challenge":
      let data = try #require(body)
      request = try CheckedJSON.object(data)
      digest = data.digest
      let kind = try #require(request["operation"] as? String)
      operations.append(kind)
      let code: Any = kind == "pair" ? "TESTCODE23456" as Any : NSNull()
      return try (
        200,
        encode([
          "user_code": code, "challenge": challenge, "request_sha256": digest,
          "expires_at_ms": nowMS() + 45_000,
        ])
      )
    case "/v1/ixway/devices/approval":
      proofs += 1
      let proof = try CheckedJSON.object(try #require(body))
      let signature = try parse(try #require(proof["signature"] as? String))
      let point = try parse(try #require(request["public_key"] as? String))
      let publicKey = try P256.Signing.PublicKey(x963Representation: point)
      let message = Data("ixway.device-approval.v1\n\(challenge)\n\(digest)".utf8)
      let signed = try P256.Signing.ECDSASignature(derRepresentation: signature)
      guard publicKey.isValidSignature(signed, for: message) else { return (401, Data()) }
      switch result {
      case .wait: return (409, Data())
      case .denied: return (403, Data())
      case .unknown:
        generation += 1
        throw EnrollmentError.unavailable
      case .repeatedSession: break
      default: generation += 1
      }
      return try (
        200,
        encode([
          "schema_version": 1, "owner_id": owner.wire, "proposal": request["proposal"] as Any,
          "approved_at_ms": approved, "policy_generation": result == .changedGeneration ? 2 : 1,
          "runtime_id": "ollama",
          "receipt": [
            "schema_version": 1,
            "public_key_sha256": point.digest, "channel_sha256": request["channel_sha256"] as Any,
            "expires_at_ms": nowMS() + 600_000, "scopes": ["inventory:write", "desired:read"],
            "fence": [
              "installation_id": trust.installationID.wire,
              "device_id": request["device_id"] as Any,
              "device_boot_id": request["device_boot_id"] as Any,
              "runtime_id": NSNull(), "runtime_boot_id": NSNull(), "desired_generation": 0,
              "enrollment_generation": result == .changedGeneration ? 2 : 1,
              "session_generation": generation,
            ] as [String: Any],
          ] as [String: Any],
        ])
      )
    default: throw EnrollmentError.denied
    }
  }

  private func parse(_ encoded: String) throws -> Data {
    var value = encoded.replacingOccurrences(of: "-", with: "+")
      .replacingOccurrences(of: "_", with: "/")
    while !value.utf8.count.isMultiple(of: 4) { value += "=" }
    return try #require(Data(base64Encoded: value))
  }
}

actor MemoryVault: IdentityVault {
  let server: any EnrollmentEndpoint
  var signer: TestSigner?
  var stored: Registration?
  var fail = false

  init(_ server: any EnrollmentEndpoint) { self.server = server }
  func rejectWrites() { fail = true }
  func load() -> Registration? { stored }

  func create(trust: DeviceTrust, budget: DeviceBudget) throws -> Registration {
    guard stored == nil else { throw EnrollmentError.alreadyExists }
    let binding = try DeviceBinding(origin: trust.origin, installationID: trust.installationID)
    let key = TestSigner(binding: binding)
    signer = key
    let record = Registration(
      origin: trust.origin, installationID: trust.installationID,
      deviceID: binding.deviceID, fingerprint: key.point.digest,
      trustAnchorID: trust.anchorID, budget: budget)
    stored = record
    return record
  }

  func save(_ next: Registration, replacing previous: Registration) throws {
    guard !fail, stored == previous else { throw EnrollmentError.keyUnavailable }
    stored = next
  }

  func enrollment(_ record: Registration, leaf: DeviceLeaf, trust: DeviceTrust) throws -> Enrollment
  {
    guard record == stored, let signer else { throw EnrollmentError.missingKey }
    return try Enrollment(
      signer: signer, certificateDER: leaf.certificate,
      policy: record.budget.policy(), endpoint: server)
  }

  func remove(_ record: Registration) throws {
    guard record == stored else { throw EnrollmentError.stale }
    stored = nil
    signer = nil
  }
}

private final class Current: @unchecked Sendable {
  private let lock = NSLock()
  private var accepted: (UUID, Data)?

  func set(_ value: (UUID, Data)?) { lock.withLock { accepted = value } }
  func valid(_ receipt: Data, _ attempt: UUID) -> Bool {
    lock.withLock { accepted?.0 == attempt && accepted?.1 == receipt }
  }
}

@MainActor final class TestLink: DeviceLink {
  private let watcher = Current()
  var owner = UUID()
  var approved = nowMS() - 1000
  var proposals = 0
  var scoped = true
  var reuse = false
  var installed = 0
  var reconciled = true
  var authorized = true
  var personal: Bool? = false
  var withdrawals = [DeviceWithdrawal]()
  var publications = [Bool]()
  var sequence = [Int64]()
  var delayed = false
  var delay: CheckedContinuation<Void, Never>?
  var failPublish = false
  var latest: DeviceHandoff?

  func prepare(binding: DeviceBinding, fingerprint: String, attempt: UUID) async throws
    -> DeviceLeaf
  {
    let leaf = try syntheticLeaf(reuse ? 0 : proposals % 2)
    proposals += 1
    return leaf
  }

  func confirm(session: DeviceSession, attempt: UUID) async -> DeviceApproval {
    if delayed { await withCheckedContinuation { delay = $0 } }
    watcher.set((attempt, session.receipt))
    return DeviceApproval(
      receipt: scoped ? session.receipt : Data(), ownerID: owner,
      approvedAtMS: approved, policyGeneration: 1, runtimeID: "ollama")
  }

  func install(_ handoff: DeviceHandoff, inventory: ReportBundle) {
    installed += 1
    sequence.append(inventory.sequence)
    latest = handoff
  }

  nonisolated func current(receipt: Data, attempt: UUID) -> Bool { watcher.valid(receipt, attempt) }
  func revoke() { watcher.set(nil) }

  func signals(identity: Data, attempt: UUID) -> DeviceSignals {
    DeviceSignals(
      personalContention: personal, authorityCurrent: authorized, reconciled: reconciled)
  }

  func publish(_ sample: ReportBundle, manualResume: Bool, attempt: UUID) throws {
    guard !failPublish else { throw EnrollmentError.unavailable }
    publications.append(manualResume)
    sequence.append(sample.sequence)
  }

  func offer(
    _ sample: ReportBundle, manualResume: Bool, attempt: UUID,
    current: @escaping @MainActor () -> Bool,
    confirmed: @escaping @MainActor (Bool) -> Void
  ) throws {
    guard current() else { throw EnrollmentError.unavailable }
    try publish(sample, manualResume: manualResume, attempt: attempt)
    confirmed(current())
  }

  func withdraw(_ reason: DeviceWithdrawal, attempt: UUID) {
    withdrawals.append(reason)
    if [.stopped, .revoked, .expired].contains(reason) { watcher.set(nil) }
  }
}

@MainActor final class TestReadings {
  var invalidateIdle: DeviceReadings.Invalidation?
  var idle = true
  var fresh = true
  var pressure = true

  func snapshot(_ policy: OwnerPolicy, contention: Bool? = false) throws -> OfflinePreview {
    let sample = MacReading(
      observedAtMS: nowMS() - (fresh ? 0 : 31_000), sampled: .now,
      macOS: OperatingSystemVersion(majorVersion: 14, minorVersion: 0, patchVersion: 0),
      appleSilicon: true, memory: 32 << 30, freeMemory: 22 << 30,
      storage: 512 << 30, freeStorage: 256 << 30, cores: 8, gpu: 16 << 30,
      onAC: true, idle: idle, pressureNormal: pressure, thermalNominal: true, awake: true)
    return try OfflinePreview(
      reading: sample, policy: policy, consent: true, paused: false,
      personalContention: contention, now: Date(), clock: .now)
  }

  func input() -> DeviceReadings {
    DeviceReadings(
      setIdleInvalidation: { self.invalidateIdle = $0 },
      inspect: { try self.snapshot($0) },
      inventory: { try $0.record(self.snapshot($1), authorityCurrent: false, reconciled: false) },
      readiness: { try self.snapshot($0, contention: $1).disclosure.availability.reason },
      sample: { reports, policy, signals in
        try reports.record(
          self.snapshot(policy, contention: signals.personalContention),
          authorityCurrent: signals.authorityCurrent, reconciled: signals.reconciled)
      },
      allowsWork: { reports, policy, _, signals in
        (try? reports.record(
          self.snapshot(policy, contention: signals.personalContention),
          authorityCurrent: signals.authorityCurrent, reconciled: signals.reconciled
        )
        .reportedAvailable) == true
      })
  }
}

@MainActor struct Scenario {
  let trust: DeviceTrust
  let endpoint: Endpoint
  let vault: MemoryVault
  let link = TestLink()
  let readings = TestReadings()
  let device: DeviceController
  var limits = DeviceBudget()

  init() throws {
    trust = try DeviceTrust(origin: "https://device.example.invalid", installationID: UUID())
    endpoint = Endpoint(trust, owner: link.owner, approved: link.approved)
    vault = MemoryVault(endpoint)
    device = DeviceController(trust: trust, link: link, vault: vault, readings: readings.input())
    limits.idleAllowed = true
  }

  func start() async {
    device.inspect(limits)
    await device.prepare(limits, consent: true)
  }

  func pair() async throws -> DeviceHandoff {
    await start()
    await device.finish()
    return try #require(device.handoff)
  }

  func install() async throws -> (DeviceHandoff, Data) {
    let handoff = try await pair()
    device.publish(consent: true)
    let deployment = try ReviewedDeployment(
      policy: handoff.policy, expectedPolicySHA256: handoff.policy.sha256, runtimeBootID: UUID(),
      deploymentID: "local-small", desiredGeneration: 1,
      revisionSHA256: Data("recipe".utf8).digest, evidenceSHA256: Data("trial".utf8).digest,
      validUntilMS: nowMS() + 65_000, memoryRequired: 1 << 30)
    try handoff.bind(deployment)
    return (handoff, deployment.identity)
  }
}
