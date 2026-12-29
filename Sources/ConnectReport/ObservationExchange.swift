import ConnectWire
import Foundation

/// A short-lived acknowledgement of a single inventory. The gateway may
/// echo an approved desired state. It cannot choose an engine, supply
/// settings, resume admission or replace independent local approval.
public struct ObservationReceipt: Sendable, CustomReflectable, CustomStringConvertible {
  public let sequence: Int64
  public var current: Bool { expiry.current() && session.current }
  public var hasDesiredDeployment: Bool { desired != nil }
  public var description: String { "ObservationReceipt(redacted)" }
  public var customMirror: Mirror { Mirror(self, children: [:]) }

  private let expiry: Deadline
  private let session: DeviceSession
  private let desired: ReviewedDeployment?

  /// Compare the exact fence, runtime boot, evidence, memory and policy
  /// with a separately reviewed local declaration. This grants no authority.
  public func matches(_ local: ReviewedDeployment) -> Bool {
    guard current, let desired, desired.deadline.current(), local.deadline.current() else {
      return false
    }
    return desired.identity == local.identity && local.policy.session.receipt == session.receipt
      && desired.memoryRequired == local.memoryRequired
  }

  init(
    _ response: Document, digest: String, sequence: Int64, policy: ApprovedPolicy,
    sample: Deadline
  ) throws {
    let session = policy.session
    guard response.count == 5, integer(response["schema_version"]) == 1,
      response["request_sha256"] as? String == digest, integer(response["sequence"]) == sequence,
      let expiryMS = integer(response["expires_at_ms"]), expiryMS == sample.limit,
      sample.current(), session.current, let intent = response["desired"]
    else { throw EnrollmentError.invalidReply }
    self.sequence = sequence
    self.expiry = sample
    self.session = session
    if intent is NSNull {
      desired = nil
    } else {
      guard let data = intent as? Document, data.count == 3,
        let identity = data["identity"] as? Document,
        let fence = identity["fence"] as? Document,
        let boot = fence["runtime_boot_id"] as? String, let runtimeBoot = UUID(uuidString: boot),
        let generation = integer(fence["desired_generation"]),
        let deploymentID = identity["deployment_id"] as? String,
        let revision = identity["revision_sha256"] as? String,
        let evidence = identity["evidence_sha256"] as? String,
        let required = integer(data["memory_required_bytes"]),
        let until = integer(data["valid_until_ms"]), until <= expiryMS
      else { throw EnrollmentError.invalidReply }
      let rebuilt = try ReviewedDeployment(
        policy: policy, expectedPolicySHA256: policy.sha256, runtimeBootID: runtimeBoot,
        deploymentID: deploymentID, desiredGeneration: generation, revisionSHA256: revision,
        evidenceSHA256: evidence, validUntilMS: until, memoryRequired: required)
      guard try encode(identity) == rebuilt.identity else { throw EnrollmentError.invalidReply }
      desired = rebuilt
    }
  }
}

/// One device, enrollment and session per reporter. Only explicitly approved
/// inventory and resource policy leave the process. Availability and serving
/// remain on the independently authenticated worker links.
public actor ObservationExchange {
  private let key: any DeviceSigner
  private let endpoint: any EnrollmentEndpoint
  private let policy: ApprovedPolicy
  private let authorized: @Sendable () -> Bool
  private var last: Int64 = 0
  private var sending = false
  private var stopped = false

  public init(
    key: DeviceKey, policy: ApprovedPolicy, trustAnchor: Data? = nil,
    authorized: @escaping @Sendable () -> Bool
  ) throws {
    try self.init(
      signer: key, policy: policy,
      endpoint: Gateway(origin: key.binding.origin, trustAnchor: trustAnchor),
      authorized: authorized)
  }

  init(
    signer: any DeviceSigner, policy: ApprovedPolicy, endpoint: any EnrollmentEndpoint,
    authorized: @escaping @Sendable () -> Bool
  ) throws {
    let session = policy.session
    guard session.current, signer.binding == session.binding,
      session.fingerprint == signer.point.digest,
      let metadata = session.approval,
      metadata.ownerID.wire == (try CheckedJSON.object(policy.document)["approved_by"] as? String),
      metadata.policyGeneration == policy.generation, metadata.runtimeID == policy.runtime,
      metadata.approvedAtMS == policy.at
    else { throw EnrollmentError.stale }
    self.key = signer
    self.policy = policy
    self.endpoint = endpoint
    self.authorized = authorized
  }

  public func stop() { stopped = true }

  private func check(_ deadline: Deadline? = nil) throws {
    guard !stopped, !Task.isCancelled, policy.session.current, deadline?.current() != false,
      authorized()
    else { throw EnrollmentError.stale }
  }

  private func post(_ name: String, _ payload: Data) async throws -> Document {
    guard payload.count <= 8192 else { throw EnrollmentError.invalidPolicy }
    let (code, data) = try await endpoint.fetch(
      "/v1/ixway/devices/observations/" + name, body: payload)
    if [401, 403, 404, 422].contains(code) { throw EnrollmentError.denied }
    guard code == 200, data.count <= 8192,
      let value = try? CheckedJSON.object(data)
    else { throw EnrollmentError.unavailable }
    return value
  }

  /// Retire the sequence before any network operation. After an ambiguous
  /// response collect a fresh sample. Never retry the original exchange.
  public func send(_ report: ReportBundle, consent: Bool) async throws -> ObservationReceipt {
    guard consent else { throw EnrollmentError.noConsent }
    try check()
    guard !sending, report.source.isFresh(), report.sequence > last,
      report.resourcePolicy == policy.document
    else {
      throw EnrollmentError.stale
    }
    let session = policy.session
    let facts = try CheckedJSON.object(report.inventory)
    let wall = nowMS()
    let start = ContinuousClock.now
    guard integer(facts["sequence"]) == report.sequence,
      let observed = integer(facts["observed_at_ms"]), observed >= policy.at, observed <= wall,
      let ttl = integer(facts["valid_for_ms"]), (1...30000).contains(ttl)
    else { throw EnrollmentError.stale }
    let sample = try Deadline(
      until: min(observed + ttl, session.expiresAtMS), from: wall, start: start, maximum: 30000)
    sending = true
    last = report.sequence
    defer { sending = false }
    var fields: Document = [
      "schema_version": 1, "origin": key.binding.origin, "public_key": key.point.base64url,
      "receipt": try CheckedJSON.object(session.receipt),
    ]
    var request = fields
    request["inventory"] = facts
    request["resource_policy"] = try CheckedJSON.object(report.resourcePolicy)
    let digest = try encode(request).digest
    fields["request_sha256"] = digest
    let challenge = try await post("challenge", try encode(fields))
    try check(sample)
    guard challenge.count == 4, integer(challenge["schema_version"]) == 1,
      challenge["request_sha256"] as? String == digest,
      let token = challenge["challenge"] as? String, token.utf8.count == 43,
      let nonce = Data(
        base64Encoded: token.replacingOccurrences(of: "_", with: "/").replacingOccurrences(
          of: "-", with: "+") + "="),
      nonce.count == 32, nonce.base64url == token,
      let expires = integer(challenge["expires_at_ms"]), expires <= session.expiresAtMS
    else { throw EnrollmentError.invalidReply }
    let expiry = try Deadline(until: expires, from: wall, start: start, maximum: 12000)
    try check(expiry)
    let signature = try key.prove(
      Data(("ixway.device-observations.v1\n" + token + "\n" + digest).utf8))
    let proof = try encode([
      "schema_version": 1, "request": request, "signature": signature.base64url, "challenge": token,
    ])
    guard proof.count <= 8192 else { throw EnrollmentError.invalidPolicy }
    try check(sample)
    guard report.source.isFresh() else { throw EnrollmentError.stale }
    try check(expiry)
    do {
      let result = try await post("exchange", proof)
      try check(sample)
      guard report.source.isFresh() else { throw EnrollmentError.stale }
      return try ObservationReceipt(
        result, digest: digest, sequence: report.sequence, policy: policy, sample: sample)
    } catch EnrollmentError.denied { throw EnrollmentError.denied } catch {
      throw EnrollmentError.uncertain
    }
  }
}
