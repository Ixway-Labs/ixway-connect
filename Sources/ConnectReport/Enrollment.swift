import ConnectPreview
import ConnectWire
import Foundation
import Security

typealias Document = [String: Any]
let maxWire: Int64 = 9_007_199_254_740_991
let scopes = ["inventory:write", "desired:read"]

func encode(_ value: Document) throws -> Data {
  guard JSONSerialization.isValidJSONObject(value),
    let data = try? JSONSerialization.data(
      withJSONObject: value, options: [.sortedKeys, .withoutEscapingSlashes]),
    data.count <= 65_536
  else { throw EnrollmentError.invalidReply }
  return data
}

func integer(_ value: Any?) -> Int64? {
  guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(),
    ["i", "q", "s", "l"].contains(String(cString: number.objCType)),
    (0...maxWire).contains(number.int64Value)
  else { return nil }
  return number.int64Value
}

struct Deadline: Sendable {
  let wall: Int64
  let limit: Int64
  let instant: ContinuousClock.Instant

  init(until: Int64, from time: Int64, start: ContinuousClock.Instant, maximum: Int64) throws {
    guard time > 0, time <= maxWire, until > time, until - time <= maximum else {
      throw EnrollmentError.expired
    }
    wall = time
    limit = until
    instant = start
  }

  func current(at ms: Int64 = nowMS(), clock: ContinuousClock.Instant = .now) -> Bool {
    wall <= ms && ms < limit && clock >= instant && clock - instant < .milliseconds(limit - wall)
  }
}

func nowMS() -> Int64 { Int64(Date().timeIntervalSince1970 * 1000) }

public enum EnrollmentOperation: String, Sendable { case pair, session }

/// Review in the native UI. Never put the display code in a browser URL or log.
public struct EnrollmentReview: Sendable, CustomStringConvertible, CustomReflectable {
  public let browserURL: URL
  public let userCode: String?
  public let fingerprint: String
  public let binding: DeviceBinding
  public let policy: OwnerPolicy
  public let expiresAtMS: Int64
  public var description: String { "EnrollmentReview(redacted)" }
  public var customMirror: Mirror { Mirror(self, children: [:]) }
}

/// Owner metadata returned only to the device that proved the approved key.
/// Keep this envelope local. It is never part of the link credential.
public struct EnrollmentApproval: Sendable, CustomStringConvertible, CustomReflectable {
  public let ownerID: UUID
  public let approvedAtMS: Int64
  public let policyGeneration: Int64
  public let runtimeID: String
  public var description: String { "EnrollmentApproval(redacted)" }
  public var customMirror: Mirror { Mirror(self, children: [:]) }
}

/// A public receipt only authenticates a link with this short-lived TLS leaf.
/// It grants no model, project or execution authority.
public struct DeviceSession: Sendable {
  public let receipt: Data
  public let fingerprint: String
  public let binding: DeviceBinding
  public let bootID: UUID
  public let channelSHA256: String
  public let enrollmentGeneration: Int64
  public let sessionGeneration: Int64
  public let policy: OwnerPolicy
  let deadline: Deadline
  public fileprivate(set) var approval: EnrollmentApproval? = nil
  public fileprivate(set) var issuedCertificate: Data? = nil

  public var current: Bool { deadline.current() }
  public var expiresAtMS: Int64 { deadline.limit }
  public var resourceID: String { "mac-" + binding.deviceID.wire }
}

protocol EnrollmentEndpoint: Sendable {
  func fetch(_ path: String, body: Data?) async throws -> (Int, Data)
}

extension Gateway: EnrollmentEndpoint {}

/// One challenge at a time, with a fresh boot identifier per agent startup.
/// This object is independent of browser login, listener state and software signing.
public actor Enrollment {
  public nonisolated let bootID = UUID()
  private let key: any DeviceSigner
  private let channelSHA256: String
  private let registration: ChannelRegistration?
  private let policy: OwnerPolicy
  private let endpoint: any EnrollmentEndpoint
  private let path = "/v1/ixway/devices/"
  private var busy = false
  private var stopped = false
  private var pending: (message: Data, deadline: Deadline)?

  public init(
    key: DeviceKey, channelCertificate: SecCertificate, policy: OwnerPolicy,
    trustAnchor: Data? = nil
  ) throws {
    self.key = key
    self.policy = policy
    self.channelSHA256 = (SecCertificateCopyData(channelCertificate) as Data).digest
    self.registration = nil
    self.endpoint = try Gateway(origin: key.binding.origin, trustAnchor: trustAnchor)
  }

  init(
    signer: any DeviceSigner, certificateDER: Data, policy: OwnerPolicy,
    endpoint: any EnrollmentEndpoint
  ) {
    self.key = signer
    self.channelSHA256 = certificateDER.digest
    self.registration = nil
    self.policy = policy
    self.endpoint = endpoint
  }

  public init(
    key: DeviceKey, channel: ChannelRegistration, policy: OwnerPolicy,
    trustAnchor: Data? = nil
  ) throws {
    try self.init(
      signer: key, registration: channel, policy: policy,
      endpoint: Gateway(origin: key.binding.origin, trustAnchor: trustAnchor))
  }

  init(
    signer: any DeviceSigner, registration: ChannelRegistration, policy: OwnerPolicy,
    endpoint: any EnrollmentEndpoint
  ) throws {
    guard signer.point != registration.point else { throw EnrollmentError.untrustedPeer }
    self.key = signer
    self.registration = registration
    self.channelSHA256 = registration.point.digest
    self.policy = policy
    self.endpoint = endpoint
  }

  /// Stop before dropping a key or changing the approved installation.
  public func stop() {
    stopped = true
    pending = nil
  }

  func request(_ operation: EnrollmentOperation) -> Document {
    let binding = key.binding
    return [
      "schema_version": 1, "operation": operation.rawValue, "origin": binding.origin,
      "installation_id": binding.installationID.wire, "device_id": binding.deviceID.wire,
      "device_boot_id": bootID.wire, "public_key": key.point.base64url,
      "channel_sha256": channelSHA256, "scopes": scopes,
      "proposal": [
        "platform": "apple_silicon", "max_parallel": 1,
        "memory_limit_bytes": policy.memoryLimitBytes,
        "reserve_memory_bytes": policy.reserveMemoryBytes,
        "storage_limit_bytes": policy.storageLimitBytes,
      ] as Document,
    ]
  }

  private func lookup(_ operation: String, body: Data? = nil) async throws -> Document {
    let response: (Int, Data)
    do { response = try await endpoint.fetch(path + operation, body: body) } catch {
      throw EnrollmentError.unavailable
    }
    guard !stopped, !Task.isCancelled else { throw EnrollmentError.unavailable }
    switch response.0 {
    case 200:
      guard response.1.count <= 8192, let doc = try? CheckedJSON.object(response.1) else {
        throw EnrollmentError.invalidReply
      }
      return doc
    case 409 where ["proof", "approval", "certification"].contains(operation):
      throw EnrollmentError.awaitingApproval
    case 401, 403, 404, 422: throw EnrollmentError.denied
    default: throw EnrollmentError.unavailable
    }
  }

  public func begin(_ operation: EnrollmentOperation, consent: Bool) async throws
    -> EnrollmentReview
  {
    guard consent, !stopped else { throw EnrollmentError.noConsent }
    guard !busy, pending?.deadline.current() != true else { throw EnrollmentError.awaitingApproval }
    busy = true
    pending = nil
    defer { busy = false }
    let binding = key.binding
    let installation = try await lookup("installation")
    guard installation.count == 3, integer(installation["schema_version"]) == 1,
      installation["origin"] as? String == binding.origin,
      installation["installation_id"] as? String == binding.installationID.wire,
      let url = URL(string: binding.origin + "/me/devices/pair")
    else { throw EnrollmentError.untrustedPeer }
    let json = try encode(request(operation))
    let start = ContinuousClock.now
    let time = nowMS()
    let challenge = try await lookup("challenge", body: json)
    guard challenge.count == 4, challenge["request_sha256"] as? String == json.digest,
      let token = challenge["challenge"] as? String, token.utf8.count == 43,
      let decoded = Data(
        base64Encoded: token.replacingOccurrences(of: "_", with: "/").replacingOccurrences(
          of: "-", with: "+") + "="),
      decoded.base64url == token, decoded.count == 32,
      let expires = integer(challenge["expires_at_ms"])
    else { throw EnrollmentError.invalidReply }
    let code = challenge["user_code"] as? String
    if operation == .pair {
      guard let code, code.utf8.count == 13,
        code.utf8.allSatisfy({ (65...90).contains($0) || (50...55).contains($0) })
      else { throw EnrollmentError.invalidReply }
    } else if !(challenge["user_code"] is NSNull) {
      throw EnrollmentError.invalidReply
    }
    let deadline = try Deadline(
      until: expires, from: time, start: start, maximum: operation == .pair ? 312000 : 72000)
    guard deadline.current() else { throw EnrollmentError.expired }
    let message = Data(("ixway.device-pair.v1\n" + token + "\n" + json.digest).utf8)
    pending = (message, deadline)
    return EnrollmentReview(
      browserURL: url, userCode: code, fingerprint: key.point.digest, binding: binding,
      policy: policy, expiresAtMS: expires)
  }

  /// A lost response may mean the gateway committed. Establish a new session
  /// with the same device key. Never replay a proof after an unknown outcome.
  public func finish() async throws -> DeviceSession {
    guard registration == nil else { throw EnrollmentError.invalidPolicy }
    return try await finish(includeApproval: false)
  }

  /// Request the approved owner and resource proposal over the same verified
  /// connection policy. The normal proof cannot authorize this response.
  public func finishWithApproval() async throws -> DeviceSession {
    try await finish(includeApproval: true)
  }

  private func finish(includeApproval: Bool) async throws -> DeviceSession {
    guard !busy, !stopped, let challenge = pending, challenge.deadline.current() else {
      throw EnrollmentError.expired
    }
    busy = true
    pending = nil
    defer { busy = false }
    let parts = challenge.message.split(separator: 10)
    let token = parts[1]
    let nonce = String(decoding: token, as: UTF8.self)
    let digest = String(decoding: parts[2], as: UTF8.self)
    var fields: Document = ["schema_version": 1, "challenge": nonce]
    let purpose: String
    if let registration {
      purpose = "ixway.device-certification.v1"
      let der = try await registration.signature(token: nonce, digest: digest, key: key)
      fields["channel_signature"] = der.base64url
      fields["channel_public_key"] = registration.point.base64url
    } else {
      purpose = includeApproval ? "ixway.device-approval.v1" : "ixway.device-pair.v1"
    }
    guard !stopped, !Task.isCancelled, challenge.deadline.current() else {
      throw EnrollmentError.expired
    }
    let message = Data([purpose, nonce, digest].joined(separator: "\n").utf8)
    let signature = try key.prove(message)
    fields["signature"] = signature.base64url
    let proof = try encode(fields)
    let start = ContinuousClock.now
    let time = nowMS()
    do {
      if let registration {
        var envelope = try await lookup("certification", body: proof)
        let certificate = try registration.check(
          envelope.removeValue(forKey: "channel_certificate"))
        var result = try approved(envelope, start, time, leafSHA256: certificate.digest)
        result.issuedCertificate = certificate
        return result
      }
      if includeApproval {
        let envelope = try await lookup("approval", body: proof)
        return try approved(envelope, start, time, leafSHA256: channelSHA256)
      }
      let receipt = try await lookup("proof", body: proof)
      return try session(receipt, start, time, leafSHA256: channelSHA256)
    } catch EnrollmentError.awaitingApproval {
      pending = challenge
      throw EnrollmentError.awaitingApproval
    } catch EnrollmentError.denied { throw EnrollmentError.denied } catch {
      throw EnrollmentError.uncertain
    }
  }

  private func approved(
    _ envelope: Document, _ start: ContinuousClock.Instant, _ time: Int64, leafSHA256: String
  )
    throws -> DeviceSession
  {
    guard envelope.count == 7, integer(envelope["schema_version"]) == 1,
      let receipt = envelope["receipt"] as? Document,
      let proposal = envelope["proposal"] as? Document,
      proposal.count == 5, proposal["platform"] as? String == "apple_silicon",
      integer(proposal["max_parallel"]) == 1,
      integer(proposal["memory_limit_bytes"]) == policy.memoryLimitBytes,
      integer(proposal["reserve_memory_bytes"]) == policy.reserveMemoryBytes,
      integer(proposal["storage_limit_bytes"]) == policy.storageLimitBytes,
      let raw = envelope["owner_id"] as? String, let owner = UUID(uuidString: raw),
      owner.wire == raw,
      let approvedAt = integer(envelope["approved_at_ms"]), approvedAt > 0, approvedAt <= nowMS(),
      let generation = integer(envelope["policy_generation"]),
      let runtime = envelope["runtime_id"] as? String, runtime == "ollama"
    else { throw EnrollmentError.invalidReply }
    var result = try session(receipt, start, time, leafSHA256: leafSHA256)
    guard generation == result.enrollmentGeneration,
      result.expiresAtMS - approvedAt <= 30 * 86_400_000
    else {
      throw EnrollmentError.invalidReply
    }
    result.approval = EnrollmentApproval(
      ownerID: owner, approvedAtMS: approvedAt, policyGeneration: generation, runtimeID: runtime)
    return result
  }

  private func session(
    _ doc: Document, _ start: ContinuousClock.Instant, _ wall: Int64, leafSHA256: String
  ) throws
    -> DeviceSession
  {
    let binding = key.binding
    guard doc.count == 6, integer(doc["schema_version"]) == 1,
      doc["scopes"] as? [String] == scopes,
      doc["public_key_sha256"] as? String == key.point.digest,
      doc["channel_sha256"] as? String == leafSHA256,
      let expires = integer(doc["expires_at_ms"]),
      let fence = doc["fence"] as? Document, fence.count == 8,
      fence["installation_id"] as? String == binding.installationID.wire,
      fence["device_id"] as? String == binding.deviceID.wire,
      fence["device_boot_id"] as? String == bootID.wire,
      fence["runtime_id"] is NSNull, fence["runtime_boot_id"] is NSNull,
      integer(fence["desired_generation"]) == 0,
      let generation = integer(fence["enrollment_generation"]), generation > 0,
      let session = integer(fence["session_generation"]), session > 0
    else { throw EnrollmentError.invalidReply }
    let deadline = try Deadline(until: expires, from: wall, start: start, maximum: 912000)
    guard deadline.current() else { throw EnrollmentError.expired }
    return try DeviceSession(
      receipt: encode(doc), fingerprint: key.point.digest, binding: binding,
      bootID: bootID, channelSHA256: leafSHA256, enrollmentGeneration: generation,
      sessionGeneration: session, policy: policy, deadline: deadline)
  }
}
