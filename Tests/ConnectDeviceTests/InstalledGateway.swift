import ConnectWire
import CryptoKit
import Foundation
import Testing

@testable import ConnectDeviceControl
@testable import ConnectReport

/// Synthetic endpoint. Independently verifies the enrollment, worker and
/// inventory proofs and checks the complete shape of every request.
actor InstalledGateway: EnrollmentEndpoint {
  enum Response {
    case allow, wait, refuse, wrongPoint, holdChallenge, holdReport, wrongReceipt, refuseReport
  }
  let trust: DeviceTrust
  let owner = UUID()
  let approved = nowMS() - 1000
  private let issuer: InstalledFixtureIssuer
  private var mode = Response.allow
  private var challenge = Data(repeating: 137, count: 32).base64url
  private var request: Document = [:]
  private var digest = ""
  private var generation = 0
  private var approvedIdentity: Data?
  private var desiredTTL: Int64?
  func approve(_ identity: Data, forMS: Int64? = nil) {
    approvedIdentity = identity
    desiredTTL = forMS
  }
  private var accepted: Data?
  private var held: CheckedContinuation<Void, Never>?
  private(set) var requested = 0
  private(set) var exchanges = [Data]()
  private(set) var completed = 0
  private(set) var certificationCount = 0
  var waiting: Bool { held != nil }

  private let sessionMS: Int64

  init(_ trust: DeviceTrust, _ issuer: InstalledFixtureIssuer, sessionMS: Int64 = 300_000) {
    self.sessionMS = sessionMS
    self.trust = trust
    self.issuer = issuer
  }

  func set(_ mode: Response) { self.mode = mode }
  func release() {
    let pending = held
    held = nil
    pending?.resume()
  }

  func fetch(_ path: String, body: Data?) async throws -> (Int, Data) {
    if path == "/v1/ixway/devices/installation" {
      #expect(body == nil)
      return try (
        200,
        encode([
          "schema_version": 1, "origin": trust.origin, "installation_id": trust.installationID.wire,
        ])
      )
    }
    let bytes = try #require(body)
    let payload = try CheckedJSON.object(bytes)
    switch path {
    case "/v1/ixway/devices/challenge":
      #expect(payload.count == 10)
      request = payload
      digest = bytes.digest
      let pairing = request["operation"] as? String == "pair"
      let code: Any = pairing ? "TESTCODE23456" as Any : NSNull()
      return try (
        200,
        encode([
          "challenge": challenge, "request_sha256": digest, "user_code": code,
          "expires_at_ms": nowMS() + 45_000,
        ])
      )
    case "/v1/ixway/devices/certification":
      return try certify(payload)
    case "/v1/ixway/devices/observations/challenge":
      requested += 1
      #expect(payload.count == 5)
      #expect(payload["origin"] as? String == trust.origin)
      #expect(try encode(#require(payload["receipt"] as? Document)) == accepted)
      digest = try #require(payload["request_sha256"] as? String)
      challenge = Data(repeating: UInt8(truncatingIfNeeded: requested), count: 32).base64url
      let response = try encode([
        "schema_version": 1, "request_sha256": digest, "challenge": challenge,
        "expires_at_ms": nowMS() + 9_000,
      ])
      if mode == .holdChallenge { await withCheckedContinuation { held = $0 } }
      return (200, response)
    case "/v1/ixway/devices/observations/exchange":
      let response = try observe(payload)
      if mode == .holdReport { await withCheckedContinuation { held = $0 } }
      completed += 1
      return response
    default: throw EnrollmentError.denied
    }
  }

  private func verify(_ point: Data, _ value: Any?, _ message: [String]) throws {
    let signature = try InstalledBytes.decode(#require(value as? String), count: 8...72)
    let der = try P256.Signing.ECDSASignature(derRepresentation: signature)
    let key = try P256.Signing.PublicKey(x963Representation: point)
    try #require(key.isValidSignature(der, for: Data(message.joined(separator: "\n").utf8)))
  }

  private func certify(_ proof: Document) throws -> (Int, Data) {
    certificationCount += 1
    #expect(proof.count == 5)
    #expect(proof["challenge"] as? String == challenge)
    let device = try #require(request["device_id"] as? String)
    let identity = try InstalledBytes.decode(
      #require(request["public_key"] as? String), count: 65...65)
    let channel = try InstalledBytes.decode(
      #require(proof["channel_public_key"] as? String), count: 65...65)
    #expect(channel != identity)
    #expect(channel.digest == request["channel_sha256"] as? String)
    try verify(identity, proof["signature"], ["ixway.device-certification.v1", challenge, digest])
    try verify(
      channel, proof["channel_signature"],
      [
        "ixway.channel-proof.v1", trust.installationID.wire, device, identity.digest, challenge,
        digest,
      ])
    if mode == .refuse { return (403, Data()) }
    if mode == .wait { return (409, Data()) }
    generation += 1
    let leaf = try issuer.certificate(for: mode == .wrongPoint ? identity : channel)
    let fence: Document = [
      "installation_id": trust.installationID.wire, "device_id": device,
      "device_boot_id": request["device_boot_id"] as Any,
      "runtime_id": NSNull(), "runtime_boot_id": NSNull(),
      "desired_generation": 0, "enrollment_generation": 1, "session_generation": generation,
    ]
    let receipt: Document = [
      "schema_version": 1, "public_key_sha256": identity.digest,
      "channel_sha256": leaf.digest, "expires_at_ms": nowMS() + sessionMS,
      "scopes": ["inventory:write", "desired:read"], "fence": fence,
    ]
    accepted = try encode(receipt)
    return try (
      200,
      encode([
        "schema_version": 1, "owner_id": owner.wire, "approved_at_ms": approved,
        "policy_generation": 1, "runtime_id": "ollama", "proposal": request["proposal"] as Any,
        "receipt": receipt, "channel_certificate": leaf.base64url,
      ])
    )
  }

  private func observe(_ proof: Document) throws -> (Int, Data) {
    let fields = try #require(proof["request"] as? Document)
    let facts = try #require(fields["inventory"] as? Document)
    #expect(proof.count == 4)
    #expect(fields.count == 6)
    #expect(fields["origin"] as? String == trust.origin)
    #expect(fields["resource_policy"] is Document)
    #expect(try encode(#require(fields["receipt"] as? Document)) == accepted)
    #expect(try encode(fields).digest == digest)
    #expect(fields["public_key"] as? String == request["public_key"] as? String)
    #expect(proof["challenge"] as? String == challenge)
    let point = try InstalledBytes.decode(#require(fields["public_key"] as? String), count: 65...65)
    try verify(point, proof["signature"], ["ixway.device-observations.v1", challenge, digest])
    exchanges.append(try encode(facts))
    if mode == .refuseReport { return (403, Data()) }
    let observed = try #require(integer(facts["observed_at_ms"]))
    let ttl = try #require(integer(facts["valid_for_ms"]))
    var desired: Any = NSNull()
    if let approvedIdentity {
      desired =
        [
          "identity": try CheckedJSON.object(approvedIdentity),
          "memory_required_bytes": RuntimePlan.estimatedBytes,
          "valid_until_ms": observed + (desiredTTL ?? ttl),
        ] as Document
    }
    return try (
      200,
      encode([
        "schema_version": 1, "request_sha256": mode == .wrongReceipt ? "" : digest,
        "sequence": facts["sequence"] as Any, "expires_at_ms": observed + ttl, "desired": desired,
      ])
    )
  }
}
