import ConnectWire
import CryptoKit
import Foundation
import Testing

@testable import ConnectPreview
@testable import ConnectReport

struct TestKey: DeviceSigner {
  let binding: DeviceBinding
  private let key = P256.Signing.PrivateKey()
  var point: Data { key.publicKey.x963Representation }

  init() throws {
    binding = try DeviceBinding(origin: "https://gateway.example", installationID: UUID())
  }

  func prove(_ message: Data) throws -> Data { try key.signature(for: message).derRepresentation }
}

func ownerPolicy(limit: Int64 = 3_000_000_000) throws -> OwnerPolicy {
  try OwnerPolicy(
    memoryLimitBytes: limit, reserveMemoryBytes: 1_000_000_000,
    storageLimitBytes: 2_000_000_000, minimumFreeStorageBytes: 500_000_000,
    schedule: .always, allowWorkWhenIdle: true)
}

enum Reply: CaseIterable {
  case accepted, wrongInstance, wrongOrigin, expired, wrongHash, wrongLeaf, missingKey
  case pending, unknown, wrongBoot, escalation, float, boolean, extra, denied
  case badOwner, badGeneration, badRuntime, changedBudget, addedField, oldEnrollment,
    missingReceipt, nullBudget
}

actor Server: EnrollmentEndpoint {
  let key: TestKey
  let reply: Reply
  let owner = UUID()
  var sent: [String] = []
  private let nonce = Data(repeating: 37, count: 32).base64url
  private var request: Document = [:]
  private var requestHash = ""

  init(key: TestKey, reply: Reply) {
    self.key = key
    self.reply = reply
  }

  func fetch(_ path: String, body: Data?) async throws -> (Int, Data) {
    sent.append(path)
    switch path {
    case "/v1/ixway/devices/installation":
      #expect(body == nil)
      return try (
        200,
        encode([
          "schema_version": 1,
          "origin": reply == .wrongOrigin ? "https://other.example" : key.binding.origin,
          "installation_id": reply == .wrongInstance
            ? UUID().wire : key.binding.installationID.wire,
        ])
      )
    case "/v1/ixway/devices/challenge":
      let bytes = try #require(body)
      request = try CheckedJSON.object(bytes)
      requestHash = bytes.digest
      #expect(request.count == 10)
      #expect(request["scopes"] as? [String] == ["inventory:write", "desired:read"])
      #expect(request["public_key"] as? String == key.point.base64url)
      #expect(request["channel_sha256"] as? String == Data("leaf".utf8).digest)
      let code: Any = request["operation"] as? String == "pair" ? "ABCDEFG234567" as Any : NSNull()
      return try (
        200,
        encode([
          "user_code": code, "request_sha256": reply == .wrongHash ? "bad" : requestHash,
          "challenge": nonce, "expires_at_ms": nowMS() + (reply == .expired ? -1 : 45_000),
        ])
      )
    case "/v1/ixway/devices/proof", "/v1/ixway/devices/approval":
      let approved = path.hasSuffix("/approval")
      let proof = try CheckedJSON.object(try #require(body))
      #expect(proof.count == 3)
      #expect(proof["challenge"] as? String == nonce)
      let string = try #require(proof["signature"] as? String)
      var base64 = string.replacingOccurrences(of: "-", with: "+").replacingOccurrences(
        of: "_", with: "/")
      while !base64.utf8.count.isMultiple(of: 4) { base64 += "=" }
      let signature = try P256.Signing.ECDSASignature(
        derRepresentation: #require(Data(base64Encoded: base64)))
      let purpose = approved ? "ixway.device-approval.v1" : "ixway.device-pair.v1"
      let message = Data((purpose + "\n" + nonce + "\n" + requestHash).utf8)
      let pk = try P256.Signing.PublicKey(x963Representation: key.point)
      #expect(pk.isValidSignature(signature, for: message))

      if reply == .pending && sent.count == 3 { return (409, Data()) }
      if reply == .unknown { throw GatewayError.unavailable }
      if reply == .denied { return (401, Data()) }
      var fence: Document = [
        "installation_id": key.binding.installationID.wire, "device_id": key.binding.deviceID.wire,
        "device_boot_id": try #require(request["device_boot_id"] as? String),
        "enrollment_generation": 1, "session_generation": 2, "desired_generation": 0,
        "runtime_id": NSNull(), "runtime_boot_id": NSNull(),
      ]
      if reply == .wrongBoot { fence["device_boot_id"] = UUID().wire }
      if reply == .float { fence["session_generation"] = 2.1 }
      if reply == .boolean { fence["enrollment_generation"] = true }
      var response: Document = [
        "schema_version": 1, "fence": fence,
        "public_key_sha256": key.point.digest, "expires_at_ms": nowMS() + 180000,
        "channel_sha256": reply == .wrongLeaf ? Data().digest : Data("leaf".utf8).digest,
        "scopes": reply == .escalation ? ["admin"] : scopes,
      ]
      if reply == .missingKey { response.removeValue(forKey: "public_key_sha256") }
      if reply == .extra { response["unexpected"] = true }
      if approved {
        var proposal = try #require(request["proposal"] as? Document)
        if reply == .changedBudget { proposal["max_parallel"] = 2 }
        if reply == .nullBudget { proposal["reserve_memory_bytes"] = NSNull() }
        var envelope: Document = [
          "schema_version": 1, "receipt": response, "proposal": proposal,
          "owner_id": reply == .badOwner ? "invalid" : owner.wire,
          "approved_at_ms": nowMS() - (reply == .oldEnrollment ? 31 * 86_400_000 : 100),
          "runtime_id": reply == .badRuntime ? "other" : "ollama",
          "policy_generation": reply == .badGeneration ? 2 : 1,
        ]
        if reply == .addedField { envelope["extra"] = true }
        if reply == .missingReceipt { envelope["receipt"] = NSNull() }
        return try (200, encode(envelope))
      }
      return try (200, encode(response))
    default: throw EnrollmentError.denied
    }
  }
}

func fixture(_ reply: Reply) throws -> (Enrollment, Server) {
  let key = try TestKey()
  let server = Server(key: key, reply: reply)
  return try (
    Enrollment(
      signer: key, certificateDER: Data("leaf".utf8), policy: ownerPolicy(), endpoint: server),
    server
  )
}

func paired() async throws -> DeviceSession {
  let (client, _) = try fixture(.accepted)
  _ = try await client.begin(.pair, consent: true)
  return try await client.finish()
}

@Test func theOwnerCanApproveOnlyOneChallengeAtATime() async throws {
  let (client, server) = try fixture(.pending)
  await #expect(throws: EnrollmentError.noConsent) { try await client.begin(.pair, consent: false) }
  #expect(await server.sent.isEmpty)
  let review = try await client.begin(.pair, consent: true)
  #expect(review.browserURL.absoluteString == "https://gateway.example/me/devices/pair")
  #expect(review.userCode == "ABCDEFG234567")
  #expect(!String(reflecting: review).contains("ABCDEFG"))
  await #expect(throws: EnrollmentError.awaitingApproval) {
    try await client.begin(.pair, consent: true)
  }
  await #expect(throws: EnrollmentError.awaitingApproval) { try await client.finish() }
  let session = try await client.finish()
  #expect(session.current)
  #expect(session.approval == nil)
  #expect(session.binding == review.binding)
  #expect(session.bootID == client.bootID)
  #expect(session.fingerprint == review.fingerprint)
  #expect(session.resourceID != InventoryResource.id)
  await #expect(throws: EnrollmentError.expired) { try await client.finish() }
  let renewal = try await client.begin(.session, consent: true)
  #expect(renewal.userCode == nil)
  await client.stop()
  await #expect(throws: EnrollmentError.expired) { try await client.finish() }
}

@Test(arguments: [Reply.wrongInstance, .wrongOrigin, .expired, .wrongHash])
func changesBeforeSigningWithholdTheProof(_ reply: Reply) async throws {
  let (client, server) = try fixture(reply)
  await #expect(throws: EnrollmentError.self) { try await client.begin(.pair, consent: true) }
  await #expect(throws: EnrollmentError.expired) { try await client.finish() }
  #expect(await server.sent.count == ([Reply.wrongOrigin, .wrongInstance].contains(reply) ? 1 : 2))
}

@Test(arguments: [
  Reply.wrongLeaf, .wrongBoot, .missingKey, .extra, .unknown, .escalation, .float, .boolean,
  .denied,
])
func noAutomaticReplayAfterSendingProof(_ reply: Reply) async throws {
  let (client, server) = try fixture(reply)
  _ = try await client.begin(.session, consent: true)
  await #expect(throws: reply == .denied ? EnrollmentError.denied : .uncertain) {
    try await client.finish()
  }
  await #expect(throws: EnrollmentError.expired) { try await client.finish() }
  #expect(await server.sent.count == 3)
}

@Test func bootIDsAndDurableKeysRemainSeparateFromTheInstallationAndLink() throws {
  let key = try TestKey()
  let peer = Server(key: key, reply: .accepted)
  func startup() throws -> Enrollment {
    try Enrollment(
      signer: key, certificateDER: Data("leaf".utf8), policy: ownerPolicy(), endpoint: peer)
  }
  let first = try startup()
  let second = try startup()
  #expect(first.bootID != second.bootID)
  for origin in [
    "http://example.org", "https://x@a.example", "https://x.example/", "https://host#other",
    "https://host:443",
  ] {
    #expect(throws: EnrollmentError.untrustedPeer) {
      try DeviceBinding(origin: origin, installationID: UUID())
    }
  }
  #expect(throws: GatewayError.invalidOrigin) {
    try Gateway(origin: "https://example.org", trustAnchor: Data())
  }
}

@Test func theDeviceCanCollectApprovedMetadataSeparatelyFromTheLink() async throws {
  let (client, server) = try fixture(.pending)
  _ = try await client.begin(.pair, consent: true)
  await #expect(throws: EnrollmentError.awaitingApproval) { try await client.finishWithApproval() }
  let session = try await client.finishWithApproval()
  let approval = try #require(session.approval)
  #expect(approval.ownerID == server.owner)
  #expect(approval.runtimeID == "ollama")
  #expect(approval.policyGeneration == session.enrollmentGeneration)
  #expect(session.current)
  #expect(!String(reflecting: approval).contains(server.owner.wire))
  let wire = String(decoding: session.receipt, as: UTF8.self)
  #expect(!wire.contains(server.owner.wire))
  #expect(!wire.contains("proposal"))
  #expect(await server.sent.last == "/v1/ixway/devices/approval")
  _ = try await client.begin(.session, consent: true)
  let renewed = try await client.finishWithApproval()
  #expect(renewed.approval?.ownerID == approval.ownerID)
}

@Test(arguments: [
  Reply.badOwner, .badGeneration, .badRuntime, .changedBudget, .addedField, .oldEnrollment,
  .missingReceipt, .nullBudget, .wrongLeaf, .extra, .escalation, .unknown,
])
func approvalIsBoundToTheExactProposalAndReceipt(_ reply: Reply) async throws {
  let (client, server) = try fixture(reply)
  _ = try await client.begin(.pair, consent: true)
  await #expect(throws: EnrollmentError.uncertain) { try await client.finishWithApproval() }
  await #expect(throws: EnrollmentError.expired) { try await client.finish() }
  #expect(await server.sent.count == 3)
}
