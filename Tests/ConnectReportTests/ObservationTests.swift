import ConnectWire
import CryptoKit
import Foundation
import Testing

@testable import ConnectPreview
@testable import ConnectReport

private enum ObservationFault: CaseIterable, Sendable {
  case none, badHash, invalidToken, expired, extraChallenge, responseHash, wrongSequence,
    responseExpiry,
    injected, command, wrongReceipt, mismatchedBudget, denied, uncertain
}

private actor ObservationEndpoint: EnrollmentEndpoint {
  let key: TestKey
  let fault: ObservationFault
  let deployment: ReviewedDeployment?
  private let token = Data(repeating: 87, count: 32).base64url
  private var digest = ""
  private(set) var paths: [String] = []

  init(_ key: TestKey, _ fault: ObservationFault, deployment: ReviewedDeployment? = nil) {
    self.key = key
    self.fault = fault
    self.deployment = deployment
  }

  func fetch(_ path: String, body: Data?) throws -> (Int, Data) {
    let body = try #require(body)
    let document = try CheckedJSON.object(body)
    paths.append(path)
    #expect(body.count <= 8192)
    switch path {
    case "/v1/ixway/devices/observations/challenge":
      #expect(document.count == 5)
      #expect(document["origin"] as? String == key.binding.origin)
      #expect(document["public_key"] as? String == key.point.base64url)
      #expect(document["inventory"] == nil)
      #expect(document["resource_policy"] == nil)
      digest = try #require(document["request_sha256"] as? String)
      var challenge: Document = [
        "schema_version": 1, "request_sha256": fault == .badHash ? "wrong" : digest,
        "challenge": fault == .invalidToken ? String(repeating: "!", count: 43) : token,
        "expires_at_ms": nowMS() + (fault == .expired ? -1 : 9000),
      ]
      if fault == .extraChallenge { challenge["read"] = "all" }
      return try (200, encode(challenge))
    case "/v1/ixway/devices/observations/exchange":
      #expect(document.count == 4)
      #expect(document["challenge"] as? String == token)
      let request = try #require(document["request"] as? Document)
      #expect(request.count == 6)
      #expect(request["availability"] == nil)
      #expect(try encode(request).digest == digest)
      let sig = try #require(document["signature"] as? String)
      var text = sig.replacingOccurrences(of: "-", with: "+").replacingOccurrences(
        of: "_", with: "/")
      while !text.utf8.count.isMultiple(of: 4) { text += "=" }
      let signature = try P256.Signing.ECDSASignature(
        derRepresentation: #require(Data(base64Encoded: text)))
      let key = try P256.Signing.PublicKey(x963Representation: key.point)
      let message = Data(("ixway.device-observations.v1\n" + token + "\n" + digest).utf8)
      #expect(key.isValidSignature(signature, for: message))

      if fault == .denied { return (401, Data()) }
      if fault == .uncertain { throw GatewayError.unavailable }
      let inventory = try #require(request["inventory"] as? Document)
      let sequence = try #require(integer(inventory["sequence"]))
      let observed = try #require(integer(inventory["observed_at_ms"]))
      let ttl = try #require(integer(inventory["valid_for_ms"]))
      var result: Document = [
        "schema_version": 1, "request_sha256": fault == .responseHash ? "wrong" : digest,
        "sequence": sequence + (fault == .wrongSequence ? 1 : 0),
        "expires_at_ms": observed + ttl + (fault == .responseExpiry ? 1 : 0),
        "desired": NSNull(),
      ]
      if fault == .injected { result["other"] = true }
      if let deployment {
        var identity = try CheckedJSON.object(deployment.identity)
        if fault == .wrongReceipt { identity["public_key_sha256"] = Data("other".utf8).digest }
        var desired: Document = [
          "identity": identity, "valid_until_ms": observed + ttl,
          "memory_required_bytes": fault == .mismatchedBudget
            ? Int64.max : deployment.memoryRequired,
        ]
        if fault == .command { desired["command"] = "install" }
        result["desired"] = desired
      }
      return try (200, encode(result))
    default: throw GatewayError.unavailable
    }
  }
}

private func reportPolicy() async throws -> (TestKey, ApprovedPolicy) {
  let (client, server) = try fixture(.accepted)
  _ = try await client.begin(.pair, consent: true)
  let session = try await client.finishWithApproval()
  let metadata = try #require(session.approval)
  let policy = try ApprovedPolicy(
    session: session, runtime: metadata.runtimeID, ownerID: metadata.ownerID,
    approvedAtMS: metadata.approvedAtMS, generation: metadata.policyGeneration)
  return (server.key, policy)
}

@MainActor @Test func consentAndLocalAuthorityPrecedeAnyDataTransfer() async throws {
  let (key, policy) = try await reportPolicy()
  let endpoint = ObservationEndpoint(key, .none)
  let reports = DeviceReports(policy: policy) {}
  let initial = try reports.record(reading(), authorityCurrent: false, reconciled: false)
  #expect(throws: EnrollmentError.stale) {
    try ObservationExchange(
      signer: TestKey(), policy: policy, endpoint: endpoint, authorized: { true })
  }
  let refused = try ObservationExchange(
    signer: key, policy: policy, endpoint: endpoint, authorized: { false })
  await #expect(throws: EnrollmentError.stale) { try await refused.send(initial, consent: true) }
  let reporter = try ObservationExchange(
    signer: key, policy: policy, endpoint: endpoint, authorized: { true })
  await #expect(throws: EnrollmentError.noConsent) {
    try await reporter.send(initial, consent: false)
  }
  #expect(await endpoint.paths.isEmpty)
  let reply = try await reporter.send(initial, consent: true)
  #expect(reply.current)
  #expect(reply.sequence == initial.sequence)
  #expect(!reply.hasDesiredDeployment)
  #expect(!String(reflecting: reply).contains(key.binding.deviceID.wire))
  await #expect(throws: EnrollmentError.stale) { try await reporter.send(initial, consent: true) }
  let update = try reports.record(reading(), authorityCurrent: false, reconciled: false)
  await reporter.stop()
  await #expect(throws: EnrollmentError.stale) { try await reporter.send(update, consent: true) }
  #expect(await endpoint.paths.count == 2)
}

@MainActor @Test(arguments: ObservationFault.allCases)
private func desiredStateNeedsTheExactDeviceAndIndependentReview(_ fault: ObservationFault)
  async throws
{
  let (key, policy) = try await reportPolicy()
  let deployment = try reviewed(policy)
  let endpoint = ObservationEndpoint(key, fault, deployment: deployment)
  let reporter = try ObservationExchange(
    signer: key, policy: policy, endpoint: endpoint, authorized: { true })
  let reports = DeviceReports(policy: policy) {}
  try reports.bind(deployment)
  let sample = try reports.record(reading(), authorityCurrent: false, reconciled: false)
  if fault == .none {
    let result = try await reporter.send(sample, consent: true)
    #expect(result.matches(deployment))
    #expect(try !result.matches(reviewed(policy)))
    #expect(sample.reason == .paused)
  } else if [.expired, .invalidToken, .badHash, .extraChallenge].contains(fault) {
    await #expect(throws: EnrollmentError.self) { try await reporter.send(sample, consent: true) }
    #expect(await endpoint.paths.count == 1)
  } else {
    await #expect(throws: fault == .denied ? EnrollmentError.denied : .uncertain) {
      try await reporter.send(sample, consent: true)
    }
    #expect(await endpoint.paths.count == 2)
  }
  await #expect(throws: EnrollmentError.stale) { try await reporter.send(sample, consent: true) }
}
