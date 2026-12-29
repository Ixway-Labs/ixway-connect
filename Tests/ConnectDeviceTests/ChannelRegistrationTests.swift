import CryptoKit
import Foundation
import Testing

@testable import ConnectDeviceControl
@testable import ConnectReport

@Test func onlineRegistrationNeedsSeparateKeysAndAProvenChannel() async throws {
  let trust = try DeviceTrust(origin: "https://device.example.invalid", installationID: UUID())
  let binding = try DeviceBinding(origin: trust.origin, installationID: trust.installationID)
  let signer = TestSigner(binding: binding)
  let transport = TestSigner(binding: binding)
  let root = try testCertificate(0)
  let nonce = Data(repeating: 8, count: 32).base64url
  let digest = Data("request".utf8).digest
  let registration = try ChannelRegistration(point: transport.point, root: root) { token, hash in
    let message = [
      "ixway.channel-proof.v1", binding.installationID.wire, binding.deviceID.wire,
      signer.point.digest, token, hash,
    ].joined(separator: "\n")
    return try transport.prove(Data(message.utf8))
  }
  let pending = DeviceLeaf(registration: registration)
  #expect(pending.point == transport.point)
  #expect(pending.digest == nil)
  #expect(pending.certificate.isEmpty)
  let result = try await registration.signature(token: nonce, digest: digest, key: signer)
  #expect((8...72).contains(result.count))
  await #expect(throws: EnrollmentError.untrustedPeer) {
    try await registration.signature(token: nonce, digest: digest, key: transport)
  }
  let wrong = try ChannelRegistration(point: transport.point, root: root) { _, _ in
    try signer.prove(Data("different action".utf8))
  }
  await #expect(throws: EnrollmentError.untrustedPeer) {
    try await wrong.signature(token: nonce, digest: digest, key: signer)
  }
  let endpoint = Endpoint(trust, owner: UUID(), approved: nowMS() - 100)
  let policy = try DeviceBudget().policy()
  #expect(throws: EnrollmentError.untrustedPeer) {
    try Enrollment(
      signer: transport, registration: registration, policy: policy, endpoint: endpoint)
  }
  let client = try Enrollment(
    signer: signer, registration: registration, policy: policy, endpoint: endpoint)
  _ = try await client.begin(.pair, consent: true)
  await #expect(throws: EnrollmentError.invalidPolicy) { try await client.finish() }
  await #expect(throws: EnrollmentError.uncertain) { try await client.finishWithApproval() }
  await #expect(throws: EnrollmentError.expired) { try await client.finishWithApproval() }
  #expect(await endpoint.proofs == 0)
}

@Test func onlineRegistrationRefusesMalformedAnchorPointAndReturnedLeaf() throws {
  let point = P256.Signing.PrivateKey().publicKey.x963Representation
  let root = try testCertificate(0)
  let refuse: ChannelRegistration.Prove = { _, _ in throw EnrollmentError.denied }
  for (candidate, anchor) in [
    (Data(), root), (Data(repeating: 0, count: 65), root), (point, Data()),
    (point, Data(repeating: 0, count: 16_385)),
  ] {
    #expect(throws: EnrollmentError.untrustedPeer) {
      try ChannelRegistration(point: candidate, root: anchor, prove: refuse)
    }
  }
  let registration = try ChannelRegistration(point: point, root: root, prove: refuse)
  #expect(throws: EnrollmentError.invalidReply) { try registration.check(nil) }
  #expect(throws: EnrollmentError.invalidReply) {
    try registration.check(String(repeating: "A", count: 5463))
  }
  for leaf in ["!", root.base64url, try testCertificate(1).base64url] {
    #expect(throws: EnrollmentError.untrustedPeer) { try registration.check(leaf) }
  }
}
