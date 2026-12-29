import Foundation
import Testing

@testable import ConnectDeviceControl
@testable import ConnectReport

@Test func installedUsesCanonicalChannelAddressAndDNS() throws {
  #expect(InstalledChannel.address("127.0.0.1") == [127, 0, 0, 1])
  #expect(InstalledChannel.address("2001:db8::1") == [0x2001, 0xdb8, 0, 0, 0, 0, 0, 1])
  for value in [
    "127.1", "127.00.0.1", "0x7f000001", "127.0.0.1\0", "127.0.0.1:443", "0.0.0.0", "0.0.0.1",
    "239.1.2.3",
    "::", "::01", "2001:DB8::1", "::ffff:127.0.0.1", "::ffff:7f00:1", "fe80::1%en0", "ff01::1",
    "[::1]", "example.invalid",
  ] {
    #expect(InstalledChannel.address(value) == nil)
  }

  let anchor = try testCertificate(0)
  let trust = try DeviceTrust(
    origin: "https://device.example.invalid", installationID: UUID(), trustAnchor: anchor)
  let root = try InstalledFixtureIssuer().certificate()
  func configure(_ name: String, authority: Data, port: UInt16 = 46502) throws -> InstalledChannel {
    try InstalledChannel(
      trust: trust, root: authority, server: name, serverSHA256: Data("server".utf8).digest,
      ip: "::1", port: port)
  }
  let channel = try configure("worker-1.example.invalid", authority: root)
  #expect(channel.address == [0, 0, 0, 0, 0, 0, 0, 1])
  for name in [
    "", "example.invalid.", "-a.invalid", "a-.invalid", "a.b-.invalid", "a..invalid",
    "wórker.invalid", "Upper.invalid", "*.invalid", "a/b", "0x7f000001", "127.0.0.1", "a.23",
    "test:443", "a.0x01", "a_invalid", String(repeating: "a", count: 64) + ".invalid",
  ] {
    #expect(throws: EnrollmentError.untrustedPeer) { try configure(name, authority: root) }
  }
  #expect(throws: EnrollmentError.untrustedPeer) {
    try configure("worker.invalid", authority: anchor)
  }
  #expect(throws: EnrollmentError.untrustedPeer) {
    try configure("worker.invalid", authority: root, port: 0)
  }
  #expect(throws: EnrollmentError.untrustedPeer) {
    try configure("worker.invalid", authority: Data())
  }
}

@Test func installedRejectsAmbiguousAndAdditionalFields() async throws {
  func peer(_ input: String) -> InstalledControl {
    InstalledControl(isOpen: { true }, invalidate: {}, request: { _, _, _ in Data(input.utf8) })
  }
  for reply in [
    #"{"version":true,"enrollment":true,"runtime":false}"#,
    #"{"version":1,"enrollment":1,"runtime":false}"#,
    #"{"version":1,"enrollment":true,"runtime":0}"#,
    #"{"version":1,"enrollment":true,"runtime":false,"private_key":null}"#,
    #"{"version":1,"enrollment":true,"runtime":true,"runtime":false}"#,
  ] {
    await #expect(throws: EnrollmentError.invalidReply) { try await peer(reply).greet() }
  }
  for reply in [
    #"{"current":true,"runtime":true}"#,
    #"{"current":true,"runtime":false,"extra":true}"#,
    #"{"current":1,"runtime":false}"#,
  ] {
    await #expect(throws: EnrollmentError.denied) { try await peer(reply).check() }
  }
  for input in ["AA==", "AB", "AA\n", "+/8", ""] {
    #expect(throws: EnrollmentError.invalidReply) { try InstalledBytes.decode(input, count: 1...2) }
  }
}

@Test @MainActor func installedRejectsUnapprovedOrRepeatedSequences() async throws {
  let f = try InstalledScenario()
  let h = try await f.pair()
  let report = try #require(f.device.inventory)
  #expect(throws: EnrollmentError.stale) {
    try f.link.publish(report, manualResume: false, attempt: UUID())
  }
  #expect(await f.gateway.requested == 0)
  f.device.publish(consent: true)
  try await f.waitFor { f.device.inventoryDelivery != .pending }
  #expect(throws: EnrollmentError.stale) {
    try f.link.publish(report, manualResume: false, attempt: h.attempt)
  }
  #expect(await f.gateway.requested == 1)
  #expect(!h.currentSession(receipt: h.session.receipt))
  f.device.stop()
}
