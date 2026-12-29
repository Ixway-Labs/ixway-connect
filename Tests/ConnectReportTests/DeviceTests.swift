import Foundation
import Testing

@testable import ConnectReport

@Test func anUnsignedProcessCannotOpenTheDeviceKeychain() throws {
  let binding = try DeviceBinding(origin: "https://example.org", installationID: UUID())
  #expect(throws: EnrollmentError.signingIdentity) {
    try DeviceKey.load(binding, fingerprint: "absent")
  }
  #expect(throws: EnrollmentError.signingIdentity) { try DeviceKey.create(binding) }
}
