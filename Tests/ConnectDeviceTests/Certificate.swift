import ConnectDeviceControl
import ConnectReport
import Foundation
import Security

// Two synthetic public certificates. No private key is distributed.
// They exercise DER-to-point binding only, never certificate trust.
func syntheticLeaf(_ variant: Int) throws -> DeviceLeaf {
  let certificate = try testCertificate(variant)
  guard let leaf = SecCertificateCreateWithData(nil, certificate as CFData),
    let key = SecCertificateCopyKey(leaf),
    let point = SecKeyCopyExternalRepresentation(key, nil) as Data?
  else { throw EnrollmentError.invalidReply }
  return try DeviceLeaf(certificateDER: certificate, channelPublicPoint: point)
}

func testCertificate(_ variant: Int) throws -> Data {
  let certificates = [
    """
    MIIBqzCCAVGgAwIBAgIUI9JzS6TYH/QhAdz/NMRq4RCexQUwCgYIKoZIzj0EAwIwIjEgMB4GA1UEAwwX
    d29ya2VyMS5leGFtcGxlLmludmFsaWQwHhcNMjYxMjI5MjI1NjU4WhcNMjYxMjMwMjI1NjU4WjAiMSAw
    HgYDVQQDDBd3b3JrZXIxLmV4YW1wbGUuaW52YWxpZDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABHT3
    W+bgVfJagC6iCHHCDvkpQwswrJ894ZksgKowzg5nJpnG3bIcp0gH8BYuM4fjKR70q0qYk/86U+jTyuvi
    AUOjZTBjMB0GA1UdDgQWBBRLNXubniqX9585gnMfATN+X25DtzAfBgNVHSMEGDAWgBRLNXubniqX9585
    gnMfATN+X25DtzAMBgNVHRMBAf8EAjAAMBMGA1UdJQQMMAoGCCsGAQUFBwMCMAoGCCqGSM49BAMCA0gA
    MEUCIQDfsNlvgsTGyfSfXkC60DV5aLHa6xcUpVMUU73exV8BoAIgNEQT7Lyg5WtMwrMSvHnXt/NT51BU
    Zg0UcCuSga/fxU0=
    """,
    """
    MIIBrDCCAVGgAwIBAgIUCcf8UY3SmmbZ5l+3EHjmbNyHyAEwCgYIKoZIzj0EAwIwIjEgMB4GA1UEAwwX
    d29ya2VyMi5leGFtcGxlLmludmFsaWQwHhcNMjYxMjI5MjI1NjU4WhcNMjYxMjMwMjI1NjU4WjAiMSAw
    HgYDVQQDDBd3b3JrZXIyLmV4YW1wbGUuaW52YWxpZDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABIvx
    73CHFGsjWfRqdBIQ0XPjwhUf7eDnkQDUpE+OsHvtIiQ2yRCn+HyyTWWQmyngn7Gad94A5e44Vncdub/g
    eAyjZTBjMB0GA1UdDgQWBBQQm0zT9u5Z4DhH2uVNOD3gEAXuIDAfBgNVHSMEGDAWgBQQm0zT9u5Z4DhH
    2uVNOD3gEAXuIDAMBgNVHRMBAf8EAjAAMBMGA1UdJQQMMAoGCCsGAQUFBwMCMAoGCCqGSM49BAMCA0kA
    MEYCIQC3KYtpweEqLzQ9dHwV0iw4JzCflXWLAuaBVADpVKrg4wIhAOI2hRuQBcqpViPSaH92+NaUAOJ6
    8b5sMjQ50egNqaAE
    """,
  ]
  guard let der = Data(base64Encoded: certificates[variant], options: .ignoreUnknownCharacters)
  else { throw EnrollmentError.invalidReply }
  return der
}
