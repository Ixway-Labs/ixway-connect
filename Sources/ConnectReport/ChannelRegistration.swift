import CryptoKit
import Foundation
import Security

/// A fresh, in-process worker key and its operator-provisioned Tether trust
/// root. The signing operation accepts only an enrollment nonce and digest.
/// Never supply the device signing key or derive the root from this response.
public struct ChannelRegistration: Sendable {
  public typealias Prove =
    @Sendable (_ challenge: String, _ requestSHA256: String) async throws -> Data
  public let point: Data
  private let root: Data
  private let prove: Prove

  public init(point: Data, root: Data, prove: @escaping Prove) throws {
    guard point.count == 65, point.first == 4,
      (try? P256.Signing.PublicKey(x963Representation: point)) != nil,
      !root.isEmpty, root.count <= 16_384,
      let cert = SecCertificateCreateWithData(nil, root as CFData),
      SecCertificateCopyData(cert) as Data == root
    else { throw EnrollmentError.untrustedPeer }
    self.point = point
    self.root = root
    self.prove = prove
  }

  func signature(token: String, digest: String, key: any DeviceSigner) async throws -> Data {
    let binding = key.binding
    guard point != key.point else { throw EnrollmentError.untrustedPeer }
    let message = [
      "ixway.channel-proof.v1", binding.installationID.wire, binding.deviceID.wire,
      key.point.digest, token, digest,
    ].joined(separator: "\n")
    let der = try await prove(token, digest)
    guard (8...72).contains(der.count),
      let signature = try? P256.Signing.ECDSASignature(derRepresentation: der),
      let publicKey = try? P256.Signing.PublicKey(x963Representation: point),
      publicKey.isValidSignature(signature, for: Data(message.utf8))
    else { throw EnrollmentError.untrustedPeer }
    return der
  }

  /// Only this local anchor can issue a channel leaf. Disable all network
  /// fetches, require a direct client chain, and compare the exact point.
  /// The worker additionally enforces client-only EKU and a one-day limit
  /// before it installs the leaf, and repeats the checks on connection.
  func check(_ value: Any?) throws -> Data {
    guard let encoded = value as? String, encoded.utf8.count <= 5462 else {
      throw EnrollmentError.invalidReply
    }
    var text = encoded.replacingOccurrences(of: "-", with: "+").replacingOccurrences(
      of: "_", with: "/")
    while !text.utf8.count.isMultiple(of: 4) { text += "=" }
    var result: SecTrust?
    guard let der = Data(base64Encoded: text), der.base64url == encoded, der.count <= 4096,
      let anchor = SecCertificateCreateWithData(nil, root as CFData),
      let leaf = SecCertificateCreateWithData(nil, der as CFData),
      SecCertificateCopyData(leaf) as Data == der, der != root,
      let publicKey = SecCertificateCopyKey(leaf),
      SecKeyCopyExternalRepresentation(publicKey, nil) as Data? == point,
      SecTrustCreateWithCertificates(leaf, SecPolicyCreateSSL(false, nil), &result)
        == errSecSuccess,
      let trust = result,
      SecTrustSetAnchorCertificates(trust, [anchor] as CFArray) == errSecSuccess,
      SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess,
      SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess,
      SecTrustEvaluateWithError(trust, nil),
      let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
      chain.count == 2,
      SecCertificateCopyData(chain[1]) as Data == root
    else { throw EnrollmentError.untrustedPeer }
    return der
  }
}
