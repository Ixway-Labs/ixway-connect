import ConnectWire
import CryptoKit
import Foundation
import Security

public enum EnrollmentError: Error, Equatable {
  case signingIdentity, missingKey, keyUnavailable, alreadyExists, untrustedPeer, invalidReply
  case denied, unavailable, expired, awaitingApproval, uncertain, noConsent, stale, invalidPolicy
}

/// A different key for each origin, installation and Mac enrollment.
public struct DeviceBinding: Sendable, Equatable {
  public let origin: String
  public let installationID: UUID
  public let deviceID: UUID

  public init(origin: String, installationID: UUID, deviceID: UUID = UUID()) throws {
    guard (try? Gateway(origin: origin)) != nil else { throw EnrollmentError.untrustedPeer }
    self.origin = origin
    self.installationID = installationID
    self.deviceID = deviceID
  }

  var tag: Data {
    Data(
      ("ai.ixway.connect.device.v1\n" + origin + "\n" + installationID.wire + "\n" + deviceID.wire)
        .utf8)
  }
}

protocol DeviceSigner: Sendable {
  var binding: DeviceBinding { get }
  var point: Data { get }
  func prove(_ message: Data) throws -> Data
}

/// Only the signed device agent can use this key. The transport and personal
/// proxy have no entitlement to it. No software or exportable fallback.
public final class DeviceKey: DeviceSigner, @unchecked Sendable {
  // The immutable Security handle never escapes. Serialize removal and use.
  private let lock = NSLock()
  private var removed = false
  public let binding: DeviceBinding
  let point: Data
  private let handle: SecKey

  public var fingerprint: String { point.digest }

  private init(key: SecKey, binding: DeviceBinding) throws {
    guard let publicKey = SecKeyCopyPublicKey(key),
      let point = SecKeyCopyExternalRepresentation(publicKey, nil) as Data?,
      point.count == 65, point.first == 4,
      SecKeyIsAlgorithmSupported(key, .sign, .ecdsaSignatureMessageX962SHA256)
    else { throw EnrollmentError.keyUnavailable }
    self.point = point
    self.binding = binding
    self.handle = key
  }

  private static let identifier = "ai.ixway.connect.device"
  private static func accessGroup() throws -> String {
    guard geteuid() != 0, let task = SecTaskCreateFromSelf(nil),
      SecTaskCopySigningIdentifier(task, nil) as? String == identifier,
      let team = SecTaskCopyValueForEntitlement(
        task, "com.apple.developer.team-identifier" as CFString, nil) as? String,
      team.utf8.count == 10,
      team.utf8.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) }),
      let groups = SecTaskCopyValueForEntitlement(task, "keychain-access-groups" as CFString, nil)
        as? [String],
      groups == [team + "." + identifier]
    else { throw EnrollmentError.signingIdentity }
    return groups[0]
  }

  private static func query(_ binding: DeviceBinding) throws -> [CFString: Any] {
    [
      kSecUseDataProtectionKeychain: true, kSecClass: kSecClassKey,
      kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClass: kSecAttrKeyClassPrivate,
      kSecAttrTokenID: kSecAttrTokenIDSecureEnclave, kSecAttrApplicationTag: binding.tag,
      kSecAttrAccessGroup: try accessGroup(),
    ]
  }

  /// Explicit replacement requires revoking the old enrollment and fresh approval.
  public static func create(_ binding: DeviceBinding) throws -> DeviceKey {
    let lookup = try query(binding)
    switch SecItemCopyMatching(lookup as CFDictionary, nil) {
    case errSecItemNotFound: break
    case errSecSuccess: throw EnrollmentError.alreadyExists
    default: throw EnrollmentError.keyUnavailable
    }
    // The idle agent may run with the screen locked after the first local unlock.
    guard
      let control = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, [.privateKeyUsage], nil)
    else { throw EnrollmentError.keyUnavailable }
    let attributes: [CFString: Any] = [
      kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits: 256,
      kSecAttrTokenID: kSecAttrTokenIDSecureEnclave, kSecUseDataProtectionKeychain: true,
      kSecPrivateKeyAttrs: [
        kSecAttrAccessGroup: try accessGroup(), kSecAttrIsPermanent: true,
        kSecAttrApplicationTag: binding.tag, kSecAttrAccessControl: control,
      ] as [CFString: Any],
    ]
    guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, nil) else {
      throw EnrollmentError.keyUnavailable
    }
    return try DeviceKey(key: key, binding: binding)
  }

  public static func load(_ binding: DeviceBinding, fingerprint: String) throws -> DeviceKey {
    var lookup = try query(binding)
    lookup[kSecReturnRef] = true
    lookup[kSecMatchLimit] = kSecMatchLimitAll
    var result: CFTypeRef?
    let status = SecItemCopyMatching(lookup as CFDictionary, &result)
    guard status != errSecItemNotFound else { throw EnrollmentError.missingKey }
    guard status == errSecSuccess, let keys = result as? [SecKey], keys.count == 1 else {
      throw EnrollmentError.keyUnavailable
    }
    let key = try DeviceKey(key: keys[0], binding: binding)
    guard key.fingerprint == fingerprint else { throw EnrollmentError.missingKey }
    return key
  }

  /// Delete local signing material only. Server withdrawal and any unresolved
  /// work are separate. The coordinator stops the device agent before removal.
  public func remove() throws {
    lock.lock()
    defer { lock.unlock() }
    guard !removed else { return }
    var lookup = try Self.query(binding)
    lookup[kSecValueRef] = handle
    guard SecItemDelete(lookup as CFDictionary) == errSecSuccess else {
      throw EnrollmentError.keyUnavailable
    }
    removed = true
  }

  func prove(_ message: Data) throws -> Data {
    lock.lock()
    defer { lock.unlock() }
    guard !removed else { throw EnrollmentError.missingKey }
    guard
      let signature = SecKeyCreateSignature(
        handle, .ecdsaSignatureMessageX962SHA256, message as CFData, nil) as Data?
    else { throw EnrollmentError.keyUnavailable }
    return signature
  }
}

extension UUID {
  var wire: String { uuidString.lowercased() }
}

extension Data {
  var digest: String { SHA256.hash(data: self).map { String(format: "%02x", $0) }.joined() }
  var base64url: String {
    base64EncodedString().replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
  }
}
