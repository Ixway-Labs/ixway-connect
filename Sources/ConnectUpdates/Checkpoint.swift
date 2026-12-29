import CryptoKit
import Foundation
import Security

/// Store only the update checkpoint. Account keys, device keys, the hold
/// journal, local consent and the revocation tombstone have other owners.
protocol Checkpoints: Sendable {
  func read(_ component: Component) throws -> Data?
  func replace(_ component: Component, expected: Data?, with bytes: Data) throws
}

/// Accessible only to the service's existing signing group. Keep this
/// outside the replaceable application and never synchronize it via iCloud.
struct KeychainCheckpoints: Checkpoints {
  private let group: String

  init(team: String) throws {
    let service = "ai.ixway.connect.service"
    let group = team + "." + service
    guard geteuid() != 0,
      let task = SecTaskCreateFromSelf(nil),
      SecTaskCopySigningIdentifier(task, nil) as? String == service,
      SecTaskCopyValueForEntitlement(task, "com.apple.developer.team-identifier" as CFString, nil)
        as? String == team,
      SecTaskCopyValueForEntitlement(task, "keychain-access-groups" as CFString, nil) as? [String]
        == [group]
    else { throw UpdateError.trust }
    self.group = group
  }

  private func query(_ component: Component) -> [String: Any] {
    [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrAccessGroup as String: group,
      kSecAttrService as String: "ai.ixway.connect.update.v1",
      kSecAttrAccount as String: component.rawValue,
      kSecAttrSynchronizable as String: false,
      kSecUseDataProtectionKeychain as String: true,
    ]
  }

  func read(_ component: Component) throws -> Data? {
    var q = query(component)
    q[kSecReturnData as String] = true
    q[kSecMatchLimit as String] = kSecMatchLimitOne
    var item: CFTypeRef?
    let status = SecItemCopyMatching(q as CFDictionary, &item)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess, let bytes = item as? Data, (1...4096).contains(bytes.count)
    else { throw UpdateError.storage }
    return bytes
  }

  func replace(_ component: Component, expected: Data?, with bytes: Data) throws {
    guard (1...4096).contains(bytes.count) else { throw UpdateError.storage }
    var q = query(component)
    let values: [String: Any] = [
      kSecValueData as String: bytes,
      kSecAttrGeneric as String: Data(SHA256.hash(data: bytes)),
    ]
    let result: OSStatus
    if let expected {
      q[kSecAttrGeneric as String] = Data(SHA256.hash(data: expected))
      result = SecItemUpdate(q as CFDictionary, values as CFDictionary)
    } else {
      q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
      result = SecItemAdd(q.merging(values) { _, v in v } as CFDictionary, nil)
    }
    guard result == errSecSuccess, try read(component) == bytes else { throw UpdateError.storage }
  }
}
