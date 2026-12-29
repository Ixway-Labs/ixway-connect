import Foundation
import Security

/// Renewable personal credentials only. Allocate a fresh local UUID for each
/// origin, project and user binding. Call from a background queue.
public protocol AccessSecretStore: Sendable {
  func read(_ id: UUID) throws -> Data?
  func write(_ secret: Data, for id: UUID) throws
  func remove(_ id: UUID) throws
}

/// A service-only Data Protection Keychain group. No default keychain,
/// synchronized copy or file fallback is used when the keychain is unavailable.
public struct KeychainAccessStore: AccessSecretStore {
  private let group: String
  private let items: any KeychainItems
  private let maxSize = 16_384

  public init() throws {
    self.init(group: try ServiceIdentity.keychainGroup(), items: SystemItems())
  }

  init(group: String, items: any KeychainItems) {
    self.group = group
    self.items = items
  }

  private func query(_ id: UUID) -> [String: Any] {
    [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: "ai.ixway.connect.access",
      kSecAttrAccount as String: id.uuidString,
      kSecAttrAccessGroup as String: group,
      kSecUseDataProtectionKeychain as String: true,
      kSecAttrSynchronizable as String: false,
    ]
  }

  public func read(_ id: UUID) throws -> Data? {
    var lookup = query(id)
    lookup[kSecReturnData as String] = true
    lookup[kSecMatchLimit as String] = kSecMatchLimitOne
    let (status, data) = items.read(lookup)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess else { throw ServiceError.keychain(status) }
    guard let data, (1...maxSize).contains(data.count) else { throw ServiceError.invalidSecret }
    return data
  }

  public func write(_ secret: Data, for id: UUID) throws {
    guard (1...maxSize).contains(secret.count) else { throw ServiceError.invalidSecret }
    let lookup = query(id)
    let fields = [
      kSecValueData as String: secret as Any,
      kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as Any,
    ]
    // Keep the existing credential intact until replacement succeeds.
    var status = items.update(lookup, fields)
    if status == errSecItemNotFound {
      status = items.add(lookup.merging(fields) { _, value in value })
    }
    guard status == errSecSuccess else { throw ServiceError.keychain(status) }
  }

  public func remove(_ id: UUID) throws {
    let status = items.delete(query(id))
    guard status == errSecSuccess || status == errSecItemNotFound else {
      throw ServiceError.keychain(status)
    }
  }
}

protocol KeychainItems: Sendable {
  func read(_ query: [String: Any]) -> (OSStatus, Data?)
  func add(_ fields: [String: Any]) -> OSStatus
  func update(_ query: [String: Any], _ fields: [String: Any]) -> OSStatus
  func delete(_ query: [String: Any]) -> OSStatus
}

private struct SystemItems: KeychainItems {
  func read(_ query: [String: Any]) -> (OSStatus, Data?) {
    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    return (status, result as? Data)
  }

  func add(_ fields: [String: Any]) -> OSStatus {
    SecItemAdd(fields as CFDictionary, nil)
  }

  func update(_ query: [String: Any], _ fields: [String: Any]) -> OSStatus {
    SecItemUpdate(query as CFDictionary, fields as CFDictionary)
  }

  func delete(_ query: [String: Any]) -> OSStatus {
    SecItemDelete(query as CFDictionary)
  }
}
