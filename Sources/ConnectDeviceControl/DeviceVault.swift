import ConnectReport
import Foundation
import Security

protocol IdentityVault: Sendable {
  func load() async throws -> Registration?
  func create(trust: DeviceTrust, budget: DeviceBudget) async throws -> Registration
  func save(_ next: Registration, replacing previous: Registration) async throws
  func enrollment(_ record: Registration, leaf: DeviceLeaf, trust: DeviceTrust) async throws
    -> Enrollment
  func remove(_ record: Registration) async throws
}

/// One stable binding in a device-only Data Protection Keychain item. A
/// revision-qualified write cannot overwrite a replacement record. The
/// Secure Enclave proof key is referenced by binding and fingerprint only.
actor DeviceVault: IdentityVault {
  private let identifier = "ai.ixway.connect.device"

  private func base() throws -> [CFString: Any] {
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
    return [
      kSecUseDataProtectionKeychain: true, kSecClass: kSecClassGenericPassword,
      kSecAttrService: identifier, kSecAttrAccount: "device-registration-v1",
      kSecAttrAccessGroup: groups[0], kSecAttrSynchronizable: false,
    ]
  }

  private func tag(_ row: Registration) -> Data { Data(row.revision.uuidString.utf8) }

  private func values(_ record: Registration) throws -> [CFString: Any] {
    let data = try PropertyListEncoder().encode(record)
    guard data.count <= 8192 else { throw EnrollmentError.keyUnavailable }
    return [kSecValueData: data, kSecAttrGeneric: tag(record)]
  }

  func load() throws -> Registration? {
    var request = try base()
    request[kSecReturnData] = true
    request[kSecReturnAttributes] = true
    request[kSecMatchLimit] = kSecMatchLimitOne
    var result: CFTypeRef?
    let status = SecItemCopyMatching(request as CFDictionary, &result)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess, let attrs = result as? [String: Any],
      let data = attrs[kSecValueData as String] as? Data, (1...8192).contains(data.count),
      let record = try? PropertyListDecoder().decode(Registration.self, from: data),
      attrs[kSecAttrGeneric as String] as? Data == tag(record),
      (try? record.binding) != nil, (try? record.budget.policy()) != nil,
      record.fingerprint.utf8.count == 64
    else { throw EnrollmentError.keyUnavailable }
    return record
  }

  func create(trust: DeviceTrust, budget: DeviceBudget) throws -> Registration {
    guard try load() == nil else { throw EnrollmentError.alreadyExists }
    _ = try budget.policy()
    let binding = try DeviceBinding(origin: trust.origin, installationID: trust.installationID)
    let key = try DeviceKey.create(binding)
    let row = Registration(
      origin: binding.origin, installationID: binding.installationID, deviceID: binding.deviceID,
      fingerprint: key.fingerprint, trustAnchorID: trust.anchorID, budget: budget)
    do {
      var query = try base().merging(values(row)) { _, next in next }
      query[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
      guard SecItemAdd(query as CFDictionary, nil) == errSecSuccess else {
        throw EnrollmentError.keyUnavailable
      }
      return row
    } catch {
      try? key.remove()
      throw error
    }
  }

  func save(_ next: Registration, replacing previous: Registration) throws {
    guard next.revision != previous.revision, try load() == previous else {
      throw EnrollmentError.stale
    }
    var query = try base()
    query[kSecAttrGeneric] = tag(previous)
    let fields = try values(next)
    guard SecItemUpdate(query as CFDictionary, fields as CFDictionary) == errSecSuccess else {
      throw EnrollmentError.keyUnavailable
    }
  }

  func enrollment(_ row: Registration, leaf: DeviceLeaf, trust: DeviceTrust) throws -> Enrollment {
    guard try load() == row, row.matches(trust) else { throw EnrollmentError.stale }
    let key = try DeviceKey.load(row.binding, fingerprint: row.fingerprint)
    if let registration = leaf.pending {
      return try Enrollment(
        key: key, channel: registration, policy: row.budget.policy(),
        trustAnchor: trust.anchor)
    }
    guard let certificate = SecCertificateCreateWithData(nil, leaf.certificate as CFData)
    else { throw EnrollmentError.stale }
    return try Enrollment(
      key: key, channelCertificate: certificate, policy: row.budget.policy(),
      trustAnchor: trust.anchor)
  }

  func remove(_ record: Registration) throws {
    guard try load() == record else { throw EnrollmentError.stale }
    var query = try base()
    query[kSecAttrGeneric] = tag(record)
    do {
      let key = try DeviceKey.load(record.binding, fingerprint: record.fingerprint)
      try key.remove()
    } catch EnrollmentError.missingKey {
      // An owner can retire a lost key after verifying remote revocation.
    }
    guard SecItemDelete(query as CFDictionary) == errSecSuccess else {
      throw EnrollmentError.keyUnavailable
    }
  }
}
