import Foundation
import Security
import Testing

@testable import ConnectServiceCore

@Test func anonymousHealthCheckRequiresNoLoginItemOrCredentials() throws {
  let host = try ServiceHost.checkLocalChannel()
  host.stop()
}

@Test func simultaneousHealthChecksUseIndependentChannels() async throws {
  try await withThrowingTaskGroup(of: Void.self) { group in
    for _ in 0..<4 {
      group.addTask {
        try await withCheckedThrowingContinuation { (result: CheckedContinuation<Void, Error>) in
          DispatchQueue.global(qos: .userInitiated).async {
            result.resume(
              with: Result {
                let peer = try ServiceHost.checkLocalChannel()
                peer.stop()
              })
          }
        }
      }
    }
    try await group.waitForAll()
  }
}

@Test func aSignedControlPeerMustUseTheExactTeamAndAppIdentifier() throws {
  let team = "ABCD123456"
  for identifier in [ServiceIdentity.app, ServiceIdentity.service] {
    let requirement = try ServiceIdentity.requirement(for: identifier, team: team)
    var result: SecRequirement?
    #expect(SecRequirementCreateWithString(requirement as CFString, [], &result) == errSecSuccess)
    #expect(requirement.contains(identifier))
    #expect(requirement.contains(team))
  }
  for wrong in ["", "1234", team.lowercased(), "123456789!", "ABC\") or true"] {
    #expect(throws: ServiceError.untrustedIdentity) {
      try ServiceIdentity.requirement(for: ServiceIdentity.app, team: wrong)
    }
  }
  #expect(throws: ServiceError.untrustedIdentity) {
    try ServiceIdentity.requirement(for: "ai.ixway.connect.worker", team: team)
  }
}

@Test func anotherExecutableCannotClaimTheServiceKeychainGroup() {
  // The test host is never the signed helper. No SecItem calls are made.
  #expect(throws: ServiceError.untrustedIdentity) { try KeychainAccessStore() }
  #expect(throws: ServiceError.untrustedIdentity) { try ServiceClient.status() }
}

@Test func renewableCredentialsAreScopedAndReplacedWithoutDelete() throws {
  let items = MemoryItems()
  let store = KeychainAccessStore(group: "ABCD123456.ai.ixway.connect.service", items: items)
  let first = UUID()
  let second = UUID()
  #expect(try store.read(first) == nil)
  try store.write(Data([1]), for: first)
  try store.write(Data([2]), for: second)
  try store.write(Data([3]), for: first)
  #expect(try store.read(first) == Data([3]))
  #expect(try store.read(second) == Data([2]))
  try store.remove(first)
  try store.remove(first)
  #expect(try store.read(first) == nil)
  #expect(try store.read(second) == Data([2]))
}

@Test func credentialLimitsAndKeychainFailureNeverFallBackToDisk() throws {
  let items = MemoryItems(status: errSecInteractionNotAllowed)
  let store = KeychainAccessStore(group: "ABCD123456.ai.ixway.connect.service", items: items)
  let id = UUID()
  for invalid in [Data(), Data(repeating: 1, count: 16_385)] {
    #expect(throws: ServiceError.invalidSecret) { try store.write(invalid, for: id) }
  }
  let locked = ServiceError.keychain(errSecInteractionNotAllowed)
  #expect(throws: locked) { try store.read(id) }
  #expect(throws: locked) { try store.write(Data([1]), for: id) }
  #expect(throws: locked) { try store.remove(id) }
}

private final class MemoryItems: KeychainItems, @unchecked Sendable {
  private let lock = NSLock()
  private var values: [String: Data] = [:]
  private let status: OSStatus?

  init(status: OSStatus? = nil) { self.status = status }

  func read(_ query: [String: Any]) -> (OSStatus, Data?) {
    let key = check(query)
    #expect(query[kSecReturnData as String] as? Bool == true)
    #expect(query[kSecMatchLimit as String] as? String == kSecMatchLimitOne as String)
    let data = lock.withLock { values[key] }
    return (status ?? (data == nil ? errSecItemNotFound : errSecSuccess), data)
  }

  func add(_ fields: [String: Any]) -> OSStatus {
    let key = check(fields)
    let value = secret(fields)
    return lock.withLock {
      if let status { return status }
      guard values[key] == nil else { return errSecDuplicateItem }
      values[key] = value
      return errSecSuccess
    }
  }

  func update(_ query: [String: Any], _ fields: [String: Any]) -> OSStatus {
    let key = check(query)
    let value = secret(fields)
    return lock.withLock {
      if let status { return status }
      guard values[key] != nil else { return errSecItemNotFound }
      values[key] = value
      return errSecSuccess
    }
  }

  func delete(_ query: [String: Any]) -> OSStatus {
    let key = check(query)
    return lock.withLock {
      if let status { return status }
      return values.removeValue(forKey: key) == nil ? errSecItemNotFound : errSecSuccess
    }
  }

  private func check(_ query: [String: Any]) -> String {
    #expect(query[kSecClass as String] as? String == kSecClassGenericPassword as String)
    #expect(query[kSecAttrService as String] as? String == "ai.ixway.connect.access")
    #expect(
      query[kSecAttrAccessGroup as String] as? String == "ABCD123456.ai.ixway.connect.service")
    #expect(query[kSecUseDataProtectionKeychain as String] as? Bool == true)
    #expect(query[kSecAttrSynchronizable as String] as? Bool == false)
    let key = query[kSecAttrAccount as String] as? String ?? ""
    #expect(UUID(uuidString: key) != nil)
    return key
  }

  private func secret(_ fields: [String: Any]) -> Data? {
    #expect(
      fields[kSecAttrAccessible as String] as? String
        == kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String)
    return fields[kSecValueData as String] as? Data
  }
}

@Test func serviceRejectsUnknownProtocolOrHealthInsteadOfReportingReady() throws {
  for (version, state) in [(2, AccessState.ready.rawValue), (1, -1)] {
    let listener = NSXPCListener.anonymous()
    let peer = UnsupportedPeer(version: version, state: state)
    listener.delegate = peer
    listener.resume()
    defer { listener.invalidate() }
    _ = withExtendedLifetime(peer) {
      #expect(throws: ServiceError.incompatible) {
        try ServiceClient.read(NSXPCConnection(listenerEndpoint: listener.endpoint))
      }
    }
  }
}

private final class UnsupportedPeer: NSObject, NSXPCListenerDelegate, ServiceControl {
  private let version: Int
  private let state: Int

  init(version: Int, state: Int) {
    self.version = version
    self.state = state
  }

  func listener(
    _ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection
  ) -> Bool {
    connection.exportedInterface = NSXPCInterface(with: ServiceControl.self)
    connection.exportedObject = self
    connection.resume()
    return true
  }

  func perform(_ request: Data, withReply reply: @escaping @Sendable (Data) -> Void) {
    reply(Data())
  }

  func status(withReply reply: @escaping (Int, Int) -> Void) {
    reply(version, state)
  }
}
