import ConnectWire
import CryptoKit
import Foundation

public enum UpdateError: Error, Sendable, Equatable {
  case trust, invalidManifest, expired, replay, incompatible, blocked, rollbackDenied
  case transport, corrupt, storage, incomplete, stale, notDrained, halted, incompatibleCustody
}

public enum Component: String, Codable, Sendable {
  case access, device, worker

  var negotiatedProtocol: Int { self == .worker ? 2 : 1 }
  var tetherWire: Int { self == .worker ? 6 : 0 }
}

/// Reject ambiguous numbers and prereleases during downgrade checks.
public struct BuildVersion: Comparable, Codable, Sendable, CustomStringConvertible {
  private let parts: [UInt32]
  public let description: String
  public init(_ value: String) throws {
    let components = value.split(separator: ".", omittingEmptySubsequences: false)
    let values = components.compactMap { UInt32($0) }
    guard components.count == 3, values.count == 3,
      values.map(String.init).joined(separator: ".") == value,
      values.allSatisfy({ $0 <= 999_999 }), values.contains(where: { $0 > 0 })
    else { throw UpdateError.invalidManifest }
    self.parts = values
    self.description = value
  }
  public init(from decoder: any Decoder) throws {
    try self.init(decoder.singleValueContainer().decode(String.self))
  }
  public func encode(to encoder: any Encoder) throws {
    var container = encoder.singleValueContainer()
    try container.encode(description)
  }
  public static func < (a: Self, b: Self) -> Bool { a.parts.lexicographicallyPrecedes(b.parts) }
}

/// One installer for one component. All fields are signed, including
/// the source pair, rollback rules and compatibility.
public struct Release: Codable, Sendable, Equatable {
  public let format: Int
  public let component: Component
  public let origin: String
  public let team: String
  public let sequence: UInt64
  public let issued: Int64
  public let expires: Int64
  public let version: BuildVersion
  public let minimum: BuildVersion
  public let rollbackFrom: String
  public let connectCommit: String
  public let gatewayCommit: String
  public let protocolMin: Int
  public let protocolMax: Int
  public let tetherWire: Int
  public let journal: Int
  public let sha256: String
  public let bytes: Int

  package func encoded() throws -> Data {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    return try encoder.encode(self)
  }

  public static func message(_ bytes: Data) -> Data {
    Data("ixway.connect.release.v1\n".utf8) + bytes
  }
  public static func rollbackMessage(_ bytes: Data) -> Data {
    Data("ixway.connect.downgrade.v1\n".utf8) + bytes
  }
}

func digest(_ bytes: Data) -> String {
  SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
}

func hex(_ value: String, _ count: Int) -> Bool {
  value.utf8.count == count
    && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
}

/// Provision this trust root as part of the signed distribution. Neither
/// the worker connection nor a gateway response can change these keys.
public struct ReleaseTrust: Sendable {
  let origin: String
  let team: String
  let authority: String
  private let signing: Curve25519.Signing.PublicKey
  private let recovery: Curve25519.Signing.PublicKey

  public init(
    origin: String, team: String, signingKey: Data, rollbackKey: Data, servingOrigins: Set<String>,
    otherKeys: Set<Data>
  ) throws {
    guard (try? Gateway(origin: origin)) != nil, URL(string: origin)?.port == nil,
      !servingOrigins.isEmpty, !servingOrigins.contains(origin),
      servingOrigins.allSatisfy({
        (try? Gateway(origin: $0)) != nil && URL(string: $0)?.host != URL(string: origin)?.host
      }),
      team.utf8.count == 10,
      team.utf8.allSatisfy({ (65...90).contains($0) || (48...57).contains($0) }),
      signingKey != rollbackKey, otherKeys.isDisjoint(with: [signingKey, rollbackKey]),
      let signing = try? Curve25519.Signing.PublicKey(rawRepresentation: signingKey),
      let recovery = try? Curve25519.Signing.PublicKey(rawRepresentation: rollbackKey)
    else { throw UpdateError.trust }
    self.authority = digest(signingKey + rollbackKey + Data((team + "\n" + origin).utf8))
    self.signing = signing
    self.recovery = recovery
    self.origin = origin
    self.team = team
  }

  func checked(_ raw: Data) throws -> Release {
    guard (1...4096).contains(raw.count) else { throw UpdateError.invalidManifest }
    guard (try? CheckedJSON.object(raw)) != nil,
      let release = try? JSONDecoder().decode(Release.self, from: raw),
      raw == (try? release.encoded()),
      release.format == 1, release.origin == origin, release.team == team,
      hex(release.sha256, 64), hex(release.gatewayCommit, 40), hex(release.connectCommit, 40),
      release.version >= release.minimum,
      (1...9_007_199_254_740_991).contains(release.sequence),
      (1...536_870_912).contains(release.bytes),
      release.issued > 0, release.issued < release.expires,
      release.expires - release.issued <= 604800
    else { throw UpdateError.invalidManifest }
    return release
  }

  public func verify(_ raw: Data, signature: Data, rollback: Data? = nil, now: Int64) throws
    -> VerifiedRelease
  {
    guard (1...4096).contains(raw.count),
      signature.count == 64, signing.isValidSignature(signature, for: Release.message(raw))
    else { throw UpdateError.trust }
    let release = try checked(raw)
    if !release.rollbackFrom.isEmpty {
      guard hex(release.rollbackFrom, 64), release.rollbackFrom != release.sha256,
        let rollback, rollback.count == 64,
        recovery.isValidSignature(rollback, for: Release.rollbackMessage(raw))
      else { throw UpdateError.rollbackDenied }
    } else if rollback != nil {
      throw UpdateError.invalidManifest
    }
    let verified = VerifiedRelease(release: release, authority: authority)
    try verified.requireFresh(now)
    return verified
  }
}

public struct VerifiedRelease: Sendable {
  public let release: Release
  let authority: String
  fileprivate init(release: Release, authority: String) {
    self.release = release
    self.authority = authority
  }
  public var url: URL {
    // Only constructed after validation of every path component.
    URL(
      string: release.origin + "/connect/" + release.component.rawValue + "/" + release.sha256
        + ".pkg")!
  }

  func requireFresh(_ now: Int64) throws {
    guard now >= release.issued, now < release.expires else { throw UpdateError.expired }
  }

  public func assess(current: Installed, now: Int64) throws -> Plan {
    try requireFresh(now)
    let r = release
    guard current.component == r.component, (1...65535).contains(r.protocolMin),
      (r.protocolMin...65535).contains(r.protocolMax),
      (r.protocolMin...r.protocolMax).contains(current.negotiatedProtocol),
      r.journal == current.journal, r.tetherWire == current.tetherWire
    else { throw UpdateError.incompatible }
    guard r.minimum >= current.floor, r.version >= current.floor else { throw UpdateError.blocked }
    guard r.sequence >= current.sequence else { throw UpdateError.replay }
    if r.version == current.version {
      guard r.sha256 == current.digest, r.sequence == current.sequence, r.minimum == current.floor
      else { throw UpdateError.replay }
      return .current
    }
    guard r.sequence > current.sequence, r.sha256 != current.digest else {
      throw UpdateError.replay
    }
    if r.version < current.version {
      guard r.rollbackFrom == current.digest else { throw UpdateError.rollbackDenied }
      return .rollback
    }
    guard r.rollbackFrom.isEmpty else { throw UpdateError.rollbackDenied }
    return .upgrade
  }
}

public enum Plan: Sendable { case current, upgrade, rollback }

/// Source these values from the local package receipt and protected high
/// water mark. Never rely on an unauthenticated remote report.
public struct Installed: Equatable, Sendable {
  public let component: Component
  public let version: BuildVersion
  public let digest: String
  public let sequence: UInt64
  public let floor: BuildVersion
  public let negotiatedProtocol: Int
  public let tetherWire: Int
  public let journal: Int

  public init(
    component: Component, version: BuildVersion, digest: String, sequence: UInt64,
    minimum: BuildVersion, negotiatedProtocol: Int, journal: Int
  ) throws {
    guard hex(digest, 64), minimum <= version, sequence <= 9_007_199_254_740_991,
      negotiatedProtocol == component.negotiatedProtocol,
      journal == 1
    else { throw UpdateError.incompatible }
    self.component = component
    self.version = version
    self.digest = digest
    self.sequence = sequence
    self.floor = minimum
    self.negotiatedProtocol = negotiatedProtocol
    self.tetherWire = component.tetherWire
    self.journal = journal
  }
}
