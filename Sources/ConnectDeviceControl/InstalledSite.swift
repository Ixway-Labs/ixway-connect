import ConnectReport
import Darwin
import Foundation
import Security

/// Public material compiled into an independently approved device release.
/// No values are taken from a form, browser, worker, file or environment.
package struct InstalledSite: Sendable {
  let channel: InstalledChannel
  let workerVersion: StaticString
  let workerTreeSHA256: StaticString
  let teamID: StaticString
  let runtime: (any RuntimeReview)?

  package init(
    origin: StaticString, installationID: StaticString,
    httpsRoot: StaticString, channelRoot: StaticString,
    server: StaticString, serverSHA256: StaticString, ip: StaticString, port: UInt16,
    workerVersion: StaticString, workerTreeSHA256: StaticString, teamID: StaticString,
    runtime: (any RuntimeReview)? = nil
  ) throws {
    let site = String(describing: installationID)
    let team = String(describing: teamID)
    let version = String(describing: workerVersion)
    let parts = version.split(separator: ".", omittingEmptySubsequences: false)
    let numbers = parts.compactMap { UInt32($0) }
    let tree = String(describing: workerTreeSHA256)
    guard let id = UUID(uuidString: site), id.uuidString.lowercased() == site,
      team.utf8.count == 10,
      team.utf8.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) }),
      parts.count == 3, numbers.count == 3, numbers.contains(where: { $0 > 0 }),
      numbers.allSatisfy({ $0 <= 999_999 }),
      numbers.map(String.init).joined(separator: ".") == version,
      InstalledBytes.isDigest(tree), tree != String(describing: serverSHA256)
    else { throw EnrollmentError.untrustedPeer }

    channel = try InstalledChannel(
      trust: DeviceTrust(
        origin: String(describing: origin), installationID: id,
        trustAnchor: InstalledBytes.decode(String(describing: httpsRoot), count: 1...16_384)),
      root: InstalledBytes.decode(String(describing: channelRoot), count: 1...16_384),
      server: String(describing: server), serverSHA256: String(describing: serverSHA256),
      ip: String(describing: ip), port: port)
    self.workerVersion = workerVersion
    self.workerTreeSHA256 = workerTreeSHA256
    self.teamID = teamID
    self.runtime = runtime
  }

  @MainActor package func controller() -> DeviceController {
    DeviceController(trust: channel.trust, link: InstalledDeviceLink(site: self))
  }
}

struct InstalledChannel: Sendable {
  let trust: DeviceTrust
  let root: Data
  let server: String
  let serverSHA256: String
  let address: [Int]
  let port: UInt16

  init(
    trust: DeviceTrust, root: Data, server: String, serverSHA256: String, ip: String, port: UInt16
  ) throws {
    guard let anchor = trust.anchor,
      let gatewayKey = Self.key(anchor), let channelKey = Self.key(root),
      gatewayKey != channelKey, InstalledBytes.isDigest(serverSHA256),
      serverSHA256 != sha256(root), serverSHA256 != sha256(anchor),
      let host = trust.browserURL.host, Self.dns(host) || Self.address(host)?.count == 4,
      Self.dns(server), server.utf8.count <= 128,
      let address = Self.address(ip), port > 0
    else { throw EnrollmentError.untrustedPeer }
    self.trust = trust
    self.root = root
    self.server = server
    self.serverSHA256 = serverSHA256
    self.address = address
    self.port = port
  }

  private static func key(_ bytes: Data) -> Data? {
    guard (1...16_384).contains(bytes.count),
      let certificate = SecCertificateCreateWithData(nil, bytes as CFData),
      SecCertificateCopyData(certificate) as Data == bytes,
      let key = SecCertificateCopyKey(certificate)
    else { return nil }
    return SecKeyCopyExternalRepresentation(key, nil) as Data?
  }

  private static func dns(_ name: String) -> Bool {
    let labels = name.split(separator: ".", omittingEmptySubsequences: false)
    guard (1...253).contains(name.utf8.count), let last = labels.last,
      last.utf8.contains(where: { (97...122).contains($0) }),
      !(last.hasPrefix("0x") && last.dropFirst(2).allSatisfy(\.isHexDigit))
    else { return false }
    return labels.allSatisfy { label in
      (1...63).contains(label.utf8.count) && label.first != "-" && label.last != "-"
        && label.utf8.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }
    }
  }

  static func address(_ text: String) -> [Int]? {
    guard (1...45).contains(text.utf8.count), !text.utf8.contains(0) else { return nil }
    let ipv6 = text.contains(":")
    let family = ipv6 ? AF_INET6 : AF_INET
    var raw = [UInt8](repeating: 0, count: ipv6 ? 16 : 4)
    var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
    guard inet_pton(family, text, &raw) == 1,
      inet_ntop(family, raw, &buffer, socklen_t(INET6_ADDRSTRLEN)) != nil,
      buffer.withUnsafeBufferPointer({ String(validatingCString: $0.baseAddress!) }) == text,
      raw.contains(where: { $0 != 0 })
    else { return nil }
    if ipv6 {
      guard raw.first != 255, !text.contains(".") else { return nil }
      return stride(from: 0, to: 16, by: 2).map { Int(raw[$0]) * 256 + Int(raw[$0 + 1]) }
    }
    guard (1..<224).contains(raw[0]) else { return nil }
    return raw.map(Int.init)
  }
}

enum InstalledBytes {
  static func isDigest(_ value: String) -> Bool {
    value.utf8.count == 64
      && value.utf8.allSatisfy {
        (48...57).contains($0) || (97...102).contains($0)
      }
  }

  static func encode(_ bytes: Data) -> String {
    bytes.base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }

  static func decode(_ string: String, count: ClosedRange<Int>) throws -> Data {
    guard string.utf8.count <= (count.upperBound * 4 + 2) / 3 else {
      throw EnrollmentError.invalidReply
    }
    var padded = string.replacingOccurrences(of: "-", with: "+").replacingOccurrences(
      of: "_", with: "/")
    while !padded.utf8.count.isMultiple(of: 4) { padded += "=" }
    guard let value = Data(base64Encoded: padded), count.contains(value.count),
      encode(value) == string
    else { throw EnrollmentError.invalidReply }
    return value
  }
}
