import ConnectWire
import CryptoKit
import Foundation

private func packageIdentity(_ url: URL) throws -> (String, Int) {
  let facts = try url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
  guard url.isFileURL, !url.path.contains(where: { $0.isNewline }), url.pathExtension == "pkg",
    facts.isRegularFile == true, facts.isSymbolicLink == false,
    let size = facts.fileSize, (1...536_870_912).contains(size)
  else { throw UpdateError.storage }
  let file = try FileHandle(forReadingFrom: url)
  defer { try? file.close() }
  var count = 0
  var hash = SHA256()
  while let chunk = try file.read(upToCount: 65536), !chunk.isEmpty {
    count += chunk.count
    guard count <= size else { throw UpdateError.corrupt }
    hash.update(data: chunk)
  }
  guard count == size else { throw UpdateError.incomplete }
  return (hash.finalize().map { String(format: "%02x", $0) }.joined(), count)
}

extension ReleaseTrust {
  package func signingInput(metadata: Data, package: URL, now: Int64) throws -> Data {
    try makeInput(metadata: metadata, package: package, now: now, check: InstallerPolicy.check)
  }

  func makeInput(
    metadata: Data, package: URL, now: Int64,
    check: (URL, Release) throws -> Void
  ) throws -> Data {
    let (checksum, count) = try packageIdentity(package)
    var fields = try CheckedJSON.object(metadata)
    guard fields["sha256"] == nil, fields["bytes"] == nil else { throw UpdateError.invalidManifest }
    fields["sha256"] = checksum
    fields["bytes"] = count
    let raw = try JSONSerialization.data(
      withJSONObject: fields, options: [.sortedKeys, .withoutEscapingSlashes])
    let release = try checked(raw)
    guard now >= release.issued, now < release.expires,
      release.journal == 1,
      release.protocolMin >= 1, release.protocolMin <= release.protocolMax,
      release.protocolMax <= 65535,
      (release.protocolMin...release.protocolMax).contains(release.component == .worker ? 2 : 1),
      release.tetherWire == (release.component == .worker ? 6 : 0),
      release.rollbackFrom.isEmpty
        || (hex(release.rollbackFrom, 64) && release.rollbackFrom != checksum)
    else { throw UpdateError.invalidManifest }
    try check(package, release)
    guard try packageIdentity(package) == (checksum, count) else { throw UpdateError.stale }
    return raw
  }
}

extension VerifiedRelease {
  package func verifyInstaller(at url: URL, now: Int64) throws {
    try requireFresh(now)
    guard try packageIdentity(url) == (release.sha256, release.bytes) else {
      throw UpdateError.corrupt
    }
    try InstallerPolicy.check(url, release: release)
    guard try packageIdentity(url) == (release.sha256, release.bytes) else {
      throw UpdateError.stale
    }
  }
}
