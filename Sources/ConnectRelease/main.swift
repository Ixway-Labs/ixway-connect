import ConnectUpdates
import ConnectWire
import CryptoKit
import Foundation

/// Offline release-owner utility. Reads public keys only. The signing
/// systems sign the exact message files outside this program.
struct Roots: Decodable {
  let origin: String
  let team: String
  let signingKey: Data
  let rollbackKey: Data
  let servingOrigins: Set<String>
  let otherKeys: Set<Data>
}

func load(_ file: URL, _ limit: Int = 4096) throws -> Data {
  let input = try FileHandle(forReadingFrom: file)
  defer { try? input.close() }
  guard let data = try input.read(upToCount: limit + 1), data.count <= limit else {
    throw UpdateError.invalidManifest
  }
  return data
}

func run(_ args: [String]) throws {
  guard args.count == 5, ["prepare", "verify"].contains(args[0]) else {
    FileHandle.standardError.write(
      Data(
        """
        Usage:
          ixway-connect-release prepare trust.json metadata.json Installer.pkg NEW_DIRECTORY
          ixway-connect-release verify trust.json release.json Installer.pkg SIGNATURE_DIRECTORY

        """.utf8))
    exit(64)
  }
  let preparing = args[0] == "prepare"
  let trustBytes = try load(URL(fileURLWithPath: args[1]))
  let keys = try CheckedJSON.object(trustBytes)
  guard
    Set(keys.keys) == [
      "origin", "team", "signingKey", "rollbackKey", "servingOrigins", "otherKeys",
    ]
  else { throw UpdateError.trust }
  let roots = try JSONDecoder().decode(Roots.self, from: trustBytes)
  let trust = try ReleaseTrust(
    origin: roots.origin, team: roots.team, signingKey: roots.signingKey,
    rollbackKey: roots.rollbackKey, servingOrigins: roots.servingOrigins, otherKeys: roots.otherKeys
  )
  let metadata = try load(URL(fileURLWithPath: args[2]))
  let package = URL(fileURLWithPath: args[3])
  let output = URL(fileURLWithPath: args[4], isDirectory: true)

  let now = Int64(Date().timeIntervalSince1970)
  if preparing {
    let raw = try trust.signingInput(metadata: metadata, package: package, now: now)
    let release = try JSONDecoder().decode(Release.self, from: raw)
    guard mkdir(output.path, 0o700) == 0 else { throw UpdateError.storage }
    try raw.write(to: output.appendingPathComponent("release.json"), options: .withoutOverwriting)
    try Release.message(raw).write(
      to: output.appendingPathComponent("release.message"), options: .withoutOverwriting)
    if !release.rollbackFrom.isEmpty {
      try Release.rollbackMessage(raw).write(
        to: output.appendingPathComponent("rollback.message"), options: .withoutOverwriting)
    }
    print("Messages prepared for independent approval. No signature was produced.")
  } else {
    let required = try JSONDecoder().decode(Release.self, from: metadata)
    let signature = try load(output.appendingPathComponent("release.sig"), 64)
    let downgrade = output.appendingPathComponent("rollback.sig")
    let rollback =
      try required.rollbackFrom.isEmpty && !FileManager.default.fileExists(atPath: downgrade.path)
      ? nil : load(downgrade, 64)
    let ready = try trust.verify(metadata, signature: signature, rollback: rollback, now: now)
    try ready.verifyInstaller(at: package, now: now)
    print(
      "Verified \(ready.release.component.rawValue) \(ready.release.version) \(ready.release.sha256). Local compatibility and canary approval are still required."
    )
  }
}

do {
  umask(0o077)
  try run(Array(CommandLine.arguments.dropFirst()))
} catch {
  FileHandle.standardError.write(
    Data(
      "Release inputs were refused. Check trust, source, format, deadlines and package evidence.\n"
        .utf8))
  exit(65)
}
