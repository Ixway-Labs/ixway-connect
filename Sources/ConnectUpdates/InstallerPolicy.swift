import Darwin
import Foundation

/// No script, argument, executable name or signing identity is obtained
/// from a device assignment. Only macOS tools inspect the staged package.
enum InstallerPolicy {
  static func check(_ file: URL, release: Release) throws {
    _ = try run("/usr/sbin/pkgutil", ["--check-signature", file.path])
    let verdict = try run("/usr/sbin/spctl", ["--assess", "--type", "install", "-vv", file.path])
    guard accepts(verdict, team: release.team) else { throw UpdateError.trust }
    try inspect(file, release: release)
  }

  static func accepts(_ verdict: String, team: String) -> Bool {
    let lines = verdict.split(whereSeparator: \.isNewline)
    let origin = lines.filter { $0.hasPrefix("origin=") }
    return lines.filter { $0.hasPrefix("source=") } == ["source=Notarized Developer ID"]
      && origin.count == 1 && origin[0].hasPrefix("origin=Developer ID Installer: ")
      && origin[0].hasSuffix(" (" + team + ")")
  }

  static func inspect(_ file: URL, release: Release) throws {
    let fm = FileManager.default
    let temp = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
    guard mkdir(temp.path, 0o700) == 0 else { throw UpdateError.storage }
    defer { try? fm.removeItem(at: temp) }
    let expanded = temp.appendingPathComponent("manifest", isDirectory: true)
    _ = try run("/usr/sbin/pkgutil", ["--expand", file.path, expanded.path])
    let files = try fm.contentsOfDirectory(atPath: expanded.path)
    guard Set(files) == ["Bom", "PackageInfo", "Payload"],
      try files.allSatisfy({ name in
        let a = try expanded.appendingPathComponent(name).resourceValues(forKeys: [
          .isRegularFileKey, .isSymbolicLinkKey,
        ])
        return a.isRegularFile == true && a.isSymbolicLink == false
      })
    else { throw UpdateError.invalidManifest }
    let xml = try FileHandle(forReadingFrom: expanded.appendingPathComponent("PackageInfo"))
    defer { try? xml.close() }
    let bom = expanded.appendingPathComponent("Bom").path
    guard let metadata = try xml.read(upToCount: 65537), metadata.count <= 65536,
      try run("/usr/bin/lsbom", ["-s", "-l", bom]).isEmpty
    else { throw UpdateError.invalidManifest }
    let names = try run("/usr/bin/lsbom", ["-s", bom])
    try validate(metadata: metadata, bom: names, release: release)
  }

  static func validate(metadata: Data, bom: String, release: Release) throws {
    let version = release.version.description
    let base: String
    let name: String
    switch release.component {
    case .access:
      (base, name) = ("/Applications", "Ixway Connect.app")
    case .device:
      (base, name) = ("/Applications", "Ixway Connect Device.app")
    case .worker:
      (base, name) = ("/Library/Application Support/Ixway Connect/Workers", version)
    }
    let identifier = "ai.ixway.connect." + release.component.rawValue

    guard let text = String(data: metadata, encoding: .utf8), !text.contains("<!"),
      let document = try? XMLDocument(data: metadata, options: [.nodeLoadExternalEntitiesNever]),
      let info = document.rootElement(), info.name == "pkg-info",
      info.attribute(forName: "identifier")?.stringValue == identifier,
      info.attribute(forName: "install-location")?.stringValue == base,
      info.attribute(forName: "version")?.stringValue == version,
      info.attribute(forName: "postinstall-action")?.stringValue == "none",
      info.attribute(forName: "relocatable")?.stringValue == "false",
      info.elements(forName: "scripts").isEmpty,
      info.elements(forName: "relocate").allSatisfy({ $0.childCount == 0 })
    else { throw UpdateError.invalidManifest }
    let prefix = "./" + name
    let paths = bom.split(separator: "\n", omittingEmptySubsequences: true).map(String.init)
    let files = Set(paths)
    guard paths.count == files.count, files.contains(prefix),
      paths.allSatisfy({ entry in
        if entry == "." || entry == prefix || entry == "./._" + name { return true }
        let parts = entry.dropFirst(2).split(separator: "/", omittingEmptySubsequences: false)
        return entry.hasPrefix(prefix + "/") && !parts.contains(".") && !parts.contains("..")
          && !parts.contains("") && entry.utf8.allSatisfy { $0 >= 32 && $0 < 127 }
      })
    else { throw UpdateError.invalidManifest }
    let bundles = info.elements(forName: "bundle")
    switch release.component {
    case .access:
      let helper = prefix + "/Contents/Helpers/Ixway Connect Service.app"
      guard bundles.count == 2,
        files.contains(prefix + "/Contents/MacOS/ixway-connect"),
        files.contains(helper + "/Contents/MacOS/ixway-connect-service"),
        files.contains(prefix + "/Contents/Library/LaunchAgents/ai.ixway.connect.service.plist")
      else { throw UpdateError.invalidManifest }
      for (id, path) in [("ai.ixway.connect", prefix), ("ai.ixway.connect.service", helper)] {
        guard
          bundles.contains(where: { node in
            node.attribute(forName: "id")?.stringValue == id
              && node.attribute(forName: "path")?.stringValue == path
              && node.attribute(forName: "CFBundleVersion")?.stringValue == version
              && node.attribute(forName: "CFBundleShortVersionString")?.stringValue == version
          })
        else { throw UpdateError.invalidManifest }
      }
    case .device:
      try validateDevice(files, prefix: prefix)
      guard bundles.count == 1, let bundle = bundles.first,
        bundle.attribute(forName: "id")?.stringValue == identifier,
        bundle.attribute(forName: "path")?.stringValue == prefix,
        bundle.attribute(forName: "CFBundleVersion")?.stringValue == version,
        bundle.attribute(forName: "CFBundleShortVersionString")?.stringValue == version
      else { throw UpdateError.invalidManifest }
    case .worker:
      guard bundles.isEmpty, files.contains(prefix + "/bin/ixway-worker"),
        files.contains(prefix + "/bin/ixway-connect-attachment"),
        files.contains(prefix + "/releases/" + version + "/start.boot")
      else { throw UpdateError.invalidManifest }
    }
  }

  private static func validateDevice(_ files: Set<String>, prefix: String) throws {
    let contents = prefix + "/Contents"
    let expected: Set<String> = [
      ".", prefix, contents, contents + "/Info.plist", contents + "/MacOS",
      contents + "/MacOS/ixway-connect-device", contents + "/Resources",
      contents + "/Resources/VERSION", contents + "/Resources/LICENSE",
    ]
    let signature: Set<String> = [
      contents + "/_CodeSignature", contents + "/_CodeSignature/CodeResources",
      contents + "/embedded.provisionprofile",
    ]
    // pkgbuild can record an AppleDouble entry for each existing payload item.
    let payload = files.filter { file in
      !(file as NSString).lastPathComponent.hasPrefix("._")
    }
    guard payload == expected || payload == expected.union(signature),
      files.subtracting(payload).allSatisfy({ file in
        let name = (file as NSString).lastPathComponent
        let base = String(file.dropLast(name.count)) + String(name.dropFirst(2))
        return payload.contains(base)
      })
    else { throw UpdateError.invalidManifest }
  }

  private static func run(_ command: String, _ arguments: [String]) throws -> String {
    let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    let fd = Darwin.open(file.path, O_RDWR | O_EXCL | O_CREAT | O_CLOEXEC, 0o600)
    guard fd >= 0 else { throw UpdateError.storage }
    let output = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    defer { try? output.close() }
    guard unlink(file.path) == 0 else { throw UpdateError.storage }
    let process = Process()
    process.executableURL = URL(fileURLWithPath: command)
    process.arguments = arguments
    process.environment = ["PATH": "/usr/bin:/bin:/usr/sbin", "LANG": "C", "LC_ALL": "C"]
    process.standardInput = FileHandle.nullDevice
    process.standardOutput = output
    process.standardError = output
    try process.run()
    let cutoff = ContinuousClock.now.advanced(by: .seconds(45))
    let cap = 262144
    var info = stat()
    while process.isRunning && ContinuousClock.now < cutoff {
      if fstat(fd, &info) != 0 || info.st_size > cap { break }
      usleep(10_000)
    }
    if process.isRunning {
      process.terminate()
      throw UpdateError.trust
    }
    try output.seek(toOffset: 0)
    let bytes = try output.read(upToCount: cap + 1) ?? Data()
    guard process.terminationReason == .exit, process.terminationStatus == 0, bytes.count <= cap,
      let text = String(data: bytes, encoding: .utf8)
    else { throw UpdateError.trust }
    return text
  }
}
