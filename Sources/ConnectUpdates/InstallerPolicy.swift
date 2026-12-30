import Darwin
import Foundation

/// No script, argument, executable name or signing identity is obtained
/// from a device assignment. Only macOS tools inspect the staged package.
enum InstallerPolicy {
  static func check(_ file: URL, release: Release) throws {
    _ = try run("/usr/sbin/pkgutil", ["--check-signature", file.path])
    let verdict = try run("/usr/sbin/spctl", ["--assess", "--type", "install", "-vv", file.path])
    guard accepts(verdict, team: release.team) else { throw UpdateError.trust }
    try inspect(file, release: release, requireProfiles: true)
  }

  static func accepts(_ verdict: String, team: String) -> Bool {
    let lines = verdict.split(whereSeparator: \.isNewline)
    let origin = lines.filter { $0.hasPrefix("origin=") }
    return lines.filter { $0.hasPrefix("source=") } == ["source=Notarized Developer ID"]
      && origin.count == 1 && origin[0].hasPrefix("origin=Developer ID Installer: ")
      && origin[0].hasSuffix(" (" + team + ")")
  }

  static func inspect(_ file: URL, release: Release, requireProfiles: Bool = false) throws {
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
    try validate(metadata: metadata, bom: names, release: release, requireProfiles: requireProfiles)
  }

  static func validate(
    metadata: Data, bom: String, release: Release, requireProfiles: Bool = false
  ) throws {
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
    guard paths.count == files.count, files.contains("."), files.contains(prefix),
      paths.allSatisfy({ entry in
        if entry == "." || entry == prefix || entry == "./._" + name { return true }
        let parts = entry.dropFirst(2).split(separator: "/", omittingEmptySubsequences: false)
        return entry.hasPrefix(prefix + "/") && !parts.contains(".") && !parts.contains("..")
          && !parts.contains("") && entry.utf8.allSatisfy { $0 >= 32 && $0 < 127 }
      })
    else { throw UpdateError.invalidManifest }
    // pkgbuild can record one AppleDouble entry per existing payload item.
    var payload = files.filter { !(($0 as NSString).lastPathComponent.hasPrefix("._")) }
    guard
      files.subtracting(payload).allSatisfy({ file in
        let name = (file as NSString).lastPathComponent
        let base = String(file.dropLast(name.count)) + String(name.dropFirst(2))
        return payload.contains(base)
      })
    else { throw UpdateError.invalidManifest }
    if requireProfiles {
      // Match the signed inventory to the manifest. The name alone cannot prove provenance.
      let directory = release.component == .worker ? prefix : prefix + "/Contents/Resources"
      let marker = directory + "/Sources-\(release.connectCommit)-\(release.gatewayCommit).txt"
      guard hex(release.connectCommit, 40), hex(release.gatewayCommit, 40),
        payload.remove(marker) != nil
      else { throw UpdateError.invalidManifest }
    }
    let bundles = info.elements(forName: "bundle")
    switch release.component {
    case .access:
      let helper = prefix + "/Contents/Helpers/Ixway Connect Service.app"
      try validateApplication(
        payload, prefix: prefix, access: true, requireProfiles: requireProfiles)
      guard bundles.count == 2 else { throw UpdateError.invalidManifest }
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
      try validateApplication(
        payload, prefix: prefix, access: false, requireProfiles: requireProfiles)
      guard bundles.count == 1, let bundle = bundles.first,
        bundle.attribute(forName: "id")?.stringValue == identifier,
        bundle.attribute(forName: "path")?.stringValue == prefix,
        bundle.attribute(forName: "CFBundleVersion")?.stringValue == version,
        bundle.attribute(forName: "CFBundleShortVersionString")?.stringValue == version
      else { throw UpdateError.invalidManifest }
    case .worker:
      guard bundles.isEmpty else { throw UpdateError.invalidManifest }
      try validateWorker(payload, prefix: prefix, version: version)
    }
  }

  private static func validateApplication(
    _ files: Set<String>, prefix: String, access: Bool, requireProfiles: Bool
  ) throws {
    let contents = prefix + "/Contents"
    var expected: Set<String> = [
      ".", prefix, contents, contents + "/Info.plist", contents + "/MacOS",
      contents + "/MacOS/" + (access ? "ixway-connect" : "ixway-connect-device"),
      contents + "/Resources", contents + "/Resources/VERSION", contents + "/Resources/LICENSE",
    ]
    var bundles = [contents]
    if access {
      let helper = contents + "/Helpers/Ixway Connect Service.app"
      expected.formUnion([
        contents + "/Library", contents + "/Library/LaunchAgents",
        contents + "/Library/LaunchAgents/ai.ixway.connect.service.plist",
        contents + "/Helpers", helper, helper + "/Contents", helper + "/Contents/Info.plist",
        helper + "/Contents/MacOS", helper + "/Contents/MacOS/ixway-connect-service",
      ])
      bundles.append(helper + "/Contents")
    }
    // A rehearsal has no profiles. A signed application must carry the
    // complete set for every bundle, including the nested access service.
    if !requireProfiles && files == expected { return }
    for bundle in bundles {
      expected.formUnion([
        bundle + "/_CodeSignature", bundle + "/_CodeSignature/CodeResources",
        bundle + "/embedded.provisionprofile",
      ])
    }
    guard files == expected else { throw UpdateError.invalidManifest }
  }

  /// Mirror the layout of stage_worker. Package names cannot prove module
  /// contents or substitute for comparing the independently approved tree.
  private static func validateWorker(_ files: Set<String>, prefix: String, version: String) throws {
    let paths = Set(
      files.subtracting([".", prefix]).map { String($0.dropFirst(prefix.count + 1)) })
    let release = "releases/" + version
    var required: Set<String> = [
      "LICENSE", "Notices", "bin", "bin/ixway-worker", "bin/ixway-connect-attachment",
      "lib", "releases", "releases/start_erl.data", release, release + "/start.boot",
      release + "/sys.config", release + "/vm.args", release + "/consolidated",
    ]
    for notice in [
      "README.md", "Apache-2.0.txt", "PCRE2.LICENCE", "Ryu.LICENSE", "Tether.LICENSE",
      "Unicode-3.0.txt", "Zstandard.LICENSE", "public_key.NOTICE", "telemetry.NOTICE",
      "zlib.LICENSE",
    ] {
      required.insert("Notices/" + notice)
    }

    // Require one runtime and one version of each packaged application.
    func directory(_ stem: String) throws -> String {
      let matches = paths.filter {
        $0.hasPrefix(stem + "-") && !$0.dropFirst(stem.count + 1).contains("/")
      }
      guard matches.count == 1, let name = matches.first else { throw UpdateError.invalidManifest }
      let parts = name.dropFirst(stem.count + 1).split(
        separator: ".", omittingEmptySubsequences: false)
      guard parts.allSatisfy({ UInt32($0).map(String.init) == String($0) })
      else { throw UpdateError.invalidManifest }
      return name
    }
    let runtime = try directory("erts")
    required.formUnion([runtime, runtime + "/bin"])
    for binary in ["beam.smp", "erlexec", "erl_child_setup", "inet_gethost"] {
      required.insert(runtime + "/bin/" + binary)
    }

    var modules: Set<String> = [release + "/consolidated"]
    var upgrades: Set<String> = []
    for app in [
      "asn1", "compiler", "crypto", "elixir", "iex", "ixway_worker", "kernel", "logger",
      "public_key", "sasl", "ssl", "stdlib", "telemetry", "tether",
    ] {
      let library = try directory("lib/" + app)
      let ebin = library + "/ebin"
      required.formUnion([library, ebin, ebin + "/" + app + ".app"])
      modules.insert(ebin)
      upgrades.insert(ebin + "/" + app + ".appup")
      switch app {
      case "ixway_worker":
        guard library == "lib/ixway_worker-" + version else { throw UpdateError.invalidManifest }
        required.formUnion([
          ebin + "/Elixir.IxwayWorker.Application.beam", ebin + "/Elixir.IxwayWorker.Journal.beam",
        ])
      case "tether":
        required.insert(ebin + "/Elixir.Tether.beam")
      case "crypto", "asn1":
        let file = app == "crypto" ? "crypto.so" : "asn1rt_nif.so"
        required.formUnion([
          library + "/priv", library + "/priv/lib", library + "/priv/lib/" + file,
        ])
      default: break
      }
    }
    var populated: Set<String> = []
    for path in paths {
      if path.hasSuffix(".beam"), let split = path.lastIndex(of: "/") {
        let parent = String(path[..<split])
        guard modules.contains(parent) else { throw UpdateError.invalidManifest }
        populated.insert(parent)
      } else if !required.contains(path) && !upgrades.contains(path) {
        throw UpdateError.invalidManifest
      }
    }
    guard required.isSubset(of: paths), populated == modules else {
      throw UpdateError.invalidManifest
    }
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
