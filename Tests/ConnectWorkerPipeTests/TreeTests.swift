import Darwin
import Foundation
import Testing

@testable import ConnectWorkerPipe

private func withPayload(_ run: (String) throws -> Void) throws {
  let fm = FileManager.default
  // URL.path can abbreviate /private/var to a path through a symlink.
  let temp = ProcessInfo.processInfo.environment["TMPDIR"] ?? fm.temporaryDirectory.path
  guard let canonical = realpath(temp, nil) else { throw WorkerPipeError.unavailable }
  defer { free(canonical) }
  let scratch = String(cString: canonical) + "/worker-test-" + UUID().uuidString
  guard mkdir(scratch, 0o700) == 0 else { throw WorkerPipeError.unavailable }
  defer { try? fm.removeItem(atPath: scratch) }
  let root = scratch + "/0.1.0"
  for name in [
    "", "/bin", "/releases", "/releases/0.1.0", "/lib", "/lib/example", "/lib/example/ebin",
  ] {
    let directory = root + name
    guard mkdir(directory, 0o700) == 0, chmod(directory, 0o755) == 0 else {
      throw WorkerPipeError.unavailable
    }
  }
  for name in [
    "bin/ixway-worker", "bin/ixway-connect-attachment", "releases/start_erl.data",
    "releases/0.1.0/start.boot", "releases/0.1.0/sys.config", "releases/0.1.0/vm.args",
    "lib/example/ebin/module.beam",
  ] {
    let path = root + "/" + name
    try Data("payload \(name)\n".utf8).write(to: URL(fileURLWithPath: path))
    guard chmod(path, name.hasPrefix("bin/") ? 0o755 : 0o644) == 0 else {
      throw WorkerPipeError.unavailable
    }
  }
  try run(root)
}

private func fingerprint(_ root: String, owner: uid_t = getuid()) throws -> String {
  var tree = WorkerTree(owner: owner, version: "0.1.0")
  return try tree.digest(root)
}

@Test func completeTreePinCoversConfigurationCodeAndAddedDirectories() throws {
  try withPayload { root in
    let baseline = try fingerprint(root)
    // Computed independently on the 14 synthetic entries above.
    #expect(baseline == "c412cc3f91f0450aada6ff238c6057975f9b1ab53092138da6e413c9878834bf")
    try Data("modified".utf8).write(to: URL(fileURLWithPath: root + "/releases/0.1.0/sys.config"))
    let changed = try fingerprint(root)
    #expect(changed != baseline)
    #expect(chmod(root + "/lib/example/ebin/module.beam", 0o755) == 0)
    let executable = try fingerprint(root)
    #expect(executable != changed)
    #expect(mkdir(root + "/empty", 0o700) == 0)
    #expect(chmod(root + "/empty", 0o755) == 0)
    #expect(try fingerprint(root) != executable)
  }
}

@Test func unavailableOwnershipAncestryAndUnsafePermissionsAreClosed() throws {
  try withPayload { root in
    let tree = WorkerTree(owner: getuid(), version: "0.1.0")
    try tree.checkAncestor(root)
    #expect(throws: WorkerPipeError.untrusted) { try fingerprint(root, owner: getuid() &+ 1) }
    #expect(chmod(root, 0o775) == 0)
    #expect(throws: WorkerPipeError.untrusted) { try tree.checkAncestor(root) }
    #expect(chmod(root, 0o755) == 0)
    #expect(chmod(root + "/lib/example/ebin/module.beam", 0o664) == 0)
    #expect(throws: WorkerPipeError.untrusted) { try fingerprint(root) }
  }
}

@Test func symlinksHardlinksSpecialFilesAndMissingHelperAreDenied() throws {
  try withPayload { root in
    let source = root + "/bin/ixway-worker"
    let alias = root + "/alias"
    #expect(symlink(source, alias) == 0)
    #expect(throws: WorkerPipeError.untrusted) { try fingerprint(root) }
    #expect(unlink(alias) == 0)
    #expect(link(source, alias) == 0)
    #expect(throws: WorkerPipeError.untrusted) { try fingerprint(root) }
    #expect(unlink(alias) == 0)
    #expect(mkfifo(alias, 0o600) == 0)
    #expect(throws: WorkerPipeError.untrusted) { try fingerprint(root) }
    #expect(unlink(alias) == 0)
    #expect(symlink(root, root + "-alternate") == 0)
    #expect(throws: WorkerPipeError.untrusted) { try fingerprint(root + "-alternate") }
    #expect(unlink(root + "/bin/ixway-connect-attachment") == 0)
    #expect(throws: WorkerPipeError.untrusted) { try fingerprint(root) }
  }
}

@Test func unsignedCallerAndUnreviewedOrAmbiguousPinsCannotLaunch() async {
  let pin: StaticString = "c412cc3f91f0450aada6ff238c6057975f9b1ab53092138da6e413c9878834bf"
  let versions: [StaticString] = [
    "", "0.1", "../0.1.0", "000.1.0", "0.1.0-beta", "0.0.0", "1.1000000.9",
  ]
  for value in versions {
    #expect(throws: WorkerPipeError.untrusted) {
      try WorkerRelease(version: value, treeSHA256: pin, teamID: "TEST123456")
    }
  }
  #expect(throws: WorkerPipeError.untrusted) {
    try WorkerRelease(version: "0.1.0", treeSHA256: "z", teamID: "TEST123456")
  }
  #expect(throws: WorkerPipeError.untrusted) {
    try WorkerRelease(version: "0.1.0", treeSHA256: pin, teamID: "unverified")
  }
  await #expect(throws: WorkerPipeError.untrusted) {
    try await WorkerPipe.launch(
      version: "0.1.0", treeSHA256: pin, teamID: "TEST123456", onInvalidation: { _ in })
  }
}
