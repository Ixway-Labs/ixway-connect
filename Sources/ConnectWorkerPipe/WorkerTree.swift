import CryptoKit
import Darwin
import Foundation
import Security

package enum WorkerPipeError: Error, Equatable, Sendable {
  case untrusted, unavailable, invalidRequest, overloaded, closed
  case cancelled, timedOut, invalidResponse, disconnected
}

/// These constants come from independently reviewed software distribution.
/// The signing team, payload pin and version are compiled into the device
/// application. No operation on the worker pipe can supply or change them.
struct WorkerRelease {
  let version: String
  let sha256: String
  let team: String

  init(version: StaticString, treeSHA256: StaticString, teamID: StaticString) throws {
    let version = String(describing: version)
    let sha = String(describing: treeSHA256)
    let team = String(describing: teamID)
    let parts = version.split(separator: ".", omittingEmptySubsequences: false)
    let numbers = parts.compactMap { UInt32($0) }
    guard parts.count == 3, numbers.count == 3, numbers.contains(where: { $0 > 0 }),
      numbers.allSatisfy({ $0 <= 999_999 }),
      numbers.map(String.init).joined(separator: ".") == version,
      team.utf8.count == 10,
      team.utf8.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) }),
      sha.utf8.count == 64,
      sha.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) })
    else { throw WorkerPipeError.untrusted }
    self.version = version
    self.team = team
    self.sha256 = sha
  }

  private func verifyApp() throws {
    let identifier = "ai.ixway.connect.device"
    let rule =
      "anchor apple generic and identifier \"\(identifier)\" "
      + "and certificate leaf[subject.OU] = \"\(team)\" "
      + "and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
    var current: SecCode?
    var requirement: SecRequirement?
    guard getuid() != 0, getuid() == geteuid(), getgid() == getegid(),
      SecCodeCopySelf([], &current) == errSecSuccess, let current,
      SecRequirementCreateWithString(rule as CFString, [], &requirement) == errSecSuccess,
      let requirement, SecCodeCheckValidity(current, [], requirement) == errSecSuccess,
      let task = SecTaskCreateFromSelf(nil),
      SecTaskCopyValueForEntitlement(task, "com.apple.developer.team-identifier" as CFString, nil)
        as? String == team,
      SecTaskCopyValueForEntitlement(task, "keychain-access-groups" as CFString, nil) as? [String]
        == [team + "." + identifier]
    else { throw WorkerPipeError.untrusted }
    for entitlement in [
      "com.apple.security.get-task-allow",
      "com.apple.security.cs.allow-dyld-environment-variables",
      "com.apple.security.cs.disable-library-validation",
    ] {
      if SecTaskCopyValueForEntitlement(task, entitlement as CFString, nil) as? Bool == true {
        throw WorkerPipeError.untrusted
      }
    }
  }

  func verifiedLauncher() throws -> String {
    try verifyApp()
    let parent = "/Library/Application Support/Ixway Connect/Workers"
    let path = parent + "/" + version
    var tree = WorkerTree(owner: 0, version: version)
    for directory in [
      "/", "/Library", "/Library/Application Support",
      "/Library/Application Support/Ixway Connect", parent,
    ] {
      try tree.checkAncestor(directory)
    }
    guard try tree.digest(path) == sha256 else { throw WorkerPipeError.untrusted }
    return path + "/bin/ixway-worker"
  }
}

/// Stream the complete payload from stable file descriptors. Cover each name,
/// type, mode, length and file digest, including empty directories, BEAM files,
/// native libraries, helpers and boot configuration. Never follow links.
struct WorkerTree {
  let owner: uid_t
  let version: String
  private let deadline: ContinuousClock.Instant
  private var hash = SHA256()
  private var remainingEntries = 16_384
  private var remainingBytes: Int64 = 512 << 20
  private var required: Set<String>

  init(owner: uid_t, version: String) {
    self.owner = owner
    self.version = version
    deadline = .now + .seconds(30)
    required = [
      "bin/ixway-worker", "bin/ixway-connect-attachment", "releases/start_erl.data",
      "releases/" + version + "/start.boot", "releases/" + version + "/sys.config",
      "releases/" + version + "/vm.args",
    ]
  }

  func checkAncestor(_ path: String) throws {
    let fd = try directory(path)
    defer { close(fd) }
    let item = try attributes(fd)
    guard (item.st_mode & S_IFMT) == S_IFDIR, item.st_mode & 0o022 == 0
    else { throw WorkerPipeError.untrusted }
  }

  mutating func digest(_ path: String) throws -> String {
    let fd = try directory(path)
    defer { close(fd) }
    hash.update(data: Data("ixway.connect.worker-tree.v1\n".utf8))
    let root = try attributes(fd)
    try visit(fd, name: ".", depth: 0, volume: root.st_dev)
    guard required.isEmpty else { throw WorkerPipeError.untrusted }
    return hex(hash.finalize())
  }

  private func directory(_ path: String) throws -> Int32 {
    let fd = open(path, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW_ANY)
    guard fd >= 0 else { throw WorkerPipeError.untrusted }
    return fd
  }

  private func attributes(_ fd: Int32) throws -> stat {
    var item = stat()
    guard fstat(fd, &item) == 0, item.st_uid == owner else { throw WorkerPipeError.untrusted }
    // Mode bits alone do not exclude other writers. No extended ACL is
    // permitted anywhere on the selected installation path.
    if let acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED) {
      acl_free(UnsafeMutableRawPointer(acl))
      throw WorkerPipeError.untrusted
    }
    guard errno == ENOENT else { throw WorkerPipeError.untrusted }
    return item
  }

  private func hex(_ digest: SHA256.Digest) -> String {
    digest.map { String(format: "%02x", $0) }.joined()
  }

  private mutating func visit(_ fd: Int32, name: String, depth: Int, volume: dev_t) throws {
    let item = try attributes(fd)
    guard depth <= 32, name.utf8.count <= 1024, item.st_dev == volume,
      ContinuousClock.now < deadline
    else { throw WorkerPipeError.untrusted }
    switch item.st_mode & S_IFMT {
    case S_IFDIR:
      guard item.st_mode & 0o7777 == 0o755 else { throw WorkerPipeError.untrusted }
      hash.update(data: Data("D\t0755\t\(name)\n".utf8))
      for child in try children(fd) {
        let path = name == "." ? child : name + "/" + child
        var entry = stat()
        guard fstatat(fd, child, &entry, AT_SYMLINK_NOFOLLOW) == 0,
          entry.st_dev == volume, entry.st_uid == owner,
          [S_IFREG, S_IFDIR].contains(entry.st_mode & S_IFMT)
        else { throw WorkerPipeError.untrusted }
        let sub = openat(fd, child, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW)
        guard sub >= 0 else { throw WorkerPipeError.untrusted }
        defer { close(sub) }
        var opened = stat()
        guard fstat(sub, &opened) == 0, entry.st_ino == opened.st_ino else {
          throw WorkerPipeError.untrusted
        }
        try visit(sub, name: path, depth: depth + 1, volume: volume)
      }
    case S_IFREG:
      guard item.st_nlink == 1, [0o644, 0o755].contains(item.st_mode & 0o7777),
        (0...(128 << 20)).contains(item.st_size), item.st_size <= remainingBytes,
        !name.hasPrefix("bin/") || item.st_mode & 0o111 == 0o111
      else { throw WorkerPipeError.untrusted }
      remainingBytes -= item.st_size
      required.remove(name)
      let sum = try checksum(fd, size: item.st_size)
      let mode = item.st_mode & 0o111 == 0 ? "0644" : "0755"
      hash.update(data: Data("F\t\(mode)\t\(item.st_size)\t\(sum)\t\(name)\n".utf8))
    default:
      throw WorkerPipeError.untrusted
    }
    let after = try attributes(fd)
    guard after.st_size == item.st_size, after.st_mode == item.st_mode,
      after.st_ctimespec.tv_sec == item.st_ctimespec.tv_sec,
      after.st_ctimespec.tv_nsec == item.st_ctimespec.tv_nsec
    else { throw WorkerPipeError.untrusted }
  }

  private mutating func children(_ fd: Int32) throws -> [String] {
    let copy = fcntl(fd, F_DUPFD_CLOEXEC, 3)
    guard copy >= 0 else { throw WorkerPipeError.untrusted }
    guard let dir = fdopendir(copy) else {
      close(copy)
      throw WorkerPipeError.untrusted
    }
    defer { closedir(dir) }
    var names = [String]()
    while true {
      errno = 0
      guard let entry = readdir(dir) else {
        guard errno == 0 else { throw WorkerPipeError.untrusted }
        return names.sorted()
      }
      let n = Int(entry.pointee.d_namlen)
      let bytes = withUnsafeBytes(of: entry.pointee.d_name) { Array($0.prefix(n)) }
      guard (1...255).contains(n), bytes.count == n,
        bytes.allSatisfy({ (32...126).contains($0) && $0 != 47 })
      else { throw WorkerPipeError.untrusted }
      let name = String(decoding: bytes, as: UTF8.self)
      if name == "." || name == ".." { continue }
      guard remainingEntries > 0, ContinuousClock.now < deadline else {
        throw WorkerPipeError.untrusted
      }
      remainingEntries -= 1
      names.append(name)
    }
  }

  private func checksum(_ fd: Int32, size: Int64) throws -> String {
    var digest = SHA256()
    var total = 0
    var buffer = Data(count: 64 * 1024)
    while true {
      let count = buffer.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
      guard count >= 0, total + count <= size, ContinuousClock.now < deadline else {
        throw WorkerPipeError.untrusted
      }
      if count == 0 { break }
      total += count
      digest.update(data: buffer.prefix(count))
    }
    guard total == size else { throw WorkerPipeError.untrusted }
    return hex(digest.finalize())
  }
}
