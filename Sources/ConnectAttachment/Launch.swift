import CryptoKit
import Darwin
import Foundation
import Security

/// An opt-in launcher for the single reviewed Apple Silicon runtime.
/// Child storage, model contents and the serving executable have different
/// permissions. No arbitrary executable, argument or environment passthrough.
struct Launch {
  let root: String
  let models: String
  let port: UInt16

  var binary: String { root + "/runtime/ollama" }
  var home: String { root + "/home" }
  var temporary: String { root + "/tmp" }

  static let executableSHA256 =
    "eb6748dab8cc8ce7500ab0be0b7004b0b57fe888d8733087650ab5c928d9efe5"

  // sandbox-exec is experimental. Missing policy support, process metadata
  // or an incompatible future runtime keeps this mode unavailable.
  static let profile = """
    (version 1)
    (allow default)
    (deny network*)
    (allow network-bind network-inbound (local ip "localhost:*"))
    (allow network-outbound (remote ip "localhost:*"))
    (deny file-write*)
    (allow file-write* (subpath (param "PRIVATE_HOME")) (subpath (param "PRIVATE_TMP"))
      (literal "/dev/null"))
    """

  var environment: [String: String] {
    [
      "PATH": "/usr/bin:/bin", "HOME": home, "TMPDIR": temporary, "LANG": "C",
      "OLLAMA_HOST": "127.0.0.1:\(port)", "OLLAMA_MODELS": models,
      "OLLAMA_NO_CLOUD": "1", "OLLAMA_NOPRUNE": "1", "OLLAMA_NO_UPDATES": "1",
      "OLLAMA_CONTEXT_LENGTH": "2048", "OLLAMA_KV_CACHE_TYPE": "f16",
      "OLLAMA_NUM_PARALLEL": "1", "OLLAMA_MAX_LOADED_MODELS": "1",
      "OLLAMA_MAX_QUEUE": "1", "OLLAMA_KEEP_ALIVE": "1m",
    ]
  }

  private func verified() -> Bool {
    let url = URL(fileURLWithPath: binary)
    guard let contents = try? Data(contentsOf: url, options: .mappedIfSafe),
      SHA256.hash(data: contents).map({ String(format: "%02x", $0) }).joined()
        == Self.executableSHA256
    else { return false }

    var code: SecStaticCode?
    var requirement: SecRequirement?
    let rule = "anchor apple generic and certificate leaf[subject.OU] = \"3MU9H2V9Y9\""
    guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code,
      SecRequirementCreateWithString(rule as CFString, [], &requirement) == errSecSuccess,
      let requirement
    else { return false }

    let flags: SecCSFlags = []
    return SecStaticCodeCheckValidity(code, flags, requirement) == errSecSuccess
  }

  func start() -> Process? {
    #if arch(arm64)
      guard port > 1024, root.hasPrefix("/"), models.hasPrefix("/"), verified() else {
        return nil
      }
      let p = Process()
      p.currentDirectoryURL = URL(fileURLWithPath: home, isDirectory: true)
      p.executableURL = URL(fileURLWithPath: "/usr/bin/sandbox-exec")
      p.arguments = [
        "-D", "PRIVATE_HOME=" + home, "-D", "PRIVATE_TMP=" + temporary,
        "-p", Self.profile, binary, "serve",
      ]
      p.environment = environment
      p.standardInput = FileHandle.nullDevice
      p.standardOutput = FileHandle.nullDevice
      p.standardError = FileHandle.nullDevice
      do {
        try p.run()
        return p
      } catch {
        return nil
      }
    #else
      return nil
    #endif
  }
}

struct OwnedProcess {
  let spec: Launch
  let child: Process
  let boot: Boot
  let inventory: Inventory

  // The control pipe must remain open and quiet until READY. Owner loss
  // during hardware discovery must end startup promptly.
  static func waitingOnOwner(_ fd: Int32) -> Bool {
    guard fd >= 0 else { return false }
    var watched = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
    return Darwin.poll(&watched, 1, 0) == 0
  }

  static func start(_ spec: Launch) -> Self? {
    guard let inventory = Inventory(root: spec.root), let child = spec.start() else { return nil }
    // The server runs GPU discovery after listen and before serving HTTP.
    // Budget for its first 30-second pass without extending any turn.
    let cutoff = ContinuousClock.now + .seconds(36)
    while child.isRunning && waitingOnOwner(STDIN_FILENO) && ContinuousClock.now < cutoff {
      if let boot = Boot.observe(child.processIdentifier, parent: getpid(), executable: spec.binary)
      {
        let process = Self(spec: spec, child: child, boot: boot, inventory: inventory)
        if process.current(remote: nil) {
          if ready(
            port: spec.port, until: cutoff,
            live: { child.isRunning && waitingOnOwner(STDIN_FILENO) },
            accepted: { process.current(remote: $0) })
          {
            return process
          }
          break
        }
      }
      usleep(20_000)
    }
    if child.isRunning { child.terminate() }
    return nil
  }

  // Binding a listening socket can precede the runtime's accept loop by
  // several seconds. Require this process to accept a byte-free connection
  // within the startup deadline. Real requests still verify their own tuple.
  static func ready(
    port: UInt16, until cutoff: ContinuousClock.Instant, live: () -> Bool = { true },
    accepted: (UInt16) -> Bool
  ) -> Bool {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { return false }
    defer { close(fd) }
    guard fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else { return false }
    var address = sockaddr_in()
    address.sin_family = sa_family_t(AF_INET)
    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    address.sin_addr.s_addr = UInt32(INADDR_LOOPBACK).bigEndian
    address.sin_port = port.bigEndian
    var length = socklen_t(MemoryLayout<sockaddr_in>.size)
    let started = withUnsafeMutablePointer(to: &address) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        let status = Darwin.connect(fd, $0, length)
        guard status == 0 || errno == EINPROGRESS else { return false }
        return getsockname(fd, $0, &length) == 0
      }
    }
    guard started, length == MemoryLayout<sockaddr_in>.size, address.sin_family == AF_INET,
      address.sin_addr.s_addr == UInt32(INADDR_LOOPBACK).bigEndian, address.sin_port != 0
    else { return false }
    let peer = UInt16(bigEndian: address.sin_port)
    while live() && ContinuousClock.now < cutoff {
      if accepted(peer) { return true }
      usleep(20_000)
    }
    return false
  }

  func current(remote: UInt16?) -> Bool {
    guard child.isRunning, inventory == Inventory(root: spec.root),
      Boot.observe(boot.pid, parent: getpid(), executable: spec.binary) == boot,
      RuntimeSockets.owns(pid: boot.pid, port: spec.port, remote: remote)
    else { return false }
    return child.isRunning
  }

  func connected(_ remote: UInt16) -> Bool {
    // The kernel can complete the TCP connect before the child calls accept.
    let deadline = ContinuousClock.now + .milliseconds(200)
    repeat {
      if current(remote: remote) { return true }
      usleep(2_000)
    } while child.isRunning && ContinuousClock.now < deadline
    return false
  }

  func stop() -> Bool {
    if !child.isRunning { return true }
    guard Boot.observe(boot.pid, parent: getpid(), executable: spec.binary) == boot else {
      return false
    }
    child.terminate()
    let cutoff = ContinuousClock.now + .seconds(3)
    while child.isRunning && ContinuousClock.now < cutoff { usleep(20_000) }
    return !child.isRunning
  }
}
