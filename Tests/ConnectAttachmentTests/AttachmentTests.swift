import Darwin
import Foundation
import Testing

@testable import ConnectAttachment

private struct TestFailure: Error {}

private func loopback() -> sockaddr_in {
  var address = sockaddr_in()
  address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
  address.sin_family = sa_family_t(AF_INET)
  address.sin_addr.s_addr = UInt32(INADDR_LOOPBACK).bigEndian
  return address
}

private func address<T>(
  _ value: inout sockaddr_in, _ operation: (UnsafeMutablePointer<sockaddr>, socklen_t) -> T
) -> T {
  withUnsafeMutablePointer(to: &value) { pointer in
    pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
      operation($0, socklen_t(MemoryLayout<sockaddr_in>.size))
    }
  }
}

private func local(_ fd: Int32) throws -> sockaddr_in {
  var value = sockaddr_in()
  let status = address(&value) { raw, count in
    var size = count
    return getsockname(fd, raw, &size)
  }
  guard status == 0 else { throw TestFailure() }
  return value
}

@Suite(.serialized)
struct AttachmentTests {
  @Test func startupRequiresALiveOwner() throws {
    let pipe = Pipe()
    let fd = pipe.fileHandleForReading.fileDescriptor
    #expect(OwnedProcess.waitingOnOwner(fd))
    try pipe.fileHandleForWriting.close()
    #expect(!OwnedProcess.waitingOnOwner(fd))
    #expect(!OwnedProcess.waitingOnOwner(-1))
  }

  @Test func listenerAloneIsNotReadyAndReadinessSendsNoBytes() throws {
    let listener = socket(AF_INET, SOCK_STREAM, 0)
    defer { close(listener) }
    var destination = loopback()
    let bound = address(&destination) { Darwin.bind(listener, $0, $1) }
    guard bound == 0, listen(listener, 2) == 0 else { throw TestFailure() }
    let port = UInt16(bigEndian: try local(listener).sin_port)
    var server: Int32 = -1
    defer { if server >= 0 { close(server) } }
    var checks = 0
    let ready = OwnedProcess.ready(port: port, until: .now + .seconds(2)) { peer in
      checks += 1
      if checks == 1 {
        #expect(!RuntimeSockets.owns(pid: getpid(), port: port, remote: peer))
        return false
      }
      if server < 0 { server = accept(listener, nil, nil) }
      return RuntimeSockets.owns(pid: getpid(), port: port, remote: peer)
    }
    #expect(ready)
    #expect(checks >= 2)
    var byte: UInt8 = 0
    #expect(recv(server, &byte, 1, 0) == 0)
    #expect(!OwnedProcess.ready(port: port, until: .now + .milliseconds(50)) { _ in false })
  }

  @Test func verifiesTheExactChildAndAcceptedLoopbackConnection() throws {
    let listener = socket(AF_INET, SOCK_STREAM, 0)
    let caller = socket(AF_INET, SOCK_STREAM, 0)
    defer {
      close(listener)
      close(caller)
    }
    var bindAddress = loopback()
    let bound = address(&bindAddress) { Darwin.bind(listener, $0, $1) }
    guard bound == 0, listen(listener, 1) == 0 else { throw TestFailure() }
    var destination = try local(listener)
    let port = UInt16(bigEndian: destination.sin_port)
    #expect(RuntimeSockets.owns(pid: getpid(), port: port, remote: nil))
    #expect(!RuntimeSockets.owns(pid: getpid(), port: port &+ 1, remote: nil))
    guard address(&destination, { Darwin.connect(caller, $0, $1) }) == 0 else {
      throw TestFailure()
    }
    let remote = UInt16(bigEndian: try local(caller).sin_port)
    #expect(!RuntimeSockets.owns(pid: getpid(), port: port, remote: remote))
    let accepted = accept(listener, nil, nil)
    guard accepted >= 0 else { throw TestFailure() }
    #expect(RuntimeSockets.owns(pid: getpid(), port: port, remote: remote))
    #expect(!RuntimeSockets.owns(pid: getpid(), port: port, remote: remote &+ 1))
    #expect(!RuntimeSockets.owns(pid: getppid(), port: port, remote: remote))
    close(accepted)
    #expect(!RuntimeSockets.owns(pid: getpid(), port: port, remote: remote))
  }

  @Test func bootMustMatchParentAndExecutable() throws {
    let exe = try #require(Bundle.main.executableURL?.resolvingSymlinksInPath().path)
    let initial = try #require(Boot.observe(getpid(), parent: getppid(), executable: exe))
    #expect(Boot.observe(getpid(), parent: getppid(), executable: exe) == initial)
    #expect(Boot.observe(getpid(), parent: getpid(), executable: exe) == nil)
    #expect(Boot.observe(getpid(), parent: getppid(), executable: exe + ".other") == nil)
  }

  @Test func inventoryTracksSameLengthEditsAndRejectsUnreviewedLinks() throws {
    let fm = FileManager.default
    let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try fm.createDirectory(
      at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? fm.removeItem(at: root) }
    let marker = root.appendingPathComponent(".ixway-owned-v1")
    try Data("test".utf8).write(to: marker)
    for name in ["runtime", "models"] {
      try fm.createDirectory(
        at: root.appendingPathComponent(name), withIntermediateDirectories: false,
        attributes: [.posixPermissions: 0o700])
    }
    let file = root.appendingPathComponent("models/content")
    try Data("first".utf8).write(to: file)
    let before = try #require(Inventory(root: root.path))
    #expect(Inventory(root: root.path) == before)
    try Data("other".utf8).write(to: file, options: .atomic)
    #expect(Inventory(root: root.path) != before)
    let alias = root.appendingPathComponent("runtime/lib.dylib")
    try fm.createSymbolicLink(atPath: alias.path, withDestinationPath: "../other.dylib")
    #expect(Inventory(root: root.path) == nil)
  }

  @Test func replyingToALostManagerDoesNotTrap() {
    #expect(!Control.emit("OK", to: -1))
  }

  @Test func onlyThePinnedOfflineConfigurationIsConstructed() {
    let launch = Launch(root: "/missing", models: "/missing/models", port: 42000)
    #expect(launch.start() == nil)
    #expect(launch.environment["OLLAMA_HOST"] == "127.0.0.1:42000")
    #expect(launch.environment["OLLAMA_MODELS"] == "/missing/models")
    #expect(launch.environment["OLLAMA_NO_CLOUD"] == "1")
    #expect(launch.environment["OLLAMA_MAX_LOADED_MODELS"] == "1")
    #expect(launch.environment["OLLAMA_NUM_PARALLEL"] == "1")
    #expect(launch.environment["OLLAMA_KV_CACHE_TYPE"] == "f16")
    #expect(launch.environment["OLLAMA_CONTEXT_LENGTH"] == "2048")
    #expect(launch.environment["OLLAMA_NOPRUNE"] == "1")
    #expect(launch.environment["HTTP_PROXY"] == nil)
    #expect(launch.environment["DYLD_INSERT_LIBRARIES"] == nil)
  }
}
