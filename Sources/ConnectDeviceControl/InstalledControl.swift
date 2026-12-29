import ConnectReport
import ConnectWire
import ConnectWorkerPipe
import Foundation

/// Version one commissions a device only. The service cannot return a
/// runtime, supply credentials, execute a command or change the site pins.
struct InstalledControl: Sendable {
  typealias Call = @Sendable (WorkerOperation, Data, Int) async throws -> Data
  let isOpen: @Sendable () -> Bool
  let invalidate: @Sendable () -> Void
  private let call: Call

  init(pipe: WorkerPipe) {
    isOpen = { pipe.isOpen }
    invalidate = { pipe.invalidate() }
    call = { operation, body, milliseconds in
      let answer = try await pipe.call(operation, body: body, timeoutMS: milliseconds)
      guard answer.ok else { throw EnrollmentError.denied }
      return answer.body
    }
  }

  init(
    isOpen: @escaping @Sendable () -> Bool, invalidate: @escaping @Sendable () -> Void,
    request: @escaping Call
  ) {
    self.isOpen = isOpen
    self.invalidate = invalidate
    self.call = request
  }

  private static func equals(_ value: Any?, _ expected: Bool) -> Bool {
    guard let n = value as? NSNumber, CFGetTypeID(n) == CFBooleanGetTypeID() else { return false }
    return n.boolValue == expected
  }

  private func ask(
    _ operation: WorkerOperation, _ payload: [String: Any] = [:],
    timeout: Int = 5_000
  ) async throws -> [String: Any] {
    guard isOpen(), !Task.isCancelled else { throw EnrollmentError.stale }
    let data = try JSONSerialization.data(
      withJSONObject: payload, options: [.sortedKeys, .withoutEscapingSlashes])
    let response = try await call(operation, data, timeout)
    guard isOpen(), !Task.isCancelled, response.count <= 8192,
      let object = try? CheckedJSON.object(response)
    else { throw EnrollmentError.invalidReply }
    return object
  }

  func greet() async throws {
    let reply = try await ask(.hello)
    guard reply.count == 3, Self.equals(reply["runtime"], false),
      Self.equals(reply["enrollment"], true),
      let version = reply["version"] as? NSNumber, CFGetTypeID(version) != CFBooleanGetTypeID(),
      ["i", "s", "q", "l"].contains(String(cString: version.objCType)), version == 1
    else { throw EnrollmentError.invalidReply }
  }

  func prepare(_ channel: InstalledChannel, binding: DeviceBinding, fingerprint: String)
    async throws -> Data
  {
    let reply = try await ask(
      .prepare,
      [
        "installation_id": binding.installationID.uuidString.lowercased(),
        "device_id": binding.deviceID.uuidString.lowercased(),
        "public_key_sha256": fingerprint, "root": InstalledBytes.encode(channel.root),
        "server": channel.server, "server_sha256": channel.serverSHA256,
        "ip": channel.address, "port": Int(channel.port),
      ])
    guard reply.count == 1, let point = reply["point"] as? String else {
      throw EnrollmentError.invalidReply
    }
    return try InstalledBytes.decode(point, count: 65...65)
  }

  func proof(_ challenge: String, digest: String) async throws -> Data {
    _ = try InstalledBytes.decode(challenge, count: 32...32)
    guard InstalledBytes.isDigest(digest) else { throw EnrollmentError.invalidReply }
    let reply = try await ask(.certification, ["challenge": challenge, "request_sha256": digest])
    guard reply.count == 1, let signature = reply["signature"] as? String else {
      throw EnrollmentError.invalidReply
    }
    return try InstalledBytes.decode(signature, count: 8...72)
  }

  func install(_ certificate: Data, digest: String) async throws {
    let reply = try await ask(.install, ["certificate": InstalledBytes.encode(certificate)])
    guard reply.count == 1, reply["channel_sha256"] as? String == digest else {
      throw EnrollmentError.invalidReply
    }
  }

  private func accepted(_ reply: [String: Any]) throws {
    guard reply.count == 2, Self.equals(reply["current"], true),
      Self.equals(reply["runtime"], false)
    else { throw EnrollmentError.denied }
  }

  func accept(_ session: DeviceSession) async throws {
    let receipt = try CheckedJSON.object(session.receipt)
    guard receipt.count == 6, session.current,
      try JSONSerialization.data(
        withJSONObject: receipt, options: [.sortedKeys, .withoutEscapingSlashes]) == session.receipt
    else { throw EnrollmentError.stale }
    try accepted(await ask(.session, ["receipt": receipt]))
  }

  func check() async throws {
    try accepted(await ask(.status, timeout: 2_000))
  }

  func pause(drain: Bool) async throws {
    guard try await ask(drain ? .drain : .pause, timeout: 2_000).isEmpty else {
      throw EnrollmentError.invalidReply
    }
  }
}
