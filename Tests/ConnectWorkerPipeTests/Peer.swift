import ConnectWire
import Darwin
import Foundation
import Testing

@testable import ConnectWorkerPipe

final class Notices: @unchecked Sendable {
  private let lock = NSLock()
  private var notices = [WorkerPipeError]()
  func send(_ event: WorkerPipeError) { lock.withLock { notices.append(event) } }
  var received: [WorkerPipeError] { lock.withLock { notices } }
}

struct Observed: Sendable {
  let id: String
  let op: String
  let index: Int?
}

func eventually(_ test: () -> Bool) async throws {
  let deadline = ContinuousClock.now + .seconds(3)
  while !test() {
    guard ContinuousClock.now < deadline else { throw WorkerPipeError.timedOut }
    try await Task.sleep(for: .milliseconds(2))
  }
}

func packet(_ data: Data) -> Data {
  var length = UInt32(data.count).bigEndian
  return withUnsafeBytes(of: &length) { Data($0) } + data
}

/// Synthetic peer. Same two anonymous pipes as a native process, with no
/// installed executable, alert, network, login, signer or account.
final class Peer: Sendable {
  let channel: WorkerPipe
  let reader: FileHandle
  let writer: FileHandle
  let notices: Notices

  init(blockWriter: Bool = false) throws {
    let requests = Pipe()
    let replies = Pipe()
    reader = requests.fileHandleForReading
    writer = replies.fileHandleForWriting
    try WorkerChild.configure(reader: reader.fileDescriptor, writer: writer.fileDescriptor)
    let parentWriter = dup(requests.fileHandleForWriting.fileDescriptor)
    let parentReader = dup(replies.fileHandleForReading.fileDescriptor)
    try requests.fileHandleForWriting.close()
    try replies.fileHandleForReading.close()
    let events = Notices()
    notices = events
    channel = try WorkerPipe(
      testReader: parentReader, testWriter: parentWriter, onInvalidation: events.send)
    if blockWriter {
      var bytes = [UInt8](repeating: 0, count: 4096)
      while write(parentWriter, &bytes, 4096) > 0 {}
      guard errno == EAGAIN else { throw WorkerPipeError.unavailable }
    }
  }

  func call(
    _ operation: WorkerOperation = .hello, body: Data = Data("{}".utf8),
    timeout: Int = 3000
  ) -> Task<WorkerReply, any Error> {
    Task { [channel] in try await channel.call(operation, body: body, timeoutMS: timeout) }
  }

  func readFrame() async throws -> Observed {
    let header = try await take(4)
    let n = header.reduce(0) { $0 * 256 + Int($1) }
    guard (2...65536).contains(n) else { throw WorkerPipeError.invalidResponse }
    let bytes = try await take(n)
    let thing = try CheckedJSON.object(bytes)
    guard let id = thing["id"] as? String, let op = thing["op"] as? String,
      let body = thing["body"] as? [String: Any], thing.count == 4
    else { throw WorkerPipeError.invalidResponse }
    return Observed(id: id, op: op, index: body["index"] as? Int)
  }

  private func take(_ bytes: Int) async throws -> Data {
    var data = Data(count: bytes)
    let deadline = ContinuousClock.now + .seconds(3)
    var pos = 0
    while pos < bytes {
      let n = data.withUnsafeMutableBytes {
        read(reader.fileDescriptor, $0.baseAddress!.advanced(by: pos), bytes - pos)
      }
      if n > 0 {
        pos += n
        continue
      }
      guard n < 0 && errno == EAGAIN else { throw WorkerPipeError.disconnected }
      guard ContinuousClock.now < deadline else { throw WorkerPipeError.timedOut }
      try await Task.sleep(for: .milliseconds(2))
    }
    return data
  }

  func reply(_ request: Observed, ok: Bool = true) throws {
    let bytes = Data(#"{"v":1,"id":"\#(request.id)","ok":\#(ok),"body":{"done":true}}"#.utf8)
    try send(packet(bytes))
  }

  func send(_ bytes: Data) throws {
    let count = bytes.withUnsafeBytes { write(writer.fileDescriptor, $0.baseAddress, bytes.count) }
    guard count == bytes.count else { throw WorkerPipeError.disconnected }
  }

  func readable() -> Bool {
    // Darwin can set POLLIN at EOF. Read the nonblocking descriptor so
    // an extra request and a clean close are distinguishable.
    var byte: UInt8 = 0
    let n = read(reader.fileDescriptor, &byte, 1)
    let error = errno
    #expect(n >= 0 || error == EAGAIN)
    return n > 0
  }

  func expectClosed(_ reason: WorkerPipeError) async throws {
    try await eventually { !self.channel.isOpen && !self.notices.received.isEmpty }
    channel.invalidate()
    channel.invalidate()
    #expect(notices.received == [reason])
    await #expect(throws: WorkerPipeError.closed) { try await self.channel.call(.doctor) }
  }
}
