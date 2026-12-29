import Darwin
import Foundation

extension WorkerChild {
  /// Reading with no request outstanding is a protocol violation. A stale
  /// readiness notification from the serial queue is harmless.
  func requireQuiet(allowEOF: Bool = false) throws {
    var byte: UInt8 = 0
    let count = read(reader, &byte, 1)
    if count > 0 { throw WorkerPipeError.invalidResponse }
    if count == 0 && allowEOF { return }
    guard count < 0 && errno == EAGAIN else { throw WorkerPipeError.disconnected }
  }
}

struct WorkerExchange {
  let child: WorkerChild
  let deadline: ContinuousClock.Instant
  let open: () -> Bool
  let send: (UnsafeRawPointer, Int) throws -> (Int, Int32)

  func run(_ bytes: Data, id: UUID, stopping: Bool) throws -> WorkerReply {
    try child.requireQuiet()
    try bytes.withUnsafeBytes { raw in
      try transfer(child.writer, event: POLLOUT, count: raw.count) { offset, remaining in
        try send(raw.baseAddress!.advanced(by: offset), remaining)
      }
    }
    let header = try receive(4)
    let size = header.reduce(0) { ($0 << 8) | Int($1) }
    guard (1...WorkerFrame.maximum).contains(size) else { throw WorkerPipeError.invalidResponse }
    let result = try WorkerFrame.reply(receive(size), id: id)
    // A stopped child may close immediately after its acknowledgement.
    // Extra bytes remain invalid even on the last frame.
    try child.requireQuiet(allowEOF: stopping)
    return result
  }

  private func receive(_ count: Int) throws -> Data {
    var data = Data(count: count)
    try data.withUnsafeMutableBytes { raw in
      try transfer(child.reader, event: POLLIN, count: count) { offset, remaining in
        let n = read(child.reader, raw.baseAddress!.advanced(by: offset), remaining)
        return (n, errno)
      }
    }
    return data
  }

  /// Both descriptors are nonblocking. Short polls let local invalidation
  /// interrupt a hung exchange without closing a descriptor during I/O.
  private func transfer(
    _ fd: Int32, event: Int32, count: Int,
    action: (Int, Int) throws -> (Int, Int32)
  ) throws {
    var offset = 0
    while offset < count {
      guard open() else { throw WorkerPipeError.closed }
      guard ContinuousClock.now < deadline else { throw WorkerPipeError.timedOut }
      let (n, error) = try action(offset, count - offset)
      if n > 0 {
        offset += n
        continue
      }
      guard n < 0 else { throw WorkerPipeError.disconnected }
      if error == EINTR { continue }
      guard error == EAGAIN else { throw WorkerPipeError.disconnected }
      var waiting = pollfd(fd: fd, events: Int16(event), revents: 0)
      let status = poll(&waiting, 1, 20)
      if status < 0 && errno != EINTR { throw WorkerPipeError.disconnected }
      if status > 0 && waiting.revents & Int16(event) == 0 {
        throw WorkerPipeError.disconnected
      }
    }
  }
}
