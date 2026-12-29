import ConnectWire
import Foundation
import Testing

@testable import ConnectWorkerPipe

@Test func pendingQueueIsBoundedAndOnlyOneOperationIsWrittenAtATime() async throws {
  let peer = try Peer()
  var pending = [Task<WorkerReply, any Error>]()
  for i in 1...8 {
    let request = Data(#"{"index":\#(i)}"#.utf8)
    pending.append(peer.call(.sample, body: request))
    try await eventually { peer.channel.outstanding == i }
  }
  await #expect(throws: WorkerPipeError.overloaded) { try await peer.channel.call(.status) }
  var seen = Set<String>()
  for i in 1...8 {
    let next = try await peer.readFrame()
    #expect(next.index == i)
    #expect(next.op == "sample")
    #expect(seen.insert(next.id).inserted)
    #expect(!peer.readable())
    try peer.reply(next, ok: i.isMultiple(of: 2))
    let reply = try await pending[i - 1].value
    #expect(reply.ok == i.isMultiple(of: 2))
    #expect(reply.body == Data(#"{"done":true}"#.utf8))
  }
  #expect(peer.channel.isOpen)
  #expect(peer.channel.outstanding == 0)
  let last = peer.call(.stop)
  try peer.reply(await peer.readFrame())
  #expect(try await last.value.ok)
  try await peer.expectClosed(.closed)
}

@Test func localRefusalSendsNoBytesAndLeavesChannelUsable() async throws {
  let p = try Peer()
  for limit in [-1, 0, 90_001] {
    await #expect(throws: WorkerPipeError.invalidRequest) {
      try await p.channel.call(.status, timeoutMS: limit)
    }
  }
  for data in [
    Data(), Data(repeating: 65, count: 65_537), Data(#"{"path":"xx"}"#.utf8), Data([0xfe, 0xff]),
  ] {
    await #expect(throws: WorkerPipeError.invalidRequest) {
      try await p.channel.call(.bind, body: data)
    }
  }
  #expect(!p.readable())
  let first = p.call()
  let frame = try await p.readFrame()
  #expect(frame.op == "hello")
  try p.reply(frame, ok: false)
  #expect(try await first.value.ok == false)
  #expect(p.channel.isOpen)
  p.channel.invalidate()
}

@Test func liveFramingRefusesTruncatedOversizedWrongAndExtraData() async throws {
  for variant in 0...8 {
    let p = try Peer()
    let first = p.call(variant == 8 ? .stop : .session)
    let frame = try await p.readFrame()
    let queued = p.call(.bind)
    try await eventually { p.channel.outstanding == 2 }
    let expected: WorkerPipeError = (variant < 2) ? .disconnected : .invalidResponse
    let valid = packet(Data(#"{"v":1,"id":"\#(frame.id)","ok":true,"body":{}}"#.utf8))
    switch variant {
    case 0, 1:
      try p.send(Data(valid.prefix(variant == 0 ? 2 : 9)))
      try p.writer.close()
    case 2: try p.send(Data([0, 1, 0, 1]))
    case 3: try p.send(Data(repeating: 0, count: 4))
    case 4: try p.send(packet(Data([0xFF, 0xFE, 0x09])))
    case 5:
      try p.send(
        packet(Data(#"{"v":1,"id":"\#(UUID().uuidString.lowercased())","ok":true,"body":{}}"#.utf8))
      )
    case 6, 8: try p.send(valid + valid)
    default:
      try p.send(packet(Data(#"{"id":"\#(frame.id)","v":1,"ok":true,"body":{"a":1,"a":1}}"#.utf8)))
    }
    await #expect(throws: expected) { try await first.value }
    await #expect(throws: expected) { try await queued.value }
    try await p.expectClosed(expected)
    #expect(!p.readable())
  }
}

@Test func fragmentsAndBackpressureHaveHardDeadlines() async throws {
  let p = try Peer()
  let first = p.call()
  let frame = try await p.readFrame()
  let response = packet(Data(#"{"v":1,"id":"\#(frame.id)","ok":true,"body":{}}"#.utf8))
  for n in response {
    try p.send(Data([n]))
    await Task.yield()
  }
  #expect(try await first.value.ok)
  let waiting = p.call(.apply, timeout: 150)
  _ = try await p.readFrame()
  try p.send(Data(response.prefix(6)))
  await #expect(throws: WorkerPipeError.timedOut) { try await waiting.value }
  try await p.expectClosed(.timedOut)
  let blocked = try Peer(blockWriter: true)
  await #expect(throws: WorkerPipeError.timedOut) {
    try await blocked.channel.call(.apply, timeoutMS: 100)
  }
  try await blocked.expectClosed(.timedOut)
}

@Test func queueWaitCountsAndAQueuedCancellationInvalidatesAnUnacknowledgedCall() async throws {
  for mode in 0...2 {
    let p = try Peer()
    let first = p.call(.apply)
    _ = try await p.readFrame()
    let pending = p.call(.load, timeout: mode == 0 ? 180 : 3_000)
    try await eventually { p.channel.outstanding == 2 }
    let wanted: WorkerPipeError
    switch mode {
    case 0: wanted = .timedOut
    case 1:
      wanted = .cancelled
      pending.cancel()
    default:
      wanted = .closed
      p.channel.invalidate()
    }
    if mode != 0 { #expect(!p.channel.isOpen) }
    await #expect(throws: wanted) { try await first.value }
    await #expect(throws: wanted) { try await pending.value }
    try await p.expectClosed(wanted)
    #expect(!p.readable())
  }
}

@Test func peerLossIdleGarbageAndClosedReaderInvalidateWithoutSIGPIPE() async throws {
  let closed = try Peer()
  try closed.writer.close()
  try await closed.expectClosed(.disconnected)
  let noisy = try Peer()
  try noisy.send(Data("log".utf8))
  try await noisy.expectClosed(.invalidResponse)
  let broken = try Peer()
  try broken.reader.close()
  await #expect(throws: WorkerPipeError.disconnected) { try await broken.channel.call(.hello) }
  try await broken.expectClosed(.disconnected)
}

@Test func interruptedCallDoesNotBlockAnUnrelatedChannelOrReplay() async throws {
  let held = try Peer()
  let working = try Peer()
  let first = held.call(.load)
  _ = try await held.readFrame()
  let next = working.call(.status)
  try working.reply(await working.readFrame())
  #expect(try await next.value.ok)
  #expect(held.channel.isOpen)
  first.cancel()
  await #expect(throws: WorkerPipeError.cancelled) { try await first.value }
  try await held.expectClosed(.cancelled)
  #expect(!held.readable())
  let last = working.call(.pause)
  let message = try await working.readFrame()
  #expect(message.op == "pause")
  try working.reply(message)
  #expect(try await last.value.ok)
  #expect(working.channel.isOpen)
  working.channel.invalidate()
}
