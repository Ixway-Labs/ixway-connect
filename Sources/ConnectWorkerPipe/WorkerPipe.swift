import Darwin
import Foundation

/// A single serial channel to one selected worker. The caller must check
/// current device and assignment authority independently of transport liveness.
package final class WorkerPipe: Sendable {
  private let channel: WorkerSession

  package static func launch(
    version: StaticString, treeSHA256: StaticString, teamID: StaticString,
    onInvalidation: @escaping @Sendable (WorkerPipeError) -> Void
  ) async throws -> WorkerPipe {
    let release = try WorkerRelease(version: version, treeSHA256: treeSHA256, teamID: teamID)
    let gate = LaunchGate()
    return try await withTaskCancellationHandler {
      let pipe: WorkerPipe = try await withCheckedThrowingContinuation { continuation in
        DispatchQueue.global(qos: .userInitiated).async {
          do {
            guard !gate.cancelled else { throw WorkerPipeError.cancelled }
            let child = try WorkerChild.launch(release, cancelled: { gate.cancelled })
            let pipe = WorkerPipe(child: child, onInvalidation: onInvalidation)
            continuation.resume(returning: pipe)
          } catch {
            continuation.resume(throwing: error)
          }
        }
      }
      guard !Task.isCancelled else {
        pipe.channel.end(.cancelled)
        throw WorkerPipeError.cancelled
      }
      return pipe
    } onCancel: {
      gate.cancel()
    }
  }

  private init(child: WorkerChild, onInvalidation: @escaping @Sendable (WorkerPipeError) -> Void) {
    channel = WorkerSession(child, notify: onInvalidation)
  }

  /// In-memory tests transfer ownership of the two parent pipe ends only.
  /// No executable, path, signing or launch override is accepted.
  init(
    testReader: Int32, testWriter: Int32,
    onInvalidation: @escaping @Sendable (WorkerPipeError) -> Void
  ) throws {
    do {
      try WorkerChild.configure(reader: testReader, writer: testWriter)
    } catch {
      close(testReader)
      close(testWriter)
      throw error
    }
    channel = WorkerSession(
      WorkerChild(reader: testReader, writer: testWriter, pid: nil), notify: onInvalidation)
  }

  package var isOpen: Bool { channel.isOpen }
  var outstanding: Int { channel.outstanding }

  /// Each operation has a fresh ID. The timeout includes time spent waiting
  /// behind earlier requests. A broken channel never resends a failed request.
  package func call(
    _ operation: WorkerOperation, body: Data = Data("{}".utf8), timeoutMS: Int = 5_000
  ) async throws -> WorkerReply {
    guard (1...90_000).contains(timeoutMS), (2...WorkerFrame.maximum).contains(body.count)
    else { throw WorkerPipeError.invalidRequest }
    return try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { continuation in
        channel.submit(operation, body: body, timeout: timeoutMS, returning: continuation)
      }
    } onCancel: {
      channel.end(.cancelled)
    }
  }

  package func invalidate() { channel.end(.closed) }
  deinit { channel.end(.closed) }
}

private final class LaunchGate: @unchecked Sendable {
  private let lock = NSLock()
  private var closed = false
  var cancelled: Bool { lock.withLock { closed } }
  func cancel() { lock.withLock { closed = true } }
}

/// The lock protects terminal state and admission to the bounded queue.
/// Only the serial queue exchanges bytes, handles idle EOF or closes FDs.
/// Neither the lock nor the caller is held across blocking system calls.
private final class WorkerSession: @unchecked Sendable {
  private let child: WorkerChild
  private let queue = DispatchQueue(label: "ai.ixway.connect.device.control", qos: .userInitiated)
  private let lock = NSLock()
  private let input: DispatchSourceRead
  private let exit: DispatchSourceProcess?
  private let notify: @Sendable (WorkerPipeError) -> Void
  private var reason: WorkerPipeError?
  private var pending: [UUID: DispatchSourceTimer] = [:]

  var isOpen: Bool { lock.withLock { reason == nil } }
  var outstanding: Int { lock.withLock { pending.count } }

  init(_ child: WorkerChild, notify: @escaping @Sendable (WorkerPipeError) -> Void) {
    self.child = child
    self.notify = notify
    input = DispatchSource.makeReadSource(fileDescriptor: child.reader, queue: queue)
    if let pid = child.pid {
      exit = DispatchSource.makeProcessSource(identifier: pid, eventMask: .exit, queue: queue)
    } else {
      exit = nil
    }
    input.setEventHandler { [weak self] in self?.idle() }
    input.setCancelHandler { close(child.reader) }
    exit?.setEventHandler { [weak self] in self?.end(.disconnected) }
    exit?.activate()
    input.activate()
  }

  func end(_ failure: WorkerPipeError, ifPending ticket: UUID? = nil) {
    let first = lock.withLock {
      guard reason == nil else { return false }
      if let ticket, pending[ticket] == nil { return false }
      reason = failure
      return true
    }
    guard first else { return }
    queue.async { [self] in
      input.cancel()
      exit?.cancel()
      close(child.writer)
      child.reap()
    }
    DispatchQueue.global(qos: .userInitiated).async { [notify] in notify(failure) }
  }

  /// Serialize each nonblocking write with invalidation. Once end returns,
  /// even an already queued operation cannot transmit another byte.
  private func emit(
    _ pointer: UnsafeRawPointer, _ length: Int, until deadline: ContinuousClock.Instant
  ) throws -> (Int, Int32) {
    try lock.withLock {
      guard reason == nil else { throw WorkerPipeError.closed }
      guard ContinuousClock.now < deadline else { throw WorkerPipeError.timedOut }
      let n = write(child.writer, pointer, length)
      return (n, errno)
    }
  }

  private func idle() {
    guard isOpen else { return }
    do {
      try child.requireQuiet()
    } catch {
      end(error as? WorkerPipeError ?? .disconnected)
    }
  }

  func submit(
    _ operation: WorkerOperation, body: Data, timeout: Int,
    returning continuation: CheckedContinuation<WorkerReply, any Error>
  ) {
    let id = UUID()
    let deadline = ContinuousClock.now + .milliseconds(timeout)
    let refusal = lock.withLock { () -> WorkerPipeError? in
      guard reason == nil else { return .closed }
      guard pending.count < 8, pending[id] == nil else { return .overloaded }
      let alarm = DispatchSource.makeTimerSource(queue: .global(qos: .userInitiated))
      alarm.setEventHandler { [weak self] in self?.end(.timedOut, ifPending: id) }
      alarm.schedule(deadline: .now() + .milliseconds(timeout))
      pending[id] = alarm
      alarm.activate()
      queue.async { [self] in
        let result: Result<WorkerReply, WorkerPipeError>
        do {
          guard isOpen else { throw WorkerPipeError.closed }
          let bytes = try WorkerFrame.request(operation, id: id, body: body)
          let exchange = WorkerExchange(
            child: child, deadline: deadline, open: { self.isOpen },
            send: { try self.emit($0, $1, until: deadline) })
          result = .success(try exchange.run(bytes, id: id, stopping: operation == .stop))
        } catch {
          let issue = error as? WorkerPipeError ?? .disconnected
          if issue != .invalidRequest { end(issue) }
          result = .failure(issue)
        }
        if ContinuousClock.now >= deadline { end(.timedOut, ifPending: id) }
        let terminal = lock.withLock {
          pending.removeValue(forKey: id)?.cancel()
          return reason
        }
        if let terminal {
          continuation.resume(throwing: terminal)
        } else {
          if operation == .stop, case .success = result { end(.closed) }
          continuation.resume(with: result.mapError { $0 as any Error })
        }
      }
      return nil
    }
    if let refusal { continuation.resume(throwing: refusal) }
  }
}
