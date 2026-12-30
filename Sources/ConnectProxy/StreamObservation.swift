import Foundation

/// Recognize a named terminal reply before the tool closes its socket.
/// This observes the gateway only. It never completes the HTTP exchange.
struct StreamObservation {
  static let limit = 64 * 1024
  private let terminal: String
  private var frame: [UInt8] = []
  private var lineStarted = false
  private var lines = 0
  private var endsObject = false
  private var pendingCR = false
  private var bareCR = false
  private var overflow = false
  private var requiresHTTPEnd = false
  private var failureField = FailureField()
  private var failed = false
  private(set) var acceptsHTTPEnd = false

  init(tool: ProxyTool) {
    terminal = tool == .codex ? "response.completed" : "message_stop"
  }

  /// An actual tool disconnect can stand in for EOF only at a complete
  /// frame boundary on a fully checked stream with ordinary line endings.
  var acceptsClientClose: Bool {
    acceptsHTTPEnd && !requiresHTTPEnd && !pendingCR && frame.isEmpty
  }

  /// Signal a bounded terminal once, but keep scanning for a later failure.
  mutating func receive(_ data: Data) -> Bool {
    guard !failed else { return false }
    var observed = false
    for byte in data {
      if pendingCR {
        pendingCR = false
        if byte != 10 {
          bareCR = true
          _ = endLine()
          if failed { return false }
        }
      }
      switch byte {
      case 13:
        // Wait for a possible LF, even when it arrives in a later chunk.
        pendingCR = true
      case 10:
        if endLine() { observed = true }
        if failed { return false }
      default:
        if byte != 32 && byte != 9 { endsObject = byte == 125 }
        failureField.append(byte)
        lineStarted = true
        append(byte)
      }
    }
    return observed
  }

  /// Only the upstream's clean HTTP end resolves a final CR without lookahead.
  mutating func finish() -> Bool {
    if pendingCR && !failed {
      pendingCR = false
      bareCR = true
      _ = endLine()
    }
    return acceptsHTTPEnd && frame.isEmpty
  }

  private mutating func append(_ byte: UInt8) {
    if frame.count < Self.limit { frame.append(byte) } else { overflow = true }
  }

  private mutating func endLine() -> Bool {
    if lineStarted {
      if failureField.matches {
        failed = true
        acceptsHTTPEnd = false
        return false
      }
      failureField = FailureField()
      lineStarted = false
      lines = min(3, lines + 1)
      append(10)
      return false
    }
    if bareCR || overflow { requiresHTTPEnd = true }
    let observed = checkFrame()
    frame = []
    lines = 0
    endsObject = false
    bareCR = false
    overflow = false
    return observed
  }

  private mutating func checkFrame() -> Bool {
    guard frame.starts(with: "event:".utf8), let split = frame.firstIndex(of: 10), split <= 64
    else { return false }
    var name = frame[6..<split]
    if name.first == 32 { name = name.dropFirst() }
    let event = String(decoding: name, as: UTF8.self)
    guard event == terminal, !acceptsHTTPEnd else { return false }
    let line = frame[(split + 1)...]
    guard line.starts(with: "data:".utf8) else { return false }
    // Responses can echo an entire answer. Never parse a clipped prefix
    // or infer an early reply from an oversized event.
    if overflow {
      acceptsHTTPEnd =
        !bareCR && lines == 2 && endsObject
        && (line.starts(with: "data: {".utf8) || line.starts(with: "data:{".utf8))
      return false
    }
    let payload = line.dropFirst(5).dropLast()
    guard !payload.contains(10), let object = try? CheckedJSON.object(Data(payload)),
      object["type"] as? String == terminal, object["error"] == nil
    else { return false }
    if terminal == "response.completed" {
      guard let response = object["response"] as? [String: Any],
        response["status"] as? String == "completed",
        response["error"] == nil || response["error"] is NSNull
      else { return false }
    }
    acceptsHTTPEnd = true
    return !bareCR
  }
}

/// Match vetoes independently of the retained frame. An error field can
/// follow other fields or span the observation limit. Only the fixed list of
/// possible matches survives each byte, so no extra input is buffered.
private struct FailureField {
  private static let fields = ["error", "response.failed", "response.incomplete"].flatMap {
    [Array("event:\($0)".utf8), Array("event: \($0)".utf8)]
  }
  private var candidates = Self.fields
  private var offset = 0

  mutating func append(_ byte: UInt8) {
    guard !candidates.isEmpty else { return }
    candidates.removeAll { offset >= $0.count || $0[offset] != byte }
    offset += 1
  }

  var matches: Bool { candidates.contains { $0.count == offset } }
}
