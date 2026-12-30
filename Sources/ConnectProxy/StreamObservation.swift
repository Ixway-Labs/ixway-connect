import Foundation

/// Recognize a named terminal reply before the tool closes its socket.
/// This observes the gateway only. It never completes the HTTP exchange.
struct StreamObservation {
  static let limit = 64 * 1024
  private let terminal: String
  private var frame: [UInt8] = []
  private var lineLength = 0
  private var lines = 0
  private var endsObject = false
  private var carriageReturn = false
  private var overflow = false
  private var stopped = false
  private(set) var acceptsHTTPEnd = false

  init(tool: ProxyTool) {
    terminal = tool == .codex ? "response.completed" : "message_stop"
  }

  mutating func receive(_ data: Data) -> Bool {
    guard !stopped else { return false }
    for byte in data {
      if byte == 10 {
        let blank = lineLength == 0 || (lineLength == 1 && carriageReturn)
        if carriageReturn && !overflow { frame.removeLast() }
        lineLength = 0
        carriageReturn = false
        if blank {
          let observed = checkFrame()
          frame = []
          lines = 0
          endsObject = false
          overflow = false
          if stopped { return observed }
          continue
        }
        lines = min(3, lines + 1)
      } else {
        if byte != 13 && byte != 32 && byte != 9 { endsObject = byte == 125 }
        lineLength = min(2, lineLength + 1)
        carriageReturn = byte == 13
      }
      if frame.count < Self.limit { frame.append(byte) } else { overflow = true }
    }
    return false
  }

  private mutating func checkFrame() -> Bool {
    guard frame.starts(with: "event:".utf8), let split = frame.firstIndex(of: 10), split <= 64
    else { return false }
    var name = frame[6..<split]
    if name.first == 32 { name = name.dropFirst() }
    let event = String(decoding: name, as: UTF8.self)
    if ["error", "response.failed", "response.incomplete"].contains(event) {
      stopped = true
      acceptsHTTPEnd = false
      return false
    }
    guard event == terminal else { return false }
    let line = frame[(split + 1)...]
    guard line.starts(with: "data:".utf8) else { return false }
    // Responses can echo an entire answer. Never parse a clipped prefix
    // or infer an early reply from an oversized event.
    if overflow {
      acceptsHTTPEnd =
        lines == 2 && endsObject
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
    stopped = true
    acceptsHTTPEnd = true
    return true
  }
}
