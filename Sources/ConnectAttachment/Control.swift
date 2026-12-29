import Darwin
import Foundation

enum Control {
  static func serve(_ process: OwnedProcess?) {
    // A manager lost during launch or a reply must not trap in Foundation
    // on a broken pipe and strand the newly launched child.
    signal(SIGPIPE, SIG_IGN)
    guard let process else {
      _ = emit("REFUSED")
      return
    }
    guard emit("READY " + UUID().uuidString.lowercased()) else {
      _ = process.stop()
      return
    }
    while let line = readLine() {
      if line == "STOP" {
        _ = emit(process.stop() ? "STOPPED" : "UNKNOWN")
        return
      }
      let success: Bool
      if line == "CURRENT" {
        success = process.current(remote: nil)
      } else if line.hasPrefix("SOCKET "), let remote = UInt16(line.dropFirst(7)) {
        success = process.connected(remote)
      } else {
        success = false
      }
      if !emit(success ? "OK" : "UNKNOWN") { break }
    }
    _ = process.stop()
  }

  static func emit(_ text: String, to output: Int32 = STDOUT_FILENO) -> Bool {
    let line = Array((text + "\n").utf8)
    return line.withUnsafeBytes { raw in
      Darwin.write(output, raw.baseAddress, raw.count) == raw.count
    }
  }
}
