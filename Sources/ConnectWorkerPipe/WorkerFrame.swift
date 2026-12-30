import ConnectWire
import CoreFoundation
import Foundation

package enum WorkerOperation: String, Sendable, CaseIterable {
  case hello, prepare, certification, install, session, inventory, preview, apply, load
  case doctor, status, bind, sample, resume, pause, drain, stop
}

package struct WorkerReply: Sendable, CustomStringConvertible, CustomDebugStringConvertible {
  package let ok: Bool
  package let body: Data
  package var description: String { ok ? "Worker accepted" : "Worker refused" }
  package var debugDescription: String { description }

  /// Frame v1 uses unsigned JSON integers within the exact wire range.
  package static func integer(_ value: Any?) -> Int64? {
    guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(),
      ["i", "q", "s", "l"].contains(String(cString: number.objCType)),
      (0...9_007_199_254_740_991).contains(number.int64Value)
    else { return nil }
    return number.int64Value
  }
}

/// App and worker independently check the schema for each operation. This
/// common boundary enforces framing, exact envelope types and separation from
/// the access proxy, process launcher and filesystem.
enum WorkerFrame {
  static let maximum = 65_536

  static func request(_ operation: WorkerOperation, id: UUID, body: Data) throws -> Data {
    guard (2...maximum).contains(body.count),
      let object = try? CheckedJSON.object(body), allowed(object)
    else { throw WorkerPipeError.invalidRequest }
    let prefix =
      #"{"v":1,"id":"\#(id.uuidString.lowercased())","op":"\#(operation.rawValue)","body":"#
    let size = prefix.utf8.count + body.count + 1
    guard size <= maximum else { throw WorkerPipeError.invalidRequest }
    var length = UInt32(size).bigEndian
    var wire = withUnsafeBytes(of: &length) { Data($0) }
    wire.append(contentsOf: prefix.utf8)
    wire.append(body)
    wire.append(125)
    return wire
  }

  static func reply(_ data: Data, id: UUID) throws -> WorkerReply {
    guard (2...maximum).contains(data.count),
      let object = try? CheckedJSON.object(data), object.count == 4,
      WorkerReply.integer(object["v"]) == 1,
      object["id"] as? String == id.uuidString.lowercased(),
      let ok = object["ok"] as? NSNumber, CFGetTypeID(ok) == CFBooleanGetTypeID(),
      let body = object["body"] as? [String: Any], allowed(body),
      let bytes = try? JSONSerialization.data(
        withJSONObject: body, options: [.sortedKeys, .withoutEscapingSlashes]),
      bytes.count <= maximum
    else { throw WorkerPipeError.invalidResponse }
    return WorkerReply(ok: ok.boolValue, body: bytes)
  }

  private static let excluded: Set<String> = [
    "api", "args", "argv", "auth", "authentication", "authorization", "bearer", "cmd",
    "command", "commands", "cookie", "cookies", "credential", "credentials", "cwd",
    "directory", "dir", "env", "environment", "eval", "exec", "executable", "file",
    "filename", "filesystem", "header", "headers", "home", "keychain", "password", "path",
    "private", "passphrase", "arguments",
    "paths", "program", "rpc", "script", "secret", "secrets", "shell", "stdin", "stdout",
    "stderr", "token", "tokens", "url", "uri",
  ]
  private static let suffixes = [
    "apikey", "privatekey", "signingkey", "sessionkey", "accesskey", "password",
    "credential", "credentials", "secret", "token", "bearer", "auth", "path", "command",
  ]

  private static func allowed(_ object: [String: Any]) -> Bool {
    for (key, value) in object {
      guard (1...128).contains(key.utf8.count),
        key.utf8.allSatisfy({
          (97...122).contains($0) || (65...90).contains($0) || (48...57).contains($0)
            || $0 == 95 || $0 == 45 || $0 == 46
        })
      else { return false }
      if ["context_tokens", "max_output_tokens", "input_tokens", "output_tokens", "total_tokens"]
        .contains(key)
      {
        guard let count = WorkerReply.integer(value), count <= Int64(Int32.max)
        else { return false }
        continue
      }
      // Field names on the control wire use lowercase ASCII. Reject
      // alternate spellings before evaluating reserved fields.
      guard key == key.lowercased() else { return false }
      let words = key.split { $0 == "_" || $0 == "-" || $0 == "." }
      let field = words.joined()
      guard !words.isEmpty, !excluded.contains(field),
        !words.contains(where: { excluded.contains(String($0)) }),
        !field.hasPrefix("command"), !field.hasPrefix("authorization"),
        !field.hasPrefix("privatekey"),
        !suffixes.contains(where: { field.hasSuffix($0) })
      else { return false }
      if field == "scopes" {
        guard key == "scopes", value as? [String] == ["inventory:write", "desired:read"] else {
          return false
        }
      }
      guard allowedValue(value) else { return false }
    }
    return true
  }

  private static func allowedValue(_ value: Any) -> Bool {
    if let object = value as? [String: Any] { return allowed(object) }
    if let array = value as? [Any] { return array.allSatisfy(allowedValue) }
    if let text = value as? String {
      let normalized = text.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
      return !text.utf8.contains(0) && !normalized.hasPrefix("/")
        && !normalized.hasPrefix("~/") && !normalized.hasPrefix("./")
        && !normalized.hasPrefix("../") && !normalized.contains("/../")
        && !normalized.contains("://") && !normalized.hasPrefix("file:")
        && !normalized.contains("\\") && !normalized.contains("bearer ")
        && !normalized.hasPrefix("basic ") && !normalized.contains("private key")
    }
    // Validate before Foundation re-encodes integral floats such as 1.0 as 1.
    if let number = value as? NSNumber {
      return CFGetTypeID(number) == CFBooleanGetTypeID() || WorkerReply.integer(number) != nil
    }
    return value is NSNull
  }
}
