import Foundation

/// Validate UTF-8 JSON and reject duplicate object members, including equivalent
/// escaped names. Foundation alone can collapse ambiguous model or login fields.
struct CheckedJSON {
  private let bytes: [UInt8]
  private var offset = 0
  private var nodes = 0
  private var members: [String: Range<Int>] = [:]
  private var end = 0

  static func object(_ data: Data) throws -> [String: Any] {
    guard String(data: data, encoding: .utf8) != nil,
      let value = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
    else { throw ProxyError.unsupportedConfiguration }
    _ = try scanned(data)
    return value
  }

  private static func scanned(_ data: Data) throws -> Self {
    var check = Self(bytes: Array(data))
    try check.scan(0)
    check.whitespace()
    guard check.offset == data.count else { throw ProxyError.unsupportedConfiguration }
    return check
  }

  /// Only replace selected fields of an already checked object. Preserve
  /// unrelated whitespace, number literals and order, including nested values.
  static func updatingEnvironment(_ data: Data, values: [String: String]) throws -> Data {
    let root = try scanned(data)
    let original = root.members["env"].map { Data(root.bytes[$0]) } ?? Data("{}".utf8)
    let environment = try scanned(original)
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.withoutEscapingSlashes]
    let edits = try values.mapValues { try encoder.encode($0) }
    let result = try root.setting(["env": environment.setting(edits)])
    _ = try object(result)
    return result
  }

  private func setting(_ changes: [String: Data]) throws -> Data {
    var edit = Data(bytes)
    var addition = Data()
    for name in changes.keys.sorted() where members[name] == nil {
      if !members.isEmpty || !addition.isEmpty { addition.append(44) }
      addition += try JSONEncoder().encode(name)
      addition.append(58)
      addition += changes[name]!
    }
    edit.insert(contentsOf: addition, at: end)
    let modified = members.filter { changes[$0.key] != nil }
    for (key, range) in modified.sorted(by: { $0.value.lowerBound > $1.value.lowerBound }) {
      edit.replaceSubrange(range, with: changes[key]!)
    }
    return edit
  }

  private var next: UInt8? { offset < bytes.count ? bytes[offset] : nil }

  private mutating func take(_ b: UInt8) -> Bool {
    guard next == b else { return false }
    offset += 1
    return true
  }

  private mutating func whitespace() {
    while let b = next, b == 32 || b == 9 || b == 13 || b == 10 { offset += 1 }
  }

  private mutating func string() throws -> Range<Int> {
    let start = offset
    guard take(34) else { throw ProxyError.unsupportedConfiguration }
    while let b = next {
      offset += 1
      if b == 34 { return start..<offset }
      if b == 92 { offset += 1 }
    }
    throw ProxyError.unsupportedConfiguration
  }

  private mutating func scan(_ depth: Int) throws {
    whitespace()
    nodes += 1
    guard depth <= 64, nodes <= 150_000, let first = next else {
      throw ProxyError.unsupportedConfiguration
    }
    if first == 34 {
      _ = try string()
    } else if first == 123 || first == 91 {
      let object = first == 123
      let end: UInt8 = object ? 125 : 93
      offset += 1
      whitespace()
      if take(end) {
        if depth == 0 { self.end = offset - 1 }
        return
      }
      var keys = Set<String>()
      repeat {
        var member: String?
        if object {
          whitespace()
          let range = try string()
          guard let key = try? JSONDecoder().decode(String.self, from: Data(bytes[range])),
            keys.insert(key).inserted
          else { throw ProxyError.unsupportedConfiguration }
          whitespace()
          guard take(58) else { throw ProxyError.unsupportedConfiguration }
          if depth == 0 { member = key }
          whitespace()
        }
        let start = offset
        try scan(depth + 1)
        if let member { members[member] = start..<offset }
        whitespace()
        if take(end) {
          if depth == 0 { self.end = offset - 1 }
          return
        }
      } while take(44)
      throw ProxyError.unsupportedConfiguration
    } else {
      let start = offset
      while let b = next, ![44, 93, 125, 32, 9, 10, 13].contains(b) { offset += 1 }
      guard offset > start else { throw ProxyError.unsupportedConfiguration }
    }
  }
}
