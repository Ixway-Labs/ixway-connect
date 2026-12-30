import Foundation

/// The public SDK's Codex and Claude Code dialects. Use only a local per-tool
/// key in the files. Keep the upstream login with the client when requested.
enum ToolAdapter {
  static func render(
    _ tool: ProxyTool, source: Data?, endpoint: String, rule: ToolRule, key: String
  ) throws -> Data {
    switch tool {
    case .codex:
      return try CodexDocument.render(source ?? Data(), endpoint: endpoint, rule: rule, key: key)
    case .claudeCode:
      let data = source.flatMap { $0.isEmpty ? nil : $0 } ?? Data("{}".utf8)
      let document = try CheckedJSON.object(data)
      guard let env = (document["env"] ?? [:]) as? [String: Any],
        let headers = (env["ANTHROPIC_CUSTOM_HEADERS"] ?? "") as? String
      else { throw ProxyError.unsupportedConfiguration }
      guard rule.login == .client || document["apiKeyHelper"] == nil,
        claudeOverrides.isDisjoint(with: env.keys), document["model"] == nil,
        document["fallbackModel"] == nil,
        claudeRetryPolicy.allSatisfy({ name, value in
          env[name] == nil || env[name] as? String == value
        })
      else { throw ProxyError.overrideDetected }
      var lines = headers.split(whereSeparator: { $0.isNewline }).map(String.init)
      for line in lines {
        let parts = line.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
        let name = parts[0].trimmingCharacters(in: .whitespaces).lowercased()
        guard parts.count == 2, !name.isEmpty,
          !["x-ixway-key", "x-ixway-harness", "authorization", "x-api-key", "host"].contains(name)
        else {
          throw ProxyError.overrideDetected
        }
      }
      lines += ["x-ixway-key: " + key, "x-ixway-harness: claude-code"]
      var updates = [
        "ANTHROPIC_BASE_URL": endpoint,
        "ANTHROPIC_MODEL": rule.model,
        "ANTHROPIC_CUSTOM_HEADERS": lines.joined(separator: "\n"),
      ]
      updates.merge(claudeRetryPolicy) { _, required in required }
      if rule.login == .gateway {
        updates["ANTHROPIC_AUTH_TOKEN"] = key
        updates["ANTHROPIC_API_KEY"] = ""
      }
      return try CheckedJSON.updatingEnvironment(data, values: updates)
    }
  }

  // A failed stream can follow a completed POST. A non-streaming fallback
  // submits it again even when ordinary retries are disabled.
  static let claudeRetryPolicy = [
    "CLAUDE_CODE_MAX_RETRIES": "0",
    "CLAUDE_CODE_DISABLE_NONSTREAMING_FALLBACK": "1",
  ]

  static let claudeOverrides: Set<String> = [
    "CLAUDE_CODE_RETRY_WATCHDOG",
    "CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST", "CLAUDE_CODE_USE_ANTHROPIC_AWS",
    "CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD", "CLAUDE_CODE_USE_MANTLE",
    "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY",
    "ANTHROPIC_SMALL_FAST_MODEL", "ANTHROPIC_DEFAULT_OPUS_MODEL",
    "ANTHROPIC_DEFAULT_SONNET_MODEL", "ANTHROPIC_DEFAULT_HAIKU_MODEL",
    "CLAUDE_CODE_SUBAGENT_MODEL",
  ]
}

/// Edit only simple root assignments in single-line TOML. Reject layouts that
/// cannot be checked locally. Preserve comments, unrelated tables and line endings.
private enum CodexDocument {
  static func render(_ input: Data, endpoint: String, rule: ToolRule, key: String) throws -> Data {
    guard let text = String(data: input, encoding: .utf8),
      text.unicodeScalars.allSatisfy({ $0.value >= 32 || [9, 10, 13].contains($0.value) })
    else { throw ProxyError.unsupportedConfiguration }
    let newline = text.contains("\r\n") ? "\r\n" : "\n"
    let normalized = text.replacingOccurrences(of: "\r\n", with: "\n")
    guard !normalized.contains("\r") else { throw ProxyError.unsupportedConfiguration }
    var lines = normalized.components(separatedBy: "\n")
    var section: [String] = []
    var sections: Set<[String]> = []
    var tables: Set<[String]> = []
    var keys: Set<[String]> = []
    var changes = ["model": rule.model, "model_provider": "ixway"]
    for index in lines.indices {
      let (value, comment) = try splitComment(lines[index])
      if value.isEmpty { continue }
      if value.first == "[" {
        guard value.last == "]" else { throw ProxyError.unsupportedConfiguration }
        section = try table(String(value.dropFirst().dropLast()))
        guard sections.insert(section).inserted,
          !["model", "model_provider", "profile"].contains(section[0])
        else { throw ProxyError.unsupportedConfiguration }
        for length in 1...section.count { tables.insert(Array(section.prefix(length))) }
        if section.starts(with: ["model_providers", "ixway"]) { throw ProxyError.overrideDetected }
        continue
      }
      let parts = value.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
      guard parts.count == 2 else { throw ProxyError.unsupportedConfiguration }
      let name = parts[0].trimmingCharacters(in: .whitespaces)
      let scalar = parts[1].trimmingCharacters(in: .whitespaces)
      guard bare(name), keys.insert(section + [name]).inserted,
        !(section.isEmpty && name == "model_providers"), valid(scalar)
      else { throw ProxyError.unsupportedConfiguration }
      if (section.isEmpty && name == "profile")
        || (section == ["model_providers"] && name == "ixway")
      {
        throw ProxyError.overrideDetected
      }
      if section.isEmpty, let replaced = changes.removeValue(forKey: name) {
        guard scalar.first == "\"" || scalar.first == "'" else {
          throw ProxyError.unsupportedConfiguration
        }
        lines[index] = "\(name) = \"\(replaced)\"" + (comment.isEmpty ? "" : " " + comment)
      }
    }
    for path in keys {
      guard !tables.contains(path) else { throw ProxyError.unsupportedConfiguration }
    }
    for name in changes.keys.sorted() { lines.insert("\(name) = \"\(changes[name]!)\"", at: 0) }
    let provider = [
      "", "[model_providers.ixway]", "name = \"Ixway\"", "base_url = \"\(endpoint)\"",
      "wire_api = \"responses\"", "requires_openai_auth = \(rule.login == .client)",
      "supports_websockets = false",
      "request_max_retries = 0", "stream_max_retries = 0",
      "http_headers = { \"x-ixway-key\" = \"\(key)\", \"x-ixway-harness\" = \"codex\" }", "",
    ]
    return Data((lines + provider).joined(separator: newline).utf8)
  }

  private static func splitComment(_ line: String) throws -> (String, String) {
    var quote: Character?
    var escaped = false
    for pos in line.indices {
      let c = line[pos]
      if escaped {
        escaped = false
        continue
      }
      if let opened = quote {
        if c == opened { quote = nil }
        if c == "\\" && opened == "\"" { escaped = true }
      } else if c == "\"" || c == "'" {
        quote = c
      } else if c == "#" {
        return (line[..<pos].trimmingCharacters(in: .whitespaces), String(line[pos...]))
      }
    }
    guard quote == nil else { throw ProxyError.unsupportedConfiguration }
    return (line.trimmingCharacters(in: .whitespaces), "")
  }

  private static func bare(_ key: String) -> Bool {
    !key.isEmpty
      && key.utf8.allSatisfy {
        (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 95
          || $0 == 45
      }
  }

  private static func table(_ name: String) throws -> [String] {
    var parts: [String] = []
    var rest = name[...]
    while true {
      rest = rest.drop(while: { $0 == " " || $0 == "\t" })
      if let marker = rest.first, marker == "\"" || marker == "'" {
        rest = rest.dropFirst()
        guard let end = rest.firstIndex(of: marker), !rest[..<end].contains("\\") else {
          throw ProxyError.unsupportedConfiguration
        }
        parts.append(String(rest[..<end]))
        rest = rest[end...].dropFirst()
      } else {
        let part = rest.prefix { $0 != "." && !$0.isWhitespace }
        guard bare(String(part)) else { throw ProxyError.unsupportedConfiguration }
        parts.append(String(part))
        rest = rest.dropFirst(part.count)
      }
      rest = rest.drop(while: { $0 == " " || $0 == "\t" })
      if rest.isEmpty { return parts }
      guard rest.first == ".", parts.count < 32 else { throw ProxyError.unsupportedConfiguration }
      rest = rest.dropFirst()
    }
  }

  private static func valid(_ scalar: String) -> Bool {
    if scalar.first == "'" {
      return scalar.count >= 2 && scalar.last == "'" && !scalar.dropFirst().dropLast().contains("'")
    }
    if scalar.first == "\"" {
      return !scalar.contains("\\/")
        && (try? JSONDecoder().decode(String.self, from: Data(scalar.utf8))) != nil
    }
    if scalar.first == "[" {
      return !scalar.contains("\\/")
        && (try? JSONDecoder().decode([String].self, from: Data(scalar.utf8))) != nil
    }
    if scalar == "true" || scalar == "false" { return true }
    return Int64(scalar).map { String($0) == scalar } ?? false
  }
}
