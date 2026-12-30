import Darwin
import Foundation

/// Inspect path and environment overrides without retaining shell credentials.
/// Project and managed configuration takes precedence and needs separate review.
struct ToolLocations: Sendable {
  private let files: ConfigurationFiles
  private let directories: [ProxyTool: String]
  private let activeVariables: Set<String>
  private let projectDirectory: URL?
  private let managedPaths: [ProxyTool: [URL]]

  init(
    files: ConfigurationFiles, environment: [String: String], projectDirectory: URL?,
    managedPaths: [ProxyTool: [URL]]?
  ) {
    self.files = files
    directories = [
      .codex: environment["CODEX_HOME"] ?? "", .claudeCode: environment["CLAUDE_CONFIG_DIR"] ?? "",
    ]
    activeVariables = Set(
      environment.compactMap { name, value in
        if let required = ToolAdapter.claudeRetryPolicy[name] {
          return value == required ? nil : name
        }
        return value.isEmpty ? nil : name
      })
    self.projectDirectory = projectDirectory?.standardizedFileURL
    self.managedPaths =
      managedPaths ?? [
        .codex: [
          "/etc/codex/config.toml", "/etc/codex/requirements.toml",
          "/etc/codex/managed_config.toml",
        ].map { URL(fileURLWithPath: $0) },
        .claudeCode: [
          "/Library/Application Support/ClaudeCode/managed-settings.json",
          "/Library/Application Support/ClaudeCode/managed-settings.d",
          "/Library/Managed Preferences/com.anthropic.claudecode.plist",
        ].map { URL(fileURLWithPath: $0) },
      ]
  }

  func path(_ tool: ProxyTool, login: ProviderLogin) throws -> String {
    let supplied = directories[tool] ?? ""
    guard !supplied.utf8.contains(0), !supplied.components(separatedBy: "/").contains("..") else {
      throw ProxyError.unsafePath
    }
    let folder: URL
    if supplied.isEmpty {
      folder = files.home.appendingPathComponent(tool == .codex ? ".codex" : ".claude")
    } else if supplied.hasPrefix("~/") {
      folder = files.home.appendingPathComponent(String(supplied.dropFirst(2)))
    } else if supplied.hasPrefix("/") {
      folder = URL(fileURLWithPath: supplied, isDirectory: true)
    } else {
      throw ProxyError.unsafePath
    }
    let config = folder.appendingPathComponent(tool == .codex ? "config.toml" : "settings.json")
    let relative = try files.relative(config)
    var conflicts: Set<String>
    switch tool {
    case .codex:
      conflicts = [
        "CODEX_PROFILE", "CODEX_BASE_URL", "OPENAI_BASE_URL", "CODEX_MODEL", "CODEX_MODEL_PROVIDER",
      ]
    case .claudeCode:
      conflicts = ToolAdapter.claudeOverrides.union(ToolAdapter.claudeRetryPolicy.keys).union([
        "ANTHROPIC_BASE_URL", "ANTHROPIC_MODEL", "ANTHROPIC_CUSTOM_HEADERS",
      ])
      if login == .gateway { conflicts.formUnion(["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"]) }
    }
    guard conflicts.isDisjoint(with: activeVariables) else { throw ProxyError.overrideDetected }
    for managed in managedPaths[tool] ?? [] { try requireAbsent(managed) }
    if var project = projectDirectory {
      guard project.isFileURL else { throw ProxyError.unsafePath }
      let candidates =
        tool == .codex
        ? [".codex/config.toml"] : [".claude/settings.json", ".claude/settings.local.json"]
      while true {
        for name in candidates {
          let candidate = project.appendingPathComponent(name)
          if candidate.path != config.standardizedFileURL.path { try requireAbsent(candidate) }
        }
        if project.path == files.home.path || project.path == "/" { break }
        let parent = project.deletingLastPathComponent()
        guard parent.path != project.path else { throw ProxyError.unsafePath }
        project = parent
      }
    }
    return relative
  }

  private func requireAbsent(_ url: URL) throws {
    var metadata = stat()
    guard url.isFileURL, lstat(url.path, &metadata) != 0, errno == ENOENT else {
      throw ProxyError.overrideDetected
    }
  }
}
