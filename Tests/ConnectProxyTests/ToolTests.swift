import Foundation
import Testing

@testable import ConnectProxy

private struct NoIssuer: ProxyIssuer {
  func credential(for tool: ProxyTool) throws -> ToolCredential { throw ProxyError.signedOut }
}

private final class ToolHome {
  let path: URL
  let files: ConfigurationFiles
  let identity: LocalIdentity
  let proxy: LoopbackProxy
  let store = TestStore()
  let id = UUID()

  init(rules: [ProxyTool: ToolRule] = testRules) throws {
    path = FileManager.default.temporaryDirectory.appendingPathComponent(
      UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(
      at: path, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    files = try ConfigurationFiles(home: path)
    let scope = try ProxyScope(origin: "https://gateway.example", projectID: UUID(), tools: rules)
    identity = try LocalIdentity(keyID: id, scope: scope, store: store, create: true)
    proxy = LoopbackProxy(identity: identity, issuer: NoIssuer())
    try proxy.start()
  }

  func settings(
    environment: [String: String] = [:], project: URL? = nil, managed: [ProxyTool: [URL]] = [:]
  ) throws -> ToolConfigurations {
    try ToolConfigurations(
      identity: identity, home: path, environment: environment,
      projectDirectory: project, managedPaths: managed)
  }

  func write(_ path: String, _ content: Data, mode: UInt16 = 0o600) throws {
    try files.replace(
      path, with: FileImage(content, mode: mode), expecting: files.read(path)?.fingerprint)
  }

  deinit {
    proxy.stop()
    try? FileManager.default.removeItem(at: path)
  }
}

// Public SDK compatibility inputs. Keep these byte-for-byte, including CRLF.
private let codexInput = Data(
  "# keep ☕\r\nmodel = \"before\"\r\n[projects.test]\r\ntrust_level = \"trusted\"\r\n".utf8)
private let claudeInput = Data(
  "{\n  \"permissions\": {\"deny\": [\"Read(example)\"]},\n  \"env\": {\"ANTHROPIC_CUSTOM_HEADERS\": \"X-Other: keep\", \"ANTHROPIC_API_KEY\": \"fixture-only\"}\n}"
    .utf8)
private let both: [ProxyTool] = [.codex, .claudeCode]
private let codexPath = ".codex/config.toml"
private let claudePath = ".claude/settings.json"

@Test(arguments: [ProviderLogin.gateway, .client])
func publicToolInputsAreReversible(login: ProviderLogin) throws {
  let rules = testRules.mapValues { ToolRule(model: $0.model, login: login) }
  let h = try ToolHome(rules: rules)
  let paths = [
    "CODEX_HOME": "~/first", "CLAUDE_CONFIG_DIR": h.path.appendingPathComponent("second").path,
  ]
  let cli = "first/config.toml"
  let gui = "second/settings.json"
  try h.write(cli, codexInput, mode: 0o644)
  try h.write(gui, claudeInput, mode: 0o640)
  let settings = try h.settings(environment: paths)
  let preview = try settings.preview(both, proxy: h.proxy)
  let port = try #require(h.proxy.port)
  let local = "http://127.0.0.1:\(port)"
  #expect(preview.rows.map(\.path) == [cli, gui].map { h.path.appendingPathComponent($0).path })
  #expect(preview.rows.map(\.dialect) == ["responses", "anthropic"])
  #expect(preview.rows.map(\.endpoint) == [local + "/v1", local])
  #expect(preview.rows.map(\.login) == [login, login])
  for row in preview.rows {
    #expect(row.notices.contains { $0.contains("retries") })
  }
  #expect(!String(reflecting: preview).contains("ixl_"))
  #expect(!String(reflecting: preview).contains("fixture-only"))
  #expect(try h.files.read(ConfigurationFiles.journal) == nil)
  #expect(try h.files.read(cli)?.bytes == codexInput)
  #expect(try h.files.read(gui)?.bytes == claudeInput)
  try settings.apply(preview, proxy: h.proxy)
  let state = try settings.status()
  #expect(state.port == port)
  #expect(state.configured == both)
  #expect(state.changed.isEmpty)
  #expect(state.needsReview.isEmpty)
  #expect(!state.pendingRecovery)
  let sealed = try #require(try h.files.read(ConfigurationFiles.journal))
  #expect(sealed.mode == 0o600)
  #expect(sealed.bytes.range(of: Data("fixture-only".utf8)) == nil)
  let codex = try #require(try h.files.read(cli))
  let claude = try #require(try h.files.read(gui))
  #expect(codex.mode == 0o600 && claude.mode == 0o600)
  for doc in [codex, claude] { #expect(doc.bytes.range(of: Data("ixk_".utf8)) == nil) }
  let toml = String(decoding: codex.bytes, as: UTF8.self)
  #expect(toml.contains("# keep ☕\r\n"))
  #expect(toml.contains("model = \"example-coding\""))
  #expect(toml.contains("model_provider = \"ixway\""))
  #expect(toml.contains("[projects.test]\r\ntrust_level = \"trusted\""))
  #expect(toml.contains("base_url = \"\(local)/v1\""))
  #expect(toml.contains("wire_api = \"responses\""))
  #expect(toml.contains("requires_openai_auth = \(login == .client)"))
  #expect(toml.contains("supports_websockets = false"))
  let provider = try #require(toml.components(separatedBy: "[model_providers.ixway]\r\n").last)
  #expect(provider.contains("request_max_retries = 0\r\n"))
  #expect(provider.contains("stream_max_retries = 0\r\n"))
  #expect(toml.contains(h.identity.token(.codex)))
  #expect(!toml.contains(h.identity.token(.claudeCode)))
  let root = try CheckedJSON.object(claude.bytes)
  let env = try #require(root["env"] as? [String: String])
  #expect(root["permissions"] as? [String: [String]] == ["deny": ["Read(example)"]])
  #expect(env["ANTHROPIC_BASE_URL"] == local)
  #expect(env["ANTHROPIC_MODEL"] == "example-writing")
  #expect(env["CLAUDE_CODE_MAX_RETRIES"] == "0")
  #expect(env["CLAUDE_CODE_DISABLE_NONSTREAMING_FALLBACK"] == "1")
  let key = h.identity.token(.claudeCode)
  #expect(
    env["ANTHROPIC_CUSTOM_HEADERS"]
      == "X-Other: keep\nx-ixway-key: \(key)\nx-ixway-harness: claude-code")
  #expect(env["ANTHROPIC_AUTH_TOKEN"] == (login == .client ? nil : key))
  #expect(env["ANTHROPIC_API_KEY"] == (login == .client ? "fixture-only" : ""))
  h.proxy.stop()
  let identity = try LocalIdentity(keyID: h.id, scope: h.identity.scope, store: h.store)
  let restarted = LoopbackProxy(identity: identity, issuer: NoIssuer())
  defer { restarted.stop() }
  let reopened = try ToolConfigurations(
    identity: identity, home: h.path, environment: paths, managedPaths: [:])
  try restarted.start(port: #require(try reopened.status().port))
  #expect(restarted.port == port)
  try reopened.apply(reopened.preview(both, proxy: restarted), proxy: restarted)
  try reopened.disconnect([.codex])
  #expect(try h.files.read(cli) == FileImage(codexInput, mode: 0o644))
  #expect(try reopened.status().configured == [.claudeCode])
  try reopened.disconnect([.claudeCode])
  #expect(try h.files.read(gui) == FileImage(claudeInput, mode: 0o640))
  #expect(try h.files.read(ConfigurationFiles.journal) == nil)
  #expect(try reopened.status().port == nil)
}

@Test func manualDirectAccessIsExplicitAndIndependentOfTheListener() throws {
  let h = try ToolHome()
  h.proxy.stop()
  let settings = try h.settings()
  #expect(throws: ProxyError.stopped) { try settings.preview(both, proxy: h.proxy) }
  for tool in both {
    let route = try settings.manual(tool)
    #expect(route.endpoint == "https://gateway.example" + (tool == .codex ? "/v1" : ""))
    #expect(route.model == testRules[tool]?.model)
    #expect(!route.instructions.contains("ixl_"))
    #expect(!route.instructions.contains("ixk_"))
  }
  #expect(try FileManager.default.contentsOfDirectory(atPath: h.path.path).isEmpty)
}

@Test func previewRechecksChangesAndDisconnectPreflightsBothFiles() throws {
  let h = try ToolHome()
  let settings = try h.settings()
  let preview = try settings.preview(both, proxy: h.proxy)
  try h.write(claudePath, claudeInput)
  #expect(throws: ProxyError.configurationChanged) { try settings.apply(preview, proxy: h.proxy) }
  #expect(try h.files.read(codexPath) == nil)
  let fresh = try settings.preview(both, proxy: h.proxy)
  try settings.apply(fresh, proxy: h.proxy)
  #expect(throws: ProxyError.configurationChanged) { try settings.apply(fresh, proxy: h.proxy) }
  let installed = try #require(try h.files.read(claudePath))
  try h.write(claudePath, installed.bytes + Data("\n".utf8))
  #expect(try settings.status().changed == [.claudeCode])
  #expect(throws: ProxyError.configurationChanged) { try settings.disconnect(both) }
  #expect(try h.files.read(codexPath) != nil)
  try h.write(claudePath, installed.bytes)
  try settings.disconnect(both)
  #expect(try h.files.read(codexPath) == nil)
  #expect(try h.files.read(claudePath)?.bytes == claudeInput)
}

@Test func interruptedWriteRecoversOnlyAfterEveryFileMatches() throws {
  let h = try ToolHome()
  try h.write(codexPath, codexInput, mode: 0o640)
  let journal = ConfigurationJournal(files: h.files, identity: h.identity)
  let previous = try h.files.read(codexPath)
  let changed = FileImage(Data("model = \"new\"\n".utf8))
  let changes = [
    FileChange(path: codexPath, before: previous, after: changed),
    FileChange(path: claudePath, before: nil, after: FileImage(claudeInput)),
  ]
  try h.files.locked {
    _ = try journal.prepare(changes, current: journal.load())
    try h.files.replace(codexPath, with: changed, expecting: previous?.fingerprint)
    // Simulate process loss here, before the second write or final commit.
  }
  let reopened = try h.settings()
  #expect(try reopened.status().pendingRecovery)
  #expect(throws: ProxyError.recoveryRequired) { try reopened.preview(both, proxy: h.proxy) }
  #expect(throws: ProxyError.recoveryRequired) { try reopened.disconnect(both) }
  let independent = Data(#"{"user_edit":true}"#.utf8)
  try h.write(claudePath, independent)
  #expect(throws: ProxyError.configurationChanged) { try reopened.recover() }
  #expect(try h.files.read(codexPath) == changed)
  #expect(try h.files.read(claudePath)?.bytes == independent)
  try h.files.replace(claudePath, with: nil, expecting: FileImage(independent).fingerprint)
  #expect(try reopened.recover())
  #expect(try !reopened.recover())
  #expect(try !reopened.status().pendingRecovery)
  #expect(try h.files.read(codexPath) == previous)
  #expect(try h.files.read(claudePath) == nil)
}

@Test func wrongIdentityOrCorruptBackupNeverOverwritesAnInstallation() throws {
  let h = try ToolHome()
  let settings = try h.settings()
  try settings.apply(settings.preview(both, proxy: h.proxy), proxy: h.proxy)
  let original = try #require(try h.files.read(ConfigurationFiles.journal))
  let installed = try h.files.read(codexPath)
  let newIdentity = try LocalIdentity(
    keyID: UUID(), scope: h.identity.scope, store: h.store, create: true)
  let wrong = try ToolConfigurations(
    identity: newIdentity, home: h.path, environment: [:], managedPaths: [:])
  #expect(throws: ProxyError.recoveryRequired) { try wrong.disconnect(both) }
  var corrupted = original.bytes
  corrupted[0] ^= 1
  try h.write(ConfigurationFiles.journal, corrupted)
  #expect(throws: ProxyError.recoveryRequired) { try settings.recover() }
  #expect(try h.files.read(codexPath) == installed)
  try h.write(ConfigurationFiles.journal, original.bytes)
  try settings.disconnect(both)
  #expect(try h.files.read(codexPath) == nil)
  #expect(try h.files.read(claudePath) == nil)
}

@Test func unsafePathsAndConcurrentWritersAreRejected() throws {
  let h = try ToolHome()
  for path in [
    "../elsewhere", "~/../elsewhere", "relative", h.path.deletingLastPathComponent().path,
  ] {
    let settings = try h.settings(environment: ["CODEX_HOME": path])
    #expect(throws: ProxyError.unsafePath) { try settings.preview([.codex], proxy: h.proxy) }
  }
  let settings = try h.settings()
  try h.write("alternate/config.toml", codexInput)
  let fm = FileManager.default
  let target = h.path.appendingPathComponent("alternate")
  try fm.createSymbolicLink(at: h.path.appendingPathComponent(".codex"), withDestinationURL: target)
  #expect(throws: ProxyError.unsafePath) { try settings.preview([.codex], proxy: h.proxy) }
  try fm.removeItem(at: h.path.appendingPathComponent(".codex"))
  try fm.createDirectory(
    at: h.path.appendingPathComponent(".codex"), withIntermediateDirectories: false)
  try fm.linkItem(
    at: target.appendingPathComponent("config.toml"), to: h.path.appendingPathComponent(codexPath))
  #expect(throws: ProxyError.unsafePath) { try settings.preview([.codex], proxy: h.proxy) }
  try h.files.locked {
    _ = #expect(throws: ProxyError.busy) { try settings.recover() }
  }
}

@Test func higherPriorityOverridesAreRecheckedBeforeApply() throws {
  let h = try ToolHome()
  for name in [
    "OPENAI_BASE_URL", "CODEX_PROFILE", "ANTHROPIC_MODEL", "ANTHROPIC_CUSTOM_HEADERS",
    "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_MAX_RETRIES",
    "CLAUDE_CODE_DISABLE_NONSTREAMING_FALLBACK", "CLAUDE_CODE_RETRY_WATCHDOG",
    "CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST", "CLAUDE_CODE_USE_ANTHROPIC_AWS",
    "CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD", "CLAUDE_CODE_USE_MANTLE",
  ] {
    let settings = try h.settings(environment: [name: "example"])
    #expect(throws: ProxyError.overrideDetected) { try settings.preview(both, proxy: h.proxy) }
  }
  let project = h.path.appendingPathComponent("project", isDirectory: true)
  let projectSettings = try h.settings(project: project)
  let preview = try projectSettings.preview(both, proxy: h.proxy)
  try h.write("project/.claude/settings.local.json", Data("{}".utf8))
  #expect(throws: ProxyError.overrideDetected) {
    try projectSettings.apply(preview, proxy: h.proxy)
  }
  let managed = try h.settings(managed: [
    .claudeCode: [project.appendingPathComponent(".claude/settings.local.json")]
  ])
  #expect(throws: ProxyError.overrideDetected) { try managed.preview(both, proxy: h.proxy) }
  #expect(try h.files.read(codexPath) == nil)
  #expect(try h.files.read(claudePath) == nil)
}

@Test func consistentRetrySettingsCanBeReviewedAndRestored() throws {
  let h = try ToolHome()
  let vars = [
    "CLAUDE_CODE_MAX_RETRIES": "0", "CLAUDE_CODE_DISABLE_NONSTREAMING_FALLBACK": "1",
  ]
  let original = try JSONSerialization.data(
    withJSONObject: ["env": vars], options: [.prettyPrinted])
  try h.write(claudePath, original)
  let settings = try h.settings(environment: vars)
  let preview = try settings.preview([.claudeCode], proxy: h.proxy)
  try settings.apply(preview, proxy: h.proxy)
  try settings.disconnect([.claudeCode])
  #expect(try h.files.read(claudePath)?.bytes == original)
}

@Test func conflictingOrMalformedFilesAreLeftAlone() throws {
  let h = try ToolHome()
  let settings = try h.settings()
  for entry in [
    "[model_providers.ixway]", "[ model_providers . 'ixway' . nested ]", "profile = \"work\"",
    "model = \"a\"\nmodel = \"b\"", "model_providers.ixway = 7", "model = 3", "model = \"",
    "a = 2\n[a]", "broken", "model = \"\"\"\ntext\n\"\"\"",
  ] {
    try h.write(codexPath, Data(entry.utf8))
    #expect(throws: ProxyError.self) { try settings.preview([.codex], proxy: h.proxy) }
    #expect(try h.files.read(codexPath)?.bytes == Data(entry.utf8))
  }
  for entry in [
    #"{"env":1}"#, #"{"model":"different"}"#, #"{"env":{},"env":{}}"#,
    #"{"env":{"ANTHROPIC_CUSTOM_HEADERS":0}}"#,
    #"{"env":{"CLAUDE_CODE_MAX_RETRIES":"4"}}"#,
    #"{"env":{"CLAUDE_CODE_DISABLE_NONSTREAMING_FALLBACK":"0"}}"#,
    #"{"env":{"CLAUDE_CODE_RETRY_WATCHDOG":"1"}}"#,
    #"{"fallbackModel":"other"}"#,
    #"{"env":{"CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST":"1"}}"#,
    #"{"env":{"CLAUDE_CODE_USE_ANTHROPIC_AWS":"1"}}"#,
    #"{"env":{"CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD":"1"}}"#,
    #"{"env":{"CLAUDE_CODE_USE_MANTLE":"1"}}"#,
    #"{"env":{"ANTHROPIC_CUSTOM_HEADERS":"X-IXWAY-KEY: stale"}}"#, "null", "[]", "{",
  ] {
    try h.write(claudePath, Data(entry.utf8))
    #expect(throws: ProxyError.self) { try settings.preview([.claudeCode], proxy: h.proxy) }
    #expect(try h.files.read(claudePath)?.bytes == Data(entry.utf8))
  }
  #expect(try h.files.read(ConfigurationFiles.journal) == nil)
}
