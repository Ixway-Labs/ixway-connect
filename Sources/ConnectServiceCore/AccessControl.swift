import Foundation

/// No shell, paths or credentials are accepted. The helper holds the actual
/// file review and rechecks it before applying a confirmed change.
public enum AccessCommand: Codable, Sendable {
  case inspect, retrySession
  case signIn(String)
  case cancel, start, stop
  case review([String])
  case apply(UUID)
  case restore([String])
  case recover
  case diagnose, rotate, revoke, forget
}

public enum ConnectionIssue: String, Codable, Sendable, Error {
  case origin, unavailable, interrupted, denied, expired, invalidGrant, uncertain, busy
  case keychain, listener, conflict, pendingRecovery, invalidReview, service, mustRestore,
    wrongScope, noTools, stale, removalPending

  public var message: String {
    switch self {
    case .origin: "Enter the exact HTTPS address of your gateway without a path or trailing slash."
    case .unavailable:
      "Check your connection, gateway address and certificate trust. No alternate route was used."
    case .interrupted: "Browser sign-in ended. Start again when you’re ready."
    case .denied: "Access was declined. No tool settings changed."
    case .expired: "The sign-in window or grant expired. Start a new sign-in."
    case .invalidGrant:
      "The gateway declined access. Review your personal connections in the browser."
    case .uncertain:
      "A credential change could not be confirmed. Revoke the connection in your browser before signing in again."
    case .busy: "Another change is in progress."
    case .keychain:
      "Unlock your login Keychain and check that Ixway Connect is signed and installed."
    case .listener:
      "The local port is unavailable. Stop the conflicting listener or restore the tool settings."
    case .conflict:
      "A tool setting, policy or file changed. Review it before continuing. Your changes were preserved."
    case .removalPending:
      "Local removal is incomplete. Unlock Keychain and retry before removing the login item."
    case .pendingRecovery:
      "A previous settings change was interrupted. Recover it before continuing."
    case .invalidReview: "Your review expired or changed. Preview the files again."
    case .service: "Start the background service and allow it in Login Items."
    case .mustRestore: "Restore connected tools before removing local access."
    case .wrongScope:
      "The approved project or tool selection changed. Restore your tools and sign in again."
    case .noTools: "Choose at least one authorized tool."
    case .stale: "The saved credential is no longer usable. Check the connection in your browser."
    }
  }
}

public struct ToolSummary: Codable, Identifiable, Sendable {
  public let id: String
  public let model: String
  public let login: String
  public let configured: Bool
  public let changed: Bool
  public let remoteEndpoint: String
  public let instructions: String
  public let lastResponse: Date?
  public let needsReview: Bool?

  package init(
    id: String, model: String, login: String, configured: Bool,
    changed: Bool, remoteEndpoint: String, instructions: String, lastResponse: Date?,
    needsReview: Bool? = nil
  ) {
    self.id = id
    self.model = model
    self.login = login
    self.configured = configured
    self.changed = changed
    self.remoteEndpoint = remoteEndpoint
    self.instructions = instructions
    self.lastResponse = lastResponse
    self.needsReview = needsReview
  }
}

public struct ReviewRow: Codable, Sendable, Identifiable {
  public let id: String
  public let file: String
  public let endpoint: String
  public let notices: [String]
  package init(id: String, file: String, endpoint: String, notices: [String]) {
    self.id = id
    self.file = file
    self.endpoint = endpoint
    self.notices = notices
  }
}

/// Only sign-in returns a launch URL. It contains a challenge, never a verifier.
public struct AccessView: Codable, Sendable {
  public package(set) var issue: ConnectionIssue?
  public package(set) var browserURL: URL?
  public package(set) var awaitingBrowser = false
  public package(set) var origin: String?
  public package(set) var project: String?
  public package(set) var projectID: UUID?
  public package(set) var expires: Date?
  public package(set) var grantExpires: Date?
  public package(set) var traces = false
  public package(set) var state = AccessState.signedOut
  public package(set) var port: UInt16?
  public package(set) var recovery = false
  public package(set) var reachable: Bool?
  public package(set) var tools: [ToolSummary] = []
  public package(set) var reviewID: UUID?
  public package(set) var review: [ReviewRow] = []
  /// A failed sign-in may have issued a grant even if local cleanup succeeded.
  public package(set) var unconfirmedSignIn: Bool?
  public package(set) var revoked = false
  public package(set) var credentialMissing = false
  public package(set) var canUnregister = false
  public package(set) var operationPending = false

  public init(issue: ConnectionIssue? = nil) { self.issue = issue }
}
