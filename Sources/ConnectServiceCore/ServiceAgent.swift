import Foundation
import ServiceManagement

/// Use only from the containing app in response to a local owner action.
/// Unregistering stops the agent. Revoking a grant and restoring tool
/// configuration are independent operations owned by the access workflow.
@MainActor
public enum ServiceAgent {
  public static var status: SMAppService.Status { agent.status }

  public static func register() throws {
    _ = try ServiceIdentity.currentTeam(for: ServiceIdentity.app)
    if agent.status != .enabled { try agent.register() }
  }

  public static func unregister() throws {
    _ = try ServiceIdentity.currentTeam(for: ServiceIdentity.app)
    if agent.status != .notRegistered { try agent.unregister() }
  }

  private static var agent: SMAppService {
    SMAppService.agent(plistName: ServiceIdentity.service + ".plist")
  }
}
