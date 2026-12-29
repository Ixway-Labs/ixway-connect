import Foundation
import Security

public enum ServiceError: Error, Equatable {
  case untrustedIdentity
  case missingAccessGroup
  case unavailable
  case incompatible
  case invalidSecret
  case keychain(OSStatus)
}

/// Only signed app and helper processes on the same team may connect.
enum ServiceIdentity {
  static let app = "ai.ixway.connect"
  static let service = "ai.ixway.connect.service"

  static func currentTeam(for expectedIdentifier: String) throws -> String {
    guard geteuid() != 0,
      let task = SecTaskCreateFromSelf(nil),
      let identifier = SecTaskCopySigningIdentifier(task, nil) as? String,
      identifier == expectedIdentifier,
      let team = SecTaskCopyValueForEntitlement(
        task, "com.apple.developer.team-identifier" as CFString, nil
      ) as? String, valid(team)
    else { throw ServiceError.untrustedIdentity }
    return team
  }

  static func requirement(for identifier: String, team: String) throws -> String {
    guard valid(team), identifier == app || identifier == service else {
      throw ServiceError.untrustedIdentity
    }
    return "anchor apple generic and identifier \"\(identifier)\" "
      + "and certificate leaf[subject.OU] = \"\(team)\""
  }

  static func keychainGroup() throws -> String {
    let team = try currentTeam(for: service)
    let group = "\(team).\(service)"
    guard let task = SecTaskCreateFromSelf(nil),
      let groups = SecTaskCopyValueForEntitlement(
        task, "keychain-access-groups" as CFString, nil
      ) as? [String], groups == [group]
    else { throw ServiceError.missingAccessGroup }
    return group
  }

  private static func valid(_ team: String) -> Bool {
    team.utf8.count == 10
      && team.utf8.allSatisfy { (65...90).contains($0) || (48...57).contains($0) }
  }
}
