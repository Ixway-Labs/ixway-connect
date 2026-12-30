import ConnectServiceCore
import Foundation
import Testing

@testable import ConnectUI

@MainActor @Test func runningProxyReportsRejectedAccessWithoutAssumingRevocation() {
  let model = AccessModel()
  model.registered = true
  model.view.project = "Example"
  model.view.port = 46781
  model.view.reachable = true
  model.view.state = .signedOut

  #expect(Dashboard(model: model).status == "Check access")
  model.view.state = .offline
  #expect(Dashboard(model: model).status == "Gateway unavailable")
  model.view.state = .ready
  #expect(Dashboard(model: model).status == "Proxy running")
  model.view.port = nil
  model.view.state = .stopped
  #expect(Dashboard(model: model).status == "Proxy stopped")
  model.view.revoked = true
  #expect(Dashboard(model: model).status == "Access revoked")
}

@MainActor @Test func credentialsAndServiceStatusStayDistinct() {
  let model = AccessModel()
  model.registered = true
  model.view.project = "Example"
  model.view.port = 46782
  model.view.state = .ready
  model.view.issue = .expired
  #expect(Dashboard(model: model).status == "Access expired")
  model.view.issue = .uncertain
  #expect(Dashboard(model: model).status == "Check access")
  model.view.credentialMissing = true
  #expect(Dashboard(model: model).status == "Credential missing")
  model.unavailable = true
  #expect(Dashboard(model: model).status == "Service unreachable")
  model.registered = false
  #expect(Dashboard(model: model).status == "Service off")
}

@MainActor @Test func freshSignInAndLocalDisconnectDoNotInheritRevocation() {
  let model = AccessModel()
  model.registered = true
  model.view.project = "Previous"
  model.view.revoked = true
  #expect(Dashboard(model: model).status == "Access revoked")
  model.view = AccessView()
  #expect(Dashboard(model: model).status == "Service on")
  model.view.awaitingBrowser = true
  #expect(Dashboard(model: model).status == "Waiting for browser")
  model.view = AccessView()
  model.view.project = "New"
  model.view.state = .ready
  model.view.port = 46781
  #expect(Dashboard(model: model).status == "Proxy running")
  model.view.reachable = false
  #expect(Dashboard(model: model).status == "Gateway unavailable")
  model.view.reachable = true
  #expect(Dashboard(model: model).status == "Proxy running")
  model.view.port = nil
  model.view.state = .stopped
  model.view.issue = .invalidGrant
  #expect(Dashboard(model: model).status == "Access declined")
}

@MainActor @Test func localRemovalIsDistinctFromGatewayRevocation() {
  let model = AccessModel()
  model.registered = true
  model.view = AccessView(issue: .removalPending)
  #expect(Dashboard(model: model).status == "Removal pending")
  #expect(!model.view.revoked && !model.view.canUnregister)
}

@MainActor @Test func failedSignInCanLeaveAnUnconfirmedRemoteGrant() throws {
  let model = AccessModel()
  model.registered = true
  model.view = AccessView(issue: .uncertain)
  #expect(Dashboard(model: model).status == "Check access")
  model.view.issue = .removalPending
  model.view.unconfirmedSignIn = true
  #expect(Dashboard(model: model).status == "Removal pending")
  model.view.issue = nil
  let bytes = try JSONEncoder().encode(model.view)
  model.view = try JSONDecoder().decode(AccessView.self, from: bytes)
  #expect(model.view.unconfirmedSignIn == true && !model.view.revoked)
  #expect(Dashboard(model: model).status == "Check access")
}

@MainActor @Test func grantDeadlineIsIndependentOfTheRenewableCredential() {
  let model = AccessModel()
  model.registered = true
  model.view.project = "Example"
  model.view.port = 46783
  model.view.state = .ready
  model.view.reviewID = UUID()
  model.view.expires = .now.addingTimeInterval(-60)
  model.view.grantExpires = .now.addingTimeInterval(3600)
  let dashboard = Dashboard(model: model)

  #expect(!model.view.grantExpired)
  #expect(model.view.offersProxySetup)
  #expect(model.view.canReviewTools)
  #expect(model.view.canApplyReview)
  #expect(dashboard.status == "Proxy running")

  // The consent deadline can pass while the settings review is open.
  model.view.grantExpires = .now
  #expect(model.view.grantExpired)
  #expect(!model.view.offersProxySetup)
  #expect(!model.view.canReviewTools)
  #expect(!model.view.canApplyReview)
  #expect(dashboard.status == "Access expired")
  #expect(dashboard.accessProblem?.contains("restore") == true)
  model.view.port = nil
  #expect(!model.view.offersProxySetup)
  #expect(dashboard.status == "Access expired")
}

@MainActor @Test func recoveryAndConflictsKeepTheirOwnInstructionsAfterExpiry() {
  let model = AccessModel()
  model.registered = true
  model.view.project = "Example"
  model.view.grantExpires = .now.addingTimeInterval(-60)
  let dashboard = Dashboard(model: model)
  model.view.issue = .conflict
  #expect(dashboard.accessProblem == ConnectionIssue.conflict.message)
  model.view.issue = .pendingRecovery
  model.view.recovery = true
  #expect(dashboard.accessProblem == ConnectionIssue.pendingRecovery.message)
  #expect(!model.view.offersProxySetup)
  model.view.revoked = true
  #expect(dashboard.status == "Access revoked")
  model.serviceError = "Service did not reply."
  #expect(dashboard.accessProblem == model.serviceError)
}

@Test func toolReviewRequiresTheCurrentRunningConnection() {
  var view = AccessView()
  #expect(!view.offersProxySetup)
  view.project = "Example"
  view.grantExpires = .now.addingTimeInterval(3600)
  #expect(view.offersProxySetup)
  #expect(!view.canReviewTools)
  view.port = 46784
  #expect(view.canReviewTools)
  #expect(!view.canApplyReview)
  view.reviewID = UUID()
  #expect(view.canApplyReview)
  for flag in [\AccessView.revoked, \.credentialMissing, \.recovery, \.operationPending] {
    var blocked = view
    blocked[keyPath: flag] = true
    #expect(!blocked.canReviewTools)
    #expect(!blocked.canApplyReview)
  }
}
