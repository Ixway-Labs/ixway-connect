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
  view.state = .ready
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

private func tool(
  _ id: String, needsReview: Bool? = nil, configured: Bool = true, changed: Bool = false
) -> ToolSummary {
  ToolSummary(
    id: id, model: "example", login: "gateway", configured: configured, changed: changed,
    remoteEndpoint: "https://gateway.example", instructions: "", lastResponse: nil,
    needsReview: needsReview)
}

@Test func startingWaitsForEveryOlderToolButRenewalStaysAvailable() {
  var view = AccessView()
  view.project = "Example"
  view.expires = .now.addingTimeInterval(-60)
  view.grantExpires = .now.addingTimeInterval(3600)
  let claude = tool("claude-code", needsReview: true)
  view.tools = [tool("codex", needsReview: true), claude]
  #expect(view.offersProxySetup)
  #expect(!view.canStartProxy)
  #expect(view.retryGuidance?.contains("Codex and Claude Code") == true)

  let restored = tool("codex", needsReview: false, configured: false)
  view.tools = [restored, claude]
  #expect(!view.canStartProxy)
  #expect(!view.canReviewTools)
  #expect(view.retryGuidance?.contains("Claude Code") == true)
  #expect(view.retryGuidance?.contains("Codex") == false)

  view.tools = [restored, tool("claude-code", needsReview: false, configured: false)]
  #expect(view.canStartProxy)
  #expect(!view.canReviewTools)
  #expect(view.retryGuidance == nil)
  view.operationPending = true
  #expect(!view.canStartProxy)
  view.operationPending = false
  view.port = 46785
  view.state = .ready
  #expect(!view.canStartProxy)
  #expect(view.canReviewTools)
}

@Test func olderSettingsBlockAnOpenReviewIndependentlyOfOtherChanges() {
  var view = AccessView()
  view.project = "Example"
  view.grantExpires = .now.addingTimeInterval(3600)
  view.port = 46785
  view.state = .ready
  view.reviewID = UUID()
  view.tools = [tool("codex", changed: true), tool("claude-code", needsReview: false)]
  #expect(view.canApplyReview)
  view.tools[1] = tool("claude-code", needsReview: true)
  #expect(!view.canReviewTools)
  #expect(!view.canApplyReview)
  #expect(view.retryGuidance?.contains("start") == false)
  #expect(view.toolsToRestore.map(\.id) == ["claude-code"])
}

@MainActor @Test func retryGuidanceRespectsAccessLossRecoveryAndFileConflicts() {
  let model = AccessModel()
  model.registered = true
  model.view.project = "Example"
  model.view.grantExpires = .now.addingTimeInterval(3600)
  model.view.issue = .conflict
  model.view.tools = [tool("codex", needsReview: true)]
  let dashboard = Dashboard(model: model)
  #expect(dashboard.accessProblem?.contains("lost response") == true)
  model.view.revoked = true
  #expect(dashboard.accessProblem?.contains("revoked") == true)
  model.view.revoked = false
  model.view.credentialMissing = true
  #expect(dashboard.accessProblem == ConnectionIssue.stale.message)
  model.view.credentialMissing = false
  for flag in [\AccessView.revoked, \.credentialMissing, \.recovery] {
    model.view[keyPath: flag] = true
    #expect(!model.view.canStartProxy)
    #expect(model.view.retryGuidance == nil)
    model.view[keyPath: flag] = false
  }
  model.view.grantExpires = .now
  #expect(!model.view.canStartProxy)
  #expect(model.view.retryGuidance == nil)
  #expect(dashboard.accessProblem?.contains("restore") == true)
  model.view.tools = [tool("codex", needsReview: true, changed: true)]
  #expect(dashboard.accessProblem == ConnectionIssue.conflict.message)
}

@MainActor @Test func reviewHeadingNamesOnlyTheFilesBeingApproved() {
  let model = AccessModel()
  model.view.tools = [tool("codex"), tool("claude-code")]
  let changes = Changes(model: model)
  #expect(changes.title == "Review local settings")
  model.view.review = [
    ReviewRow(id: "claude-code", file: "settings.json", endpoint: "", notices: [])
  ]
  #expect(changes.title == "Review Claude Code")
  model.view.review.append(ReviewRow(id: "codex", file: "config.toml", endpoint: "", notices: []))
  #expect(changes.title == "Review Claude Code and Codex")
}

@MainActor @Test func aSavedProjectAloneCannotEstablishGrantReadiness() {
  let model = AccessModel()
  model.registered = true
  model.view.project = "Example"
  model.view.origin = "https://gateway.example"
  let dashboard = Dashboard(model: model)
  for issue in [ConnectionIssue.uncertain, .wrongScope, .keychain] {
    model.view.issue = issue
    #expect(!model.view.grantExpired)
    #expect(!model.view.hasLocalGrant)
    #expect(!model.view.offersProxySetup)
    #expect(!model.view.canStartProxy)
    #expect(dashboard.accessProblem?.contains("browser") == true)
  }
  #expect(dashboard.accessProblem?.contains("Unlock") == true)
  model.view.issue = .uncertain
  #expect(dashboard.accessProblem?.contains("Revoke") == true)
  model.view.tools = [tool("codex", needsReview: true)]
  model.view.issue = .conflict
  #expect(model.view.retryGuidance == nil)
  #expect(dashboard.accessProblem?.contains("browser") == true)
  model.view.tools = []
  model.view.port = 46786
  model.view.state = .ready
  model.view.reviewID = UUID()
  #expect(!model.view.canReviewTools)
  #expect(!model.view.canApplyReview)
}

@Test func onlyAReadyProxyCanStartAReviewButApplyCanRecheckTheRoute() {
  var view = AccessView()
  view.project = "Example"
  view.grantExpires = .now.addingTimeInterval(3600)
  view.expires = .now.addingTimeInterval(-60)
  view.port = 46787
  for state in [AccessState.offline, .signedOut] {
    view.state = state
    view.reviewID = nil
    #expect(view.offersProxySetup)
    #expect(!view.canStartProxy)
    #expect(!view.canReviewTools)
    #expect(!view.canApplyReview)
    view.reviewID = UUID()
    #expect(view.canApplyReview)
  }
  view.state = .ready
  #expect(view.canReviewTools)
  #expect(view.canApplyReview)
  view.port = nil
  view.state = .stopped
  #expect(!view.canReviewTools)
  #expect(!view.canApplyReview)
}
