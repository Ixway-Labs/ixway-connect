import AppKit
import ConnectServiceCore
import Foundation
import Observation
import ServiceManagement

@Observable @MainActor final class AccessModel {
  var url = ""
  var view = AccessView()
  var busy = false
  var registered = false
  var requiresApproval = false
  var unavailable = false
  var serviceKnown = false
  var serviceError: String?
  var feedback: String?
  var reviewOpened = false
  private var inspecting = false
  private var serial: UInt64 = 0

  func registration() {
    let status = ServiceAgent.status
    registered = status == .enabled
    requiresApproval = status == .requiresApproval
    if !registered {
      serviceKnown = false
      unavailable = false
      view = AccessView()
      reviewOpened = false
    }
  }

  func register(_ enable: Bool) {
    guard !busy else { return }
    serviceError = nil
    do {
      if enable {
        try ServiceAgent.register()
      } else {
        guard serviceKnown, !unavailable, view.canUnregister
        else {
          serviceError = "Finish disconnecting your tools and remove local access first."
          return
        }
        try ServiceAgent.unregister()
      }
    } catch {
      serviceError =
        "The background service needs a signed installation of Ixway Connect in Applications. Check Login Items in System Settings."
    }
    registration()
    if registered { send(.inspect) }
  }

  func removeService() {
    guard !busy, view.canUnregister else { return }
    busy = true
    Task {
      await request(.inspect, passive: false)
      busy = false
      if !unavailable && view.canUnregister { register(false) }
    }
  }

  func monitor() async {
    while !Task.isCancelled {
      if !busy {
        registration()
        if registered { await request(.inspect, passive: true) }
      }
      do {
        try await Task.sleep(for: view.awaitingBrowser ? .milliseconds(600) : .seconds(4))
      } catch { return }
    }
  }

  func send(_ command: AccessCommand) {
    guard !busy else { return }
    busy = true
    feedback = nil
    serviceError = nil
    Task {
      defer { busy = false }
      await request(command, passive: false)
    }
  }

  private func request(_ command: AccessCommand, passive: Bool) async {
    if passive {
      guard !inspecting else { return }
      inspecting = true
    }
    defer { if passive { inspecting = false } }
    serial &+= 1
    let id = serial
    let result = await Task.detached {
      try? ServiceClient.perform(command)
    }.value
    guard serial == id else { return }
    guard let result else {
      unavailable = true
      serviceKnown = false
      reviewOpened = false
      if !passive {
        serviceError =
          "The service did not confirm the action. Check the latest tool settings and gateway grant before retrying."
        await request(.inspect, passive: true)
      }
      return
    }
    unavailable = false
    serviceKnown = true
    view = result
    if result.reviewID == nil || result.operationPending { reviewOpened = false }
    if result.issue != nil || passive { return }
    switch command {
    case .signIn:
      guard let target = result.browserURL, NSWorkspace.shared.open(target) else {
        await request(.cancel, passive: false)
        serviceError = "Unable to open the browser. Select a default browser and try again."
        return
      }
    case .review: reviewOpened = result.reviewID != nil
    case .apply:
      feedback = "Saved the reviewed changes. Restart each tool, then verify a response below."
    case .restore: feedback = "Original settings restored. Restart the disconnected tools."
    case .diagnose: feedback = "All approved models matched. No text was generated."
    case .rotate: feedback = "Renewed access. Your local settings stayed the same."
    case .revoke: feedback = "Access revoked at the gateway. Restore each connected tool."
    case .forget: feedback = "Removed local access from this Mac."
    case .recover:
      feedback = "Recovered the settings transaction. Check your tools before restarting."
    default: break
    }
  }
}
