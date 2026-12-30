import AppKit
import ConnectServiceCore
import ServiceManagement
import SwiftUI

public struct ConnectWindow: View {
  @ViewState private var model = AccessModel()
  public init() {}
  public var body: some View {
    Dashboard(model: model)
      .task { await model.monitor() }
  }
}

enum Page: String, CaseIterable {
  case access = "My tools"
  case share = "Share this Mac"
  case service = "Service"
}

enum Decision: Identifiable {
  case revoke, forget, unregister
  case restore([String])
  var id: String { title }
  var title: String {
    switch self {
    case .revoke: "Revoke gateway access"
    case .forget: "Remove local access"
    case .unregister: "Remove login item"
    case .restore(let ids):
      ids.count == 1 ? "Disconnect " + toolName(ids[0]) : "Disconnect all tools"
    }
  }
  var message: String {
    switch self {
    case .revoke:
      "This stops your proxy and revokes this connection, including any trace permission. You can still restore your settings."
    case .forget:
      "Your access credentials on this Mac will be deleted. This does not revoke a grant at the gateway. Check Personal connections in the browser."
    case .unregister:
      "The per-user service will stop and no longer run at login. You can then move Ixway Connect to the Trash."
    case .restore:
      "Restore the original files if they still match your last approved changes. Restart these tools afterward. Your gateway grant stays active unless revoked separately."
    }
  }
}

func toolName(_ name: String) -> String {
  switch name {
  case "claude-code": "Claude Code"
  case "codex": "Codex"
  default: "Unknown tool"
  }
}

struct Dashboard: View {
  @Bindable var model: AccessModel
  @ViewState var page: Page = .access
  @ViewState var decision: Decision?
  var access: AccessView { model.view }

  var body: some View {
    VStack(spacing: 0) {
      VStack(alignment: .leading, spacing: 16) {
        HStack(spacing: 12) {
          Image(systemName: "point.3.connected.trianglepath.dotted")
            .font(.system(size: 24, weight: .medium))
            .foregroundStyle(.white).frame(width: 46, height: 46)
            .background(
              LinearGradient(
                colors: [Color.indigo, Color.blue], startPoint: .topLeading,
                endPoint: .bottomTrailing), in: RoundedRectangle(cornerRadius: 12)
            )
            .accessibilityHidden(true)
          VStack(alignment: .leading, spacing: 3) {
            Text("Ixway Connect").font(.title2.bold())
            Text("Experimental build · Test accounts only").font(.callout).foregroundStyle(
              .secondary)
          }
          Spacer()
          if model.busy { ProgressView().controlSize(.small).accessibilityLabel("Working") }
        }
        Picker("Section", selection: $page) {
          ForEach(Page.allCases, id: \.self) { Text($0.rawValue) }
        }.pickerStyle(.segmented).labelsHidden()
      }.padding(20)
      Divider()
      ScrollView {
        VStack(alignment: .leading, spacing: 18) {
          if page != .share { messages }
          switch page {
          case .share: Sharing()
          case .service: service
          case .access:
            if !model.registered || model.unavailable {
              setup
            } else if access.project == nil {
              signIn
            } else {
              if access.issue == .expired {
                Text(
                  "Restore your tools and remove local access under Service, then sign in again.")
              } else if access.state == .signedOut && access.port != nil && access.issue == nil {
                Label(
                  "Check access with Doctor. If it passes, check the login in your tool.",
                  systemImage: "exclamationmark.triangle")
              }
              connection
            }
          }
        }
        .disabled(model.busy || access.operationPending)
        .frame(maxWidth: .infinity, alignment: .leading)
        .fixedSize(horizontal: false, vertical: true)
        .padding(20)
      }
      .id(page)
      Divider()
      HStack {
        Label(
          status,
          systemImage: model.registered && !model.unavailable ? "circle.inset.filled" : "circle"
        )
        .accessibilityLabel("Service status, \(status)")
        Spacer()
        if page != .share {
          Button("Check status", systemImage: "arrow.clockwise") {
            model.registration()
            if model.registered { model.send(.inspect) }
          }.buttonStyle(.borderless).keyboardShortcut("r").disabled(model.busy)
        }
      }.font(.callout).padding(.horizontal, 20).padding(.vertical, 11)
    }
    .background(Color(nsColor: .windowBackgroundColor))
    .sheet(isPresented: $model.reviewOpened) { Changes(model: model) }
    .alert(item: $decision) { item in
      Alert(
        title: Text(item.title + "?"), message: Text(item.message),
        primaryButton: .destructive(Text(item.title)) { confirm(item) }, secondaryButton: .cancel())
    }
  }

  var status: String {
    if model.requiresApproval { return "Approval needed" }
    if !model.registered { return "Service off" }
    if model.unavailable { return "Service unreachable" }
    if access.operationPending { return "Checking last action" }
    if access.awaitingBrowser { return "Waiting for browser" }
    if access.issue == .removalPending { return "Removal pending" }
    if access.project == nil {
      return access.unconfirmedSignIn == true || access.issue == .uncertain
        ? "Check access" : "Service on"
    }
    if access.revoked { return "Access revoked" }
    if access.credentialMissing { return "Credential missing" }
    if access.issue == .expired { return "Access expired" }
    if access.issue == .invalidGrant { return "Access declined" }
    if access.issue == .uncertain || access.issue == .wrongScope { return "Check access" }
    if access.port == nil { return "Proxy stopped" }
    // A tool request may have been rejected by its own provider login.
    if access.state == .signedOut { return "Check access" }
    if access.state == .offline || access.reachable == false { return "Gateway unavailable" }
    return "Proxy running"
  }

  private func confirm(_ item: Decision) {
    switch item {
    case .restore(let ids): model.send(.restore(ids))
    case .revoke: model.send(.revoke)
    case .forget: model.send(.forget)
    case .unregister: model.removeService()
    }
  }
}

// Select the SwiftUI property wrapper explicitly. Command Line Tools
// provide the wrapper even on SDKs that also declare a State macro.
typealias ViewState<Value> = SwiftUI.State<Value>
