import ConnectServiceCore
import ServiceManagement
import SwiftUI

// These flags control the UI. The service owns authorization.
// A short-lived credential can still be renewed until the grant itself expires.
extension AccessView {
  var grantExpired: Bool { grantExpires.map { $0 <= .now } ?? false }

  var offersProxySetup: Bool {
    project != nil && !revoked && !credentialMissing && !recovery && !grantExpired
  }

  var canReviewTools: Bool { offersProxySetup && port != nil && !operationPending }
  var canApplyReview: Bool { canReviewTools && reviewID != nil }
}

extension Dashboard {
  var accessProblem: String? {
    if let error = model.serviceError { return error }
    if access.project != nil && access.grantExpired && !access.revoked && !access.credentialMissing
      && (access.issue == nil || access.issue == .expired)
    {
      return
        "Gateway access expired. In Service, restore any connected tools and remove local access. Then sign in again."
    }
    return access.issue?.message
  }

  @ViewBuilder var messages: some View {
    if access.unconfirmedSignIn == true && (access.issue != .uncertain || model.serviceError != nil)
    {
      Label(
        "An earlier sign-in may still be active at the gateway. Check Personal connections in your browser and revoke any unused access.",
        systemImage: "exclamationmark.triangle"
      )
      .padding(12).background(Color.orange.opacity(0.13), in: RoundedRectangle(cornerRadius: 10))
    }
    if let problem = accessProblem {
      Label(problem, systemImage: "exclamationmark.triangle")
        .padding(12).background(Color.orange.opacity(0.13), in: RoundedRectangle(cornerRadius: 10))
    } else if let feedback = model.feedback {
      Label(feedback, systemImage: "checkmark.circle")
        .padding(12).background(Color.green.opacity(0.11), in: RoundedRectangle(cornerRadius: 10))
    }
  }

  var setup: some View {
    VStack(alignment: .leading, spacing: 12) {
      if model.requiresApproval || model.unavailable {
        if model.registered && model.unavailable {
          heading("Reconnect to the service")
          Text(
            "The background service is enabled but did not respond. Choose Check status to retry. If it remains unavailable, check Login Items in System Settings."
          )
        } else {
          heading("Allow the background service")
          Text(
            "Open System Settings → General → Login Items & Extensions. Allow Ixway Connect to run in the background. Return here to check the service."
          )
        }
        Button("Open Login Items") { SMAppService.openSystemSettingsLoginItems() }
          .buttonStyle(.borderedProminent)
      } else {
        heading("Connect your tools")
        Text(
          "Use Codex and Claude Code with your project at Ixway. Keep your existing settings until you review and approve changes."
        )
        GroupBox {
          VStack(alignment: .leading, spacing: 11) {
            Label("Runs at login for your account", systemImage: "person.crop.circle")
            Label("Keeps your gateway credentials in Keychain", systemImage: "key")
            Label("Listens only on this Mac", systemImage: "lock.shield")
          }.padding(6).frame(maxWidth: .infinity, alignment: .leading)
        }
        Text("Enable the local service to start. You can remove it under Service.")
        Button("Enable background service") { model.register(true) }
          .buttonStyle(.borderedProminent).controlSize(.large)
      }
      Text("Hardware sharing is optional and stays off.").foregroundStyle(.secondary)
    }
  }

  var signIn: some View {
    VStack(alignment: .leading, spacing: 12) {
      if access.issue == .removalPending {
        finishRemoval
      } else if access.issue == .keychain && !access.canUnregister {
        heading("Reopen saved access")
        Text(
          "Unlock Keychain and retry the saved connection. Your settings have not been replaced.")
        Button("Retry saved access") { model.send(.retrySession) }
      } else if access.awaitingBrowser {
        heading("Complete sign-in in your browser")
        Text(
          "Check the address, project and models before approving. If the browser is on another machine, cancel and start again on this Mac."
        )
        Text(access.origin ?? "").font(.body.monospaced()).textSelection(.enabled)
        Button("Cancel sign-in") { model.send(.cancel) }.keyboardShortcut(.cancelAction)
      } else {
        heading("Sign in to Ixway")
        Text(
          "Use your organization’s gateway address. Your browser will open to confirm your identity and select a project."
        )
        VStack(alignment: .leading, spacing: 4) {
          Text("Gateway address").accessibilityHidden(true)
          TextField(
            "Gateway address", text: $model.url, prompt: Text(verbatim: "https://gateway.example")
          )
          .textFieldStyle(.roundedBorder).controlSize(.large)
          .accessibilityLabel("Gateway address")
          .onSubmit { if !model.url.isEmpty { model.send(.signIn(model.url)) } }
        }
        Button("Continue in browser", systemImage: "arrow.up.right.square") {
          model.send(.signIn(model.url))
        }
        .buttonStyle(.borderedProminent).controlSize(.large)
        .disabled(model.url.isEmpty)
        Text(
          "Model requests may use your project budget. You can decline trace uploads and hardware sharing."
        )
        .foregroundStyle(.secondary)
      }
      if let origin = access.origin { personal(origin) }
    }
  }

  var finishRemoval: some View {
    VStack(alignment: .leading, spacing: 8) {
      heading("Finish removing local access")
      Text(
        "This removes credentials from this Mac only. Check Personal connections in the browser to revoke gateway access."
      )
      Button("Retry local removal") { model.send(.forget) }
    }
  }

  func personal(_ origin: String) -> some View {
    Group {
      if let site = URL(string: origin + "/me/connect"), site.scheme == "https" {
        Link("Personal connections in browser", destination: site)
      }
    }
  }

  @ViewBuilder var connection: some View {
    VStack(alignment: .leading, spacing: 9) {
      heading(access.project ?? "Your project")
      Text(access.origin ?? "").textSelection(.enabled)
      if let id = access.projectID {
        Text(id.uuidString.lowercased()).font(.caption.monospaced()).textSelection(.enabled)
          .foregroundStyle(.secondary)
      }
      if let grant = access.grantExpires {
        if access.grantExpired {
          Text("Grant expired \(grant.formatted())")
        } else {
          Text("Renewable until \(grant.formatted())")
        }
      }
      if let expiry = access.expires {
        if expiry <= .now {
          Text("Credential expired \(expiry.formatted())")
        } else {
          Text("Credential expires \(expiry.formatted())")
        }
      }
      Text(
        access.expires == nil
          ? "Check trace permission in the browser"
          : access.traces ? "Trace permission granted" : "Trace permission off"
      )
      .foregroundStyle(.secondary)
      if let port = access.port {
        Text(verbatim: "127.0.0.1:\(port)").font(.body.monospaced())
      }
      if access.port != nil || access.offersProxySetup {
        HStack {
          if access.port != nil {
            Button("Stop proxy") { model.send(.stop) }
          } else {
            Button("Start proxy") { model.send(.start) }
          }
          if access.offersProxySetup {
            Button("Run doctor") { model.send(.diagnose) }
              .disabled(access.port == nil)
            Button("Renew") { model.send(.rotate) }
          }
        }
      }
      if access.offersProxySetup {
        Text(
          "Doctor checks each model through the local proxy without generating text. It can renew expiring access."
        )
        .font(.callout).foregroundStyle(.secondary)
      } else if access.credentialMissing {
        Label(
          "Local credential missing. Check the grant in Personal connections.",
          systemImage: "key.slash")
      } else if access.revoked {
        Label("Gateway access revoked", systemImage: "lock.slash")
      }
    }
    Divider()
    if access.recovery {
      Text("Recover the interrupted settings change before starting the proxy.")
      Button("Recover settings") { model.send(.recover) }
    } else {
      tools
    }
    if let origin = access.origin { personal(origin) }
  }

  @ViewBuilder var service: some View {
    if !model.registered || model.unavailable {
      setup
    } else {
      if access.issue == .removalPending { finishRemoval }
      heading("Background service")
      Text(
        "The local proxy continues running when you quit the app. Stopping it interrupts requests. Tools stay pointed at this Mac until disconnected."
      )
      if access.awaitingBrowser {
        Button("Cancel sign-in") { model.send(.cancel) }
      }
      if access.project != nil {
        if let origin = access.origin {
          Text(origin).textSelection(.enabled)
          personal(origin)
        }
        if !access.revoked && !access.credentialMissing {
          Button("Revoke gateway access…", role: .destructive) { decision = .revoke }
        }
        let connected = access.tools.filter(\.configured).map(\.id)
        if !connected.isEmpty && !access.recovery {
          Button("Restore connected tools…") { decision = .restore(connected) }
        }
        if access.recovery { Button("Recover settings") { model.send(.recover) } }
        Button("Remove local access…", role: .destructive) { decision = .forget }
          .disabled(!connected.isEmpty || access.recovery)
      }
      Divider()
      heading("Uninstall")
      Text(
        "Revoke the grant if you no longer need it. Restore each tool, remove local access, then remove the login item. Quit the app and move it to the Trash."
      )
      Button("Remove login item…", role: .destructive) { decision = .unregister }
        .disabled(
          !model.serviceKnown || !access.canUnregister)
    }
  }
}

func heading(_ text: String) -> some View {
  Text(text).font(.title2.weight(.semibold)).accessibilityAddTraits(.isHeader)
}
