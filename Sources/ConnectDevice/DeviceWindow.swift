import AppKit
import ConnectDeviceControl
import ConnectPreview
import ConnectReport
import SwiftUI

typealias ViewState<Value> = SwiftUI.State<Value>

struct DeviceWindow: View {
  let model: DeviceController
  @ViewState private var budget = DeviceBudget()
  @ViewState private var runtimeInspection = LocalRuntimeInspection()
  @ViewState private var confirmRemoval = false
  @ViewState private var presentedRemoval: DeviceController.RemovalReview?
  @ViewState private var loaded = false
  @ViewState private var consent = false
  @ViewState private var inventoryConsent = false

  var body: some View {
    VStack(spacing: 0) {
      header
      Divider()
      ScrollViewReader { scroll in
        ScrollView {
          VStack(alignment: .leading, spacing: 16) {
            if let problem = presentedProblem {
              Label(problem.guidance, systemImage: "exclamationmark.triangle")
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(12).background(
                  Color.orange.opacity(0.14), in: RoundedRectangle(cornerRadius: 10)
                )
                .id("warning")
            }
            if model.idleStage != nil, let handoff = model.handoff {
              RuntimeControls(model: model).id(handoff.attempt)
            } else if let delivery = model.inventoryDelivery, model.handoff?.deploymentBound != true
            {
              inventoryDelivery(delivery)
            }
            if let handoff = model.handoff {
              session(handoff)
            } else if let review = model.review {
              challenge(review)
            } else if model.active {
              Text("Preparing a separate worker identity and checking the gateway…")
            } else {
              setup
            }
          }
          .frame(maxWidth: .infinity, alignment: .leading)
          .padding(20)
          .id("top")
        }
        .onChange(of: presentedProblem) { _, issue in if issue != nil { scroll.scrollTo("warning") }
        }
        .onChange(of: model.active) { _, _ in
          consent = false
          inventoryConsent = false
          scroll.scrollTo("top", anchor: .top)
        }
        .onChange(of: model.handoff != nil) { _, _ in scroll.scrollTo("top", anchor: .top) }
        .onChange(of: model.idleStage != nil) { _, queued in
          if queued { scroll.scrollTo("top", anchor: .top) }
        }
        .onChange(of: model.inventoryDelivery) { _, delivery in
          if delivery == .pending { scroll.scrollTo("top", anchor: .top) }
        }
      }
    }
    .task(id: model.active) {
      guard model.active else { return }
      while !Task.isCancelled && model.active {
        do { try await Task.sleep(for: .milliseconds(500)) } catch { return }
        model.check()
      }
    }
    .onDisappear { model.reviewRemoval(false) }
    .onChange(of: model.removalReview) { _, current in
      if current != presentedRemoval {
        presentedRemoval = nil
        confirmRemoval = false
      }
    }
    .alert("Remove this device key?", isPresented: $confirmRemoval, presenting: presentedRemoval) {
      review in
      Button("Remove local key", role: .destructive) {
        Task {
          await model.forget(review: review)
          consent = false
          loaded = !model.registered
        }
      }
      Button("Cancel", role: .cancel) {
        if model.removalReview == review { model.reviewRemoval(false) }
      }
    } message: { _ in
      Text(
        "This deletes the local device key and registration. Gateway enrollment, runtime files, journals and outstanding work stay in place. Pairing again needs fresh approval."
      )
    }
  }

  private var presentedProblem: DeviceProblem? {
    if model.problem == .expired,
      model.inventoryDelivery == .uncertain || model.inventoryDelivery == .refused
    {
      return nil
    }
    return model.problem
  }

  private var header: some View {
    VStack(alignment: .leading, spacing: 12) {
      HStack(spacing: 12) {
        Image(systemName: "desktopcomputer")
          .font(.title2).foregroundStyle(.white).frame(width: 42, height: 42)
          .background(Color.indigo.gradient, in: RoundedRectangle(cornerRadius: 10))
          .accessibilityHidden(true)
        VStack(alignment: .leading, spacing: 2) {
          Text("Share this Mac").font(.title2.bold())
          Text("Experimental · Test accounts only").foregroundStyle(.secondary)
        }
        Spacer(minLength: 0)
        if model.busy { ProgressView().controlSize(.small).accessibilityLabel("Working") }
      }
      if model.active {
        HStack {
          Label(status, systemImage: model.handoff?.state == .offering ? "clock" : "pause.circle")
            .font(.headline)
            .fixedSize(horizontal: false, vertical: true)
          Spacer(minLength: 4)
          Button("Stop", role: .destructive) { model.stop() }
            .keyboardShortcut(.cancelAction)
            .help(
              "Cancel queued steps and stop this session. Verify unfinished work with your operator."
            )
        }
        if model.handoff != nil && model.inventory == nil {
          HStack {
            Button("Pause", systemImage: "pause.fill") { model.pause() }
              .keyboardShortcut("p", modifiers: [.command, .shift])
              .help("Cancel queued steps and refuse new work.")
            Button("Drain", systemImage: "hourglass") { model.drain() }
              .help("Cancel queued steps and refuse new work. Existing work may finish.")
          }
        }
      } else {
        Label("Sharing is off", systemImage: "pause.circle").font(.headline)
      }
    }.padding(20)
  }

  private var status: String {
    if model.inventory != nil { return "Paired · Inventory held locally" }
    switch model.handoff?.state {
    case .paused:
      if let stage = model.idleStage, stage != .offered { return stage.title }
      return "Paired · Paused"
    case .waiting: return "Waiting for safe idle time"
    case .confirming: return "Waiting for worker confirmation"
    case .offering: return "Offering while idle"
    case .draining: return "Draining · No new work"
    case .stopped: return "Stopped"
    case nil: return "Pairing · Sharing is off"
    }
  }

  @ViewBuilder private var setup: some View {
    Text(
      "Your personal tools work independently. This Mac can read the input of any turn it runs. Only synthetic work is supported."
    )
    if let trust = model.trust {
      endpoint(trust)
    }
    if !model.configured {
      Label(
        "Preview only. This build has no approved gateway, worker issuer or runtime review service.",
        systemImage: "info.circle")
    }
    if model.registered {
      registration
    } else if model.configured {
      Button("Load saved registration") {
        runtimeInspection.clear()
        Task {
          await model.restore()
          loaded = model.problem == nil
          if let saved = model.savedBudget { budget = saved }
        }
      }
      .disabled(model.busy)
      if loaded { Text("No saved registration.").foregroundStyle(.secondary) }
    }
    BudgetEditor(budget: $budget, locked: model.registered || model.busy)
      .onChange(of: budget) { _, _ in
        model.resetPreview()
        consent = false
      }
    Button(model.preview == nil ? "Preview on this Mac" : "Refresh local preview") {
      consent = false
      model.inspect(budget)
    }.controlSize(.large).disabled(model.busy)
    if let preview = model.preview {
      CapacityReview(preview: preview)
    }
    if !model.registered && !model.busy {
      LocalRuntimePanel(inspection: runtimeInspection)
    }
    if model.preview != nil, model.configured, model.problem == nil {
      Text("Pairing disclosure").font(.headline)
      Text(
        "The gateway receives the installation, device and boot IDs, enrollment public key, worker key or certificate fingerprint, requested permissions and proposed limits. For online issuance, the worker also proves its public key to the gateway. The issuer receives that key and a temporary name."
      )
      Text(
        "The proposal includes Apple silicon, one shared slot, memory reserve, engine memory and the storage ceiling. Publishing inventory adds your schedule. The minimum free disk rule stays local."
      )
      Toggle("I agree to send this pairing request.", isOn: $consent)
      Text(
        "Pairing permits inventory submission and reading approved state only. A project needs a separate operator grant."
      )
      .foregroundStyle(.secondary)
      Button(model.renewing ? "Request a new session" : "Request pairing code") {
        runtimeInspection.clear()
        let chosen = consent
        Task { await model.prepare(budget, consent: chosen) }
      }
      .buttonStyle(.borderedProminent).controlSize(.large)
      .disabled(!consent || !model.canPrepare(budget))
      Text("Refresh a preview older than 30 seconds.").font(.caption).foregroundStyle(.secondary)
    }
  }

  private var registration: some View {
    GroupBox {
      VStack(alignment: .leading, spacing: 9) {
        Text("Saved device registration").font(.headline)
        if let fingerprint = model.fingerprint {
          FingerprintBlock(title: "Key fingerprint · SHA-256", digest: fingerprint)
        }
        Text(
          "Use the same limits to reconnect. To change the gateway or policy, revoke this enrollment first."
        )
        if model.matchesRegistration, let trust = model.trust {
          Link("Check enrollment or revoke in browser", destination: trust.browserURL)
        } else if let origin = model.savedOrigin {
          ValueBlock(title: "Original gateway", text: origin)
          Text(
            "The configured gateway or trust changed. Contact the original operator for revocation."
          )
        }
        Toggle(
          "I verified revocation and reviewed outstanding work with the operator.",
          isOn: Binding(
            get: { model.removalReview != nil },
            set: { model.reviewRemoval($0) }
          )
        )
        .disabled(model.busy)
        Button("Remove local key…", role: .destructive) {
          guard let review = model.removalReview else { return }
          presentedRemoval = review
          confirmRemoval = true
        }
        .disabled(model.removalReview == nil || model.busy)
      }.padding(6)
    }
  }

  private func endpoint(_ trust: DeviceTrust) -> some View {
    VStack(alignment: .leading, spacing: 8) {
      ValueBlock(title: "Approved gateway", text: trust.origin)
      ValueBlock(title: "Installation", text: trust.installationID.uuidString.lowercased())
    }
  }

  @ViewBuilder private func challenge(_ review: EnrollmentReview) -> some View {
    if let trust = model.trust { endpoint(trust) }
    if let code = review.userCode {
      Text(
        "Enter this code in your browser. Compare the address, memory limits, storage ceiling, one shared slot and key fingerprint. Your operator approves the same code separately."
      )
      Text(code).font(.title.monospaced().bold()).privacySensitive()
        .accessibilityLabel("Pairing code " + code.map(String.init).joined(separator: " "))
    } else {
      Text(
        "Review the existing enrollment before renewing. A new session replaces the previous worker connection."
      )
    }
    FingerprintBlock(title: "Enrollment key · SHA-256", digest: review.fingerprint)
    Text("Request expires \(expiry(review.expiresAtMS)).")
    Limits(policy: review.policy)
    Link("Review this Mac in browser", destination: review.browserURL)
    Button(review.userCode == nil ? "Confirm renewal" : "Finish after both approvals") {
      Task { await model.finish() }
    }.buttonStyle(.borderedProminent).controlSize(.large).disabled(model.busy)
    Text(
      "To decline, reject the request in your browser and choose Stop here. Stop alone closes the local session."
    )
    .foregroundStyle(.secondary)
  }

  @ViewBuilder private func session(_ handoff: DeviceHandoff) -> some View {
    if let trust = model.trust { endpoint(trust) }
    if let owner = model.account {
      ValueBlock(title: "Verified owner account", text: owner.uuidString.lowercased())
    }
    Text("Session expires \(expiry(handoff.session.expiresAtMS)).")
    Limits(policy: handoff.session.policy)
    if let inventory = model.inventory {
      Text("Review the exact first report").font(.headline)
      Text(
        "This includes the device and boot IDs, approved owner, memory, storage, CPU and policy. Your input events stay local."
      )
      ValueBlock(title: "Inventory", text: String(decoding: inventory.inventory, as: UTF8.self))
      ValueBlock(
        title: "Resource policy", text: String(decoding: inventory.resourcePolicy, as: UTF8.self))
      Toggle("Send this report and allow fresh updates for this session.", isOn: $inventoryConsent)
      Button("Publish reviewed inventory") {
        model.publish(consent: inventoryConsent)
      }.buttonStyle(.borderedProminent).disabled(!inventoryConsent)
      Button("Refresh inventory") {
        inventoryConsent = false
        model.refreshInventory()
      }
      Text("Refresh after 15 seconds. Admission stays paused.").foregroundStyle(.secondary)
    } else {
      activity(handoff)
    }
    if let trust = model.trust {
      Link("Check enrollment or revoke in browser", destination: trust.browserURL)
    }
    Text(
      "To renew, choose Stop and review a fresh session. Revocation is separate. Unresolved turns remain on hold."
    )
    .foregroundStyle(.secondary)
  }

  @ViewBuilder private func inventoryDelivery(_ delivery: InstalledInventoryStatus) -> some View {
    switch delivery {
    case .local:
      Label(
        model.canQueueRuntime
          ? "Enrollment alone cannot start work. Review the inventory first."
          : "Enrollment and inventory only. This worker cannot run inference.",
        systemImage: "info.circle")
    case .pending:
      HStack {
        ProgressView().controlSize(.small)
        Text("Sending inventory. Waiting for the gateway to confirm receipt.")
      }
      Text("Pause, Drain or Stop will close this session while a report is pending.")
        .foregroundStyle(.secondary)
    case .acknowledged(let sequence):
      Label(
        "Gateway confirmed inventory \(sequence). No work is offered.",
        systemImage: "checkmark.circle")
    case .expired:
      Label(
        model.idlePlan == nil
          ? "The last inventory expired. Send a new report when your operator is ready."
          : "The last inventory expired. Queued preparation requires a fresh report after idle checks.",
        systemImage: "clock")
    case .refused:
      deliveryWarning(
        "Session closed. Inventory was not confirmed. Check the gateway, enrollment and device key before requesting a new session."
      )
    case .uncertain:
      deliveryWarning(
        "Session closed. Inventory may have arrived. Check with your operator before requesting a new session. This report will not be resent."
      )
    }
  }

  private func deliveryWarning(_ message: String) -> some View {
    Label(message, systemImage: "exclamationmark.triangle")
      .frame(maxWidth: .infinity, alignment: .leading)
      .padding(12)
      .background(Color.orange.opacity(0.14), in: RoundedRectangle(cornerRadius: 10))
  }

  @ViewBuilder private func activity(_ handoff: DeviceHandoff) -> some View {
    if let name = handoff.deploymentID, let identity = handoff.reviewedIdentity {
      ValueBlock(title: "Reviewed deployment", text: name)
      DisclosureGroup("Exact deployment identity") {
        ValueBlock(
          title: "Revision, runtime and policy", text: String(decoding: identity, as: UTF8.self))
      }
    }
    if model.idleStage == .offered, handoff.reason == .paused,
      handoff.state == .paused || handoff.state == .draining
    {
      Text(
        "This offer has ended on this Mac. The gateway may still show it as available. Review unfinished work with your operator, then choose Stop and request a fresh session to share again."
      )
    } else if handoff.state == .draining {
      Text("No new work. Check unfinished attempts with your operator before ending this session.")
    } else if handoff.deploymentBound {
      if handoff.state == .confirming {
        Text("The worker is checking this offer. Pause, Drain or Stop will close this session.")
      } else if handoff.state == .waiting || handoff.state == .offering {
        Text(handoff.reason.guidance)
      } else {
        if handoff.reason != .paused {
          Label(handoff.reason.guidance, systemImage: "exclamationmark.triangle")
        }
        Text("No new work. Choose Stop and review any unfinished attempts with your operator.")
      }
    } else if model.idleStage == nil {
      Text(
        "Your operator can review confirmed inventory in Gateway → Providers & Models → Add inference device."
      )
      if handoff.state == .paused {
        if model.idlePlan == nil {
          Text("Reports expire. Send an updated inventory when your operator is ready.")
          Button("Send fresh inventory") { model.sendFreshInventory() }
            .disabled(model.inventoryDelivery == .pending || model.busy)
        }
        if !handoff.session.policy.allowWorkWhenIdle {
          Text("This policy allows inventory only. Changing it requires fresh approval.")
        } else if model.canQueueRuntime {
          RuntimeControls(model: model).id(handoff.attempt)
        } else {
          Text(
            "Inventory only. Queuing work requires a separate runtime review integration from your site."
          )
        }
      }
    }
  }

  private func expiry(_ ms: Int64) -> String {
    Date(timeIntervalSince1970: Double(ms) / 1000)
      .formatted(.dateTime.year().month().day().hour().minute().second().timeZone())
  }
}

/// Wrap the selectable digest only at character boundaries. A text view
/// treating hexadecimal as prose may draw a discretionary hyphen.
struct FingerprintBlock: View {
  let title: String
  let digest: String

  var body: some View {
    VStack(alignment: .leading, spacing: 4) {
      Text(title).font(.callout).foregroundStyle(.secondary)
      DigestText(value: digest)
        .fixedSize(horizontal: false, vertical: true)
        .privacySensitive()
        .accessibilityLabel(title)
        .accessibilityValue(digest.map(String.init).joined(separator: " "))
    }
    .frame(maxWidth: .infinity, alignment: .leading)
  }

  private struct DigestText: NSViewRepresentable {
    let value: String

    func makeNSView(context: Context) -> NSTextField {
      let field = NSTextField(wrappingLabelWithString: "")
      field.isSelectable = true
      field.font = .monospacedSystemFont(
        ofSize: NSFont.preferredFont(forTextStyle: .callout).pointSize, weight: .regular)
      field.lineBreakMode = .byCharWrapping
      field.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
      return field
    }

    func updateNSView(_ field: NSTextField, context: Context) {
      if field.stringValue != value { field.stringValue = value }
    }

    func sizeThatFits(_ proposal: ProposedViewSize, nsView field: NSTextField, context: Context)
      -> CGSize?
    {
      guard let width = proposal.width, width.isFinite, width > 0, let cell = field.cell else {
        return nil
      }
      let bounds = NSRect(x: 0, y: 0, width: width, height: CGFloat.greatestFiniteMagnitude)
      return CGSize(width: width, height: ceil(cell.cellSize(forBounds: bounds).height))
    }
  }
}
