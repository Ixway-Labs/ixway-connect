import ConnectDeviceControl
import SwiftUI

/// A reviewed site can describe one local plan before the Mac is idle.
/// All effects, including the worker's own preview, belong to the controller.
struct RuntimeControls: View {
  let model: DeviceController

  var body: some View {
    GroupBox {
      VStack(alignment: .leading, spacing: 12) {
        if let stage = model.idleStage {
          progress(stage)
        } else if let plan = model.idlePlan {
          disclosure(plan)
          IdleConsent(model: model, plan: plan)
            .id(plan.digest)
        } else {
          Text(
            "Review the plan supplied by your site. Opening it stays local. The worker checks the files later, only if you queue preparation."
          )
          Button("Review local plan") { model.describeRuntime() }
            .disabled(!hasReceipt || model.busy || !model.canQueueRuntime)
        }
      }
      .frame(maxWidth: .infinity, alignment: .leading)
      .padding(6)
    } label: {
      Label("Dedicated runtime", systemImage: "cpu").font(.headline)
    }
  }

  private var hasReceipt: Bool {
    if case .acknowledged = model.inventoryDelivery { return true }
    return false
  }

  @ViewBuilder private func progress(_ stage: IdleStage) -> some View {
    Text(stage.guidance).fixedSize(horizontal: false, vertical: true)
    if let choices = model.idleChoices {
      Text(
        choices.bind && choices.offer
          ? "Requested once · Prepare, connect and offer while idle"
          : "Preparation only · Stay paused"
      ).font(.headline)
    }
    if let bytes = model.residentBytes {
      Text("Last measured model size in memory · \(size(bytes))")
    }
    if let plan = model.idlePlan {
      FingerprintBlock(title: "Queued plan · SHA-256", digest: plan.digest)
      DisclosureGroup("Review plan details") { disclosure(plan) }
    }
    switch stage {
    case .prepared, .offered: EmptyView()
    default:
      Text(
        "Keep this window open and leave the Mac idle. Pause, Drain or Stop cancels the queue. If a step was underway, verify the outcome with your operator."
      ).foregroundStyle(.secondary)
    }
  }

  private func disclosure(_ plan: RuntimePlan) -> some View {
    VStack(alignment: .leading, spacing: 8) {
      Text("Ollama 0.40.26 · Qwen2.5 0.5B · Q4_K_M").font(.headline)
      Text(
        "One synthetic turn at a time. The context limit is 2,048 tokens. The output limit is 16 tokens."
      )
      ValueBlock(title: "Local staging directory", text: plan.stage)
      ValueBlock(title: "Private installation directory", text: plan.directory)
      Text(
        "This creates runtime, models, home and tmp folders for your account. The existing Ollama service is separate."
      )
      Text(
        "The local listener uses 127.0.0.1 on port \(Int(plan.port).formatted(.number.grouping(.never))). Other programs on this Mac may reach it."
      )
      Text(
        "Budget \(size(RuntimePlan.storageBytes)) total, including staged files and \(size(RuntimePlan.additionalFreeBytes)) of free space for installation."
      )
      Text(
        "Estimated memory is \(size(RuntimePlan.estimatedBytes)). Pressure checks can stop new work. The memory limit is advisory."
      )
      FingerprintBlock(title: "Plan SHA-256", digest: plan.digest)
      DisclosureGroup("Sources and verification") {
        VStack(alignment: .leading, spacing: 8) {
          ValueBlock(
            title: "Runtime archive · MIT",
            text: "github.com/ollama/ollama/releases/download/v0.40.26/ollama-darwin.tgz")
          ValueBlock(
            title: "Model · Apache-2.0",
            text: "registry.ollama.ai/v2/library/qwen2.5/manifests/0.5b")
          FingerprintBlock(title: "Model manifest SHA-256", digest: RuntimePlan.manifestSHA256)
          FingerprintBlock(title: "Recipe SHA-256", digest: RuntimePlan.recipeSHA256)
          FingerprintBlock(title: "Deployment revision SHA-256", digest: RuntimePlan.revisionSHA256)
          FingerprintBlock(title: "Reviewed inventory SHA-256", digest: plan.inventorySHA256)
          FingerprintBlock(title: "Policy SHA-256", digest: plan.policySHA256)
          FingerprintBlock(title: "Session receipt SHA-256", digest: plan.receiptSHA256)
        }
      }
    }
  }

  private func size(_ bytes: Int64) -> String {
    // Round requirements up so the preview never understates a reservation.
    let units = bytes / 1_048_576 + (bytes % 1_048_576 == 0 ? 0 : 1)
    return "\(units.formatted()) MiB"
  }
}

private struct IdleConsent: View {
  let model: DeviceController
  let plan: RuntimePlan
  @ViewState private var choices = IdleChoices()

  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      Divider()
      Text("Prepare once").font(.headline)
      Text("Review all seven choices. Preparation alone leaves sharing paused for this session.")
      Toggle("Install this dedicated copy from local files.", isOn: $choices.install)
      Toggle("I reviewed the runtime and model licenses.", isOn: $choices.licenses)
      Toggle("Allow the loopback listener. No downloads.", isOn: $choices.loopback)
      Toggle("Allow the storage shown above.", isOn: $choices.storage)
      Toggle("Start this dedicated runtime.", isOn: $choices.launch)
      Toggle("Load this model once and check its memory use.", isOn: $choices.load)
      Toggle("Send one fresh paused inventory to the gateway.", isOn: $choices.refresh)

      Divider()
      Text("Optional · Connect and offer").font(.headline)
      Text(
        "Choose both or leave both off. Within 30 seconds of the health check, you and your operator must confirm the exact running deployment through your site’s separate trusted channel. Use another device."
      )
      Toggle(
        "After both confirmations, send one more paused inventory and open two outbound links if the deployment still matches.",
        isOn: $choices.bind)
      Toggle("Offer this Mac once for synthetic work while idle.", isOn: $choices.offer)
      if choices.bind != choices.offer {
        Label(
          "Select both options or clear both to continue.", systemImage: "exclamationmark.triangle")
      }

      Divider()
      Text("One idle window").font(.headline)
      if let trust = model.trust {
        ValueBlock(title: "Gateway for these reports", text: trust.origin)
      }
      if let session = model.handoff?.session {
        let expiry = Date(timeIntervalSince1970: Double(session.expiresAtMS) / 1000)
        Text("Session ends by \(expiry.formatted(.dateTime.hour().minute().second().timeZone())).")
      }
      Text(
        "Keep this window open. Leave the Mac on AC power and idle for ten minutes within the approved schedule. The session can expire first. No restart, automatic reload or carryover."
      )
      Button(choices.bind && choices.offer ? "Queue preparation and offer" : "Queue preparation") {
        let selected = choices
        choices = IdleChoices()
        model.queueRuntime(plan, choices: selected)
      }
      .buttonStyle(.borderedProminent)
      .disabled(
        !choices.ready || choices.bind != choices.offer || !model.canQueueRuntime || model.busy)
    }
    .toggleStyle(.checkbox)
    .fixedSize(horizontal: false, vertical: true)
    .onChange(of: plan) { _, _ in choices = IdleChoices() }
  }
}

extension IdleStage {
  var title: String {
    switch self {
    case .waiting: "Queued · Waiting for idle"
    case .refreshing: "Refreshing inventory"
    case .checking: "Checking the plan"
    case .installing: "Installing and starting"
    case .loading: "Loading the model"
    case .measuring: "Checking runtime health"
    case .awaitingApproval: "Waiting for both approvals"
    case .confirming: "Confirming deployment"
    case .connecting: "Connecting while paused"
    case .arming: "Checking the idle offer"
    case .prepared: "Prepared · Paused"
    case .offered: "Offer requested"
    }
  }

  var guidance: String {
    switch self {
    case .waiting:
      "Waiting for ten minutes of inactivity, approved hours and safe local conditions. This session can expire first."
    case .refreshing:
      "Sending a fresh paused inventory and waiting for the gateway to confirm receipt."
    case .checking:
      "The worker is checking its local plan against the one you reviewed."
    case .installing:
      "Verifying local files and starting the dedicated runtime."
    case .loading:
      "Loading the approved model once. If it leaves memory, the worker cannot reload it automatically."
    case .measuring:
      "Checking the running model and measuring its memory use."
    case .awaitingApproval:
      "Use your site’s separate trusted channel on another device. You and your operator have up to 30 seconds after the health check to confirm the exact deployment and runtime boot."
    case .confirming:
      "Checking a second fresh paused inventory against the approved deployment."
    case .connecting:
      "Opening two outbound links for this deployment. New work is still paused."
    case .arming:
      "Waiting for the worker to confirm the pause and checking idle conditions again."
    case .prepared:
      "Preparation finished. This session cannot offer work. Choose Stop before returning to the Mac. Ask your operator about recovery of the installed files."
    case .offered:
      "The offer was requested once. Check the current sharing status above. Each turn still requires authorization and fresh local checks."
    }
  }
}
