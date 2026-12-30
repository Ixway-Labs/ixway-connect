import ConnectDeviceControl
import SwiftUI

/// Appears only in a site-specific release with independent runtime review.
struct RuntimeControls: View {
  let model: DeviceController
  @ViewState private var install = false
  @ViewState private var licenses = false
  @ViewState private var loopback = false
  @ViewState private var storage = false
  @ViewState private var launch = false

  var body: some View {
    GroupBox {
      VStack(alignment: .leading, spacing: 12) {
        if let plan = model.runtimePlan {
          disclosure(plan)
          actions(plan)
        } else {
          Text(
            "Preview one dedicated local runtime. This step cannot install software, load a model or offer work."
          )
          Button("Preview the runtime plan") {
            Task { await model.prepareRuntime(.preview) }
          }.disabled(!hasReceipt)
        }
        if let action = model.runtimeAction {
          Label(progress(action), systemImage: "clock")
          Text(
            "Pausing or stopping now closes the worker. Check the outcome before taking further action."
          )
          .foregroundStyle(.secondary)
        }
      }
      .frame(maxWidth: .infinity, alignment: .leading)
      .padding(6)
      .disabled(model.busy)
    } label: {
      Label("Dedicated runtime", systemImage: "cpu").font(.headline)
    }
  }

  private var hasReceipt: Bool {
    if case .acknowledged = model.inventoryDelivery { return true }
    return false
  }

  private func progress(_ action: RuntimeAction) -> String {
    switch action {
    case .preview: "Checking the local plan…"
    case .install: "Verifying files and starting the runtime…"
    case .load: "Loading the approved model…"
    case .doctor: "Checking runtime health…"
    case .bind: "Checking deployment and opening outbound links…"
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
        "Allow \(size(RuntimePlan.storageBytes)) including staging. The installer needs \(size(RuntimePlan.additionalFreeBytes)) more free space."
      )
      Text(
        "Estimated memory is \(size(RuntimePlan.estimatedBytes)). Pressure checks can stop new work. This is not a system memory limit."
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
          FingerprintBlock(title: "Inventory SHA-256", digest: plan.inventorySHA256)
          FingerprintBlock(title: "Policy SHA-256", digest: plan.policySHA256)
        }
      }
    }
  }

  @ViewBuilder private func actions(_ plan: RuntimePlan) -> some View {
    switch model.runtimeStep {
    case .reviewed:
      Toggle("Install this dedicated copy from the verified local files.", isOn: $install)
      Toggle("I have reviewed the runtime and model licenses.", isOn: $licenses)
      Toggle("Allow the local listener. No download is requested.", isOn: $loopback)
      Toggle("Allow the storage shown above.", isOn: $storage)
      Toggle("Start the dedicated runtime without loading a model.", isOn: $launch)
      Button("Install and start this copy") {
        Task { await model.prepareRuntime(.install(plan.digest), consent: true) }
      }.disabled(!(install && licenses && loopback && storage && launch))
    case .installed:
      Text("The dedicated runtime started. Loading the model still requires your approval.")
      Button("Load this model into memory") {
        Task { await model.prepareRuntime(.load(plan.digest), consent: true) }
      }
    case .loaded, .checked:
      if let bytes = model.residentBytes {
        Label("Last checked resident size \(size(bytes)).", systemImage: "checkmark.circle")
      }
      Button("Check runtime health") { Task { await model.prepareRuntime(.doctor) } }
      if let proposal = model.proposedDeployment {
        ValueBlock(
          title: "Matching local and gateway deployment",
          text: String(decoding: proposal.identity, as: UTF8.self))
        Text("Connecting opens two outbound links. Offering work requires a separate choice.")
        Button("Connect this deployment") {
          Task { await model.prepareRuntime(.bind(proposal.digest), consent: true) }
        }
      } else if model.runtimeStep == .checked {
        Text(
          "Ask your operator to review this exact runtime. Send fresh inventory when the deployment is approved."
        )
      }
    case .bound, .inactive: EmptyView()
    }
  }

  private func size(_ bytes: Int64) -> String {
    // Round requirements up so the preview never understates a reservation.
    let units = bytes / 1_048_576 + (bytes % 1_048_576 == 0 ? 0 : 1)
    return "\(units.formatted()) MiB"
  }
}
