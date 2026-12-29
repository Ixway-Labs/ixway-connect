import ConnectPreview
import SwiftUI

struct Sharing: View {
  @ViewState private var disclosure: PreviewDisclosure?
  @ViewState private var error = false
  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      heading("Share this Mac")
      Label("Access app · Preview only", systemImage: "desktopcomputer").font(.headline)
      Text(
        "You can use your tools without contributing hardware. This access build cannot accept inference work."
      )
      Text(
        "A worker would need separate consent, a paired device and a reviewed deployment. Only an operator can grant a project access."
      )
      GroupBox {
        VStack(alignment: .leading, spacing: 6) {
          Text("Optional device controls").font(.headline)
          Text(
            "If your operator provides a verified Ixway Connect Device app, open it separately to review limits, pair, pause or stop. This access app cannot see its status."
          )
        }.padding(6).frame(maxWidth: .infinity, alignment: .leading)
      }
      Divider()
      Text("Local preview").font(.headline)
      Text(
        "Check the memory, storage, processor and availability details a worker could report. The preview stays on this Mac. It does not install a model or contact a server."
      )
      Button(disclosure == nil ? "Preview this Mac" : "Refresh preview") {
        do {
          disclosure = try MacPreview().inspect().disclosure
          error = false
        } catch {
          disclosure = nil
          self.error = true
        }
      }
      if error { Text("Unable to read a fresh inventory. This access app cannot offer work.") }
      if let disclosure {
        if let resource = disclosure.inventory.resources.first {
          LabeledContent("Memory", value: bytes(resource.memoryBytes))
          LabeledContent("Available memory", value: bytes(resource.availableMemoryBytes))
          LabeledContent("Storage", value: bytes(resource.storageBytes))
          LabeledContent("Free storage", value: bytes(resource.freeStorageBytes))
          LabeledContent(
            "CPU cores", value: resource.cpuCores.value.map { String($0) } ?? "Unknown")
        } else {
          Text("This preview needs Apple silicon with unified memory on macOS 14 or later.")
        }
        Text(
          "Snapshot only. Available memory can change and does not guarantee that a model will fit."
        )
        .foregroundStyle(.secondary)
        DisclosureGroup("Exact disclosure") {
          Text(String(decoding: (try? disclosure.json()) ?? Data(), as: UTF8.self))
            .font(.caption.monospaced()).textSelection(.enabled)
        }
        Button("Clear preview") { self.disclosure = nil }
      }
    }
  }
  private func bytes(_ fact: InventoryFact) -> String {
    guard let n = fact.value else { return "Unknown" }
    return ByteCountFormatter.string(fromByteCount: n, countStyle: .binary)
  }
}
