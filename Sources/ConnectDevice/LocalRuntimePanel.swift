import AppKit
import ConnectDeviceControl
import ConnectPreview
import SwiftUI

struct LocalRuntimePanel: View {
  let inspection: LocalRuntimeInspection

  var body: some View {
    GroupBox {
      VStack(alignment: .leading, spacing: 10) {
        Text("Optional Ollama check").font(.headline).accessibilityAddTraits(.isHeader)
        Text(
          "Inspect sends up to three HTTP GET requests to the service on this Mac for its version, stored models and resident models."
        )
        Text(verbatim: "127.0.0.1:11434\n/api/version · /api/tags · /api/ps")
          .font(.callout.monospaced())
        Text(
          "Results stay here and are excluded from pairing and inventory. This check never installs, loads or runs a model."
        ).foregroundStyle(.secondary)
        switch inspection.state {
        case .idle:
          inspect
        case .reading:
          Label("Reading local metadata…", systemImage: "clock")
          Button("Cancel check") { inspection.clear() }
        case .reported(let summary):
          summaryView(summary).privacySensitive()
          Button("Clear results") { inspection.clear() }
        case .failed(let failure):
          Label(guidance(failure), systemImage: "info.circle")
          HStack {
            inspect
            Button("Clear") { inspection.clear() }
          }
        }
      }
      .fixedSize(horizontal: false, vertical: true)
      .frame(maxWidth: .infinity, alignment: .leading)
      .padding(6)
    }
    .onDisappear { inspection.clear() }
    .onReceive(NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification))
    {
      _ in inspection.clear()
    }
    .onReceive(
      NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.willSleepNotification)
    ) {
      _ in inspection.clear()
    }
    .onReceive(NotificationCenter.default.publisher(for: .NSSystemClockDidChange)) { _ in
      inspection.clear()
    }
  }

  private var inspect: some View {
    Button("Inspect local Ollama") { inspection.inspect() }
  }

  private func summaryView(_ summary: LocalRuntimeInspection.Summary) -> some View {
    VStack(alignment: .leading, spacing: 7) {
      Text("Service reports Ollama \(summary.version)").font(.headline)
      Text("Observed \(timestamp(summary.observedAt))")
      Text("Expires \(timestamp(summary.expiresAt))")
      models("Stored", summary.stored)
      models("Resident", summary.resident)
      Text(
        "The lists can overlap. Reported sizes do not measure disk or memory use. Installation, ownership and availability for work remain unknown."
      ).foregroundStyle(.secondary)
    }
  }

  private func timestamp(_ date: Date) -> String {
    date.formatted(.dateTime.year().month().day().hour().minute().second().timeZone())
  }

  private func models(_ name: String, _ list: LocalRuntimeInspection.Summary.Models) -> some View {
    VStack(alignment: .leading, spacing: 3) {
      Text("\(name) · \(list.count) reported").font(.body.weight(.medium))
      if let range = list.sizes {
        if range.lowerBound == range.upperBound {
          Text("\(range.lowerBound) bytes per model")
        } else {
          Text("\(range.lowerBound) to \(range.upperBound) bytes per model")
        }
      }
    }.accessibilityElement(children: .combine)
  }

  private func guidance(_ failure: OllamaPreview.Failure) -> String {
    switch failure {
    case .stale: "The check expired. Run a new check for current information."
    case .tooLarge: "The reply exceeded the local limit. Model details are unknown."
    case .malformed, .unsupported: "This reply is unsupported. Model details are unknown."
    case .unavailable: "The check could not finish. Runtime status is unknown."
    }
  }
}
