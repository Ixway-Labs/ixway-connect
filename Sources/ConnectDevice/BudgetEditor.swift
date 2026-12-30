import ConnectDeviceControl
import ConnectPreview
import Foundation
import SwiftUI

struct BudgetEditor: View {
  @Binding var budget: DeviceBudget
  let locked: Bool

  var body: some View {
    VStack(alignment: .leading, spacing: 12) {
      Text("Local limits").font(.headline)
      Text(
        "One shared slot for an attached runtime. Memory and disk limits are advisory. No downloads, engine installation or changes to your tools."
      )
      GroupBox {
        VStack(alignment: .leading, spacing: 12) {
          amount("Reserve for this Mac", $budget.reserveMiB)
          amount("Engine memory after reserve", $budget.memoryMiB)
          amount("Storage ceiling", $budget.storageMiB)
          amount("Minimum free disk", $budget.minimumFreeMiB)
          Divider()
          schedule
        }.padding(6).disabled(locked)
      }
      if !budget.idleAllowed, BudgetHours(budget) != nil {
        Text("Inventory only. Offering work later requires a new approval.").fontWeight(.medium)
      }
      Text(
        "Idle requires AC power, 10 minutes of inactivity, normal pressure and temperature, and no known personal work. Missing signals block admission."
      )
      .foregroundStyle(.secondary)
    }
  }

  @ViewBuilder private var schedule: some View {
    if let hours = BudgetHours(budget) {
      Toggle("Allow work only while idle", isOn: $budget.idleAllowed)
      if budget.idleAllowed {
        Text("Choose a daily window in UTC. The end hour is excluded.")
          .foregroundStyle(.secondary)
        Stepper(
          "Start hour \(budget.startHourUTC)", value: $budget.editableStartHourUTC, in: hours.starts
        )
        .accessibilityLabel("Start hour in UTC")
        .accessibilityValue("\(budget.startHourUTC)")
        Stepper("End hour \(budget.endHourUTC)", value: $budget.editableEndHourUTC, in: hours.ends)
          .accessibilityLabel("End hour in UTC")
          .accessibilityValue("\(budget.endHourUTC)")
          .accessibilityHint(
            "The end hour is excluded. Hour 24 means midnight at the end of the day.")
      }
    } else {
      Label(
        "Invalid daily hours. The start must be earlier than the end in UTC.",
        systemImage: "exclamationmark.triangle")
      if locked {
        Text("Review your saved registration with your operator.")
      } else {
        Text("Reset the hours to keep work off, then review your limits and preview again.")
        Button("Reset to inventory only") { budget.resetInvalidHours() }
      }
    }
  }

  private func amount(_ name: String, _ value: Binding<Int>) -> some View {
    Stepper(value: value, in: 256...262_144, step: 256) {
      VStack(alignment: .leading, spacing: 2) {
        Text(name)
        Text("\(value.wrappedValue) MiB").monospacedDigit().foregroundStyle(.secondary)
      }
    }.accessibilityLabel(name).accessibilityValue("\(value.wrappedValue) mebibytes")
  }
}

struct CapacityReview: View {
  let preview: OfflinePreview
  var body: some View {
    VStack(alignment: .leading, spacing: 10) {
      Text("Local preview").font(.headline)
      Text("No network request, engine scan, installation or upload.")
      if let resource = preview.disclosure.inventory.resources.first {
        GroupBox {
          VStack(spacing: 7) {
            LabeledContent("Installed memory", value: bytes(resource.memoryBytes.value))
            LabeledContent("Available memory", value: bytes(resource.availableMemoryBytes.value))
            LabeledContent("Recommended GPU limit", value: bytes(preview.local.recommendedGPUBytes))
            LabeledContent(
              "Post-reserve limit", value: bytes(preview.local.postReserveCeilingBytes))
            LabeledContent("Usable now", value: bytes(preview.local.usableNowBytes))
            Divider()
            LabeledContent("Storage", value: bytes(resource.storageBytes.value))
            LabeledContent("Free storage", value: bytes(resource.freeStorageBytes.value))
            LabeledContent(
              "CPU cores", value: resource.cpuCores.value.map(String.init) ?? "Unknown")
          }.padding(6)
        }
        Text("Snapshot only. Resident models, runtime version and engine custody are unverified.")
          .foregroundStyle(.secondary)
      } else {
        Text("A supported Apple silicon Mac with unified memory is required.")
      }
      DisclosureGroup("Exact local disclosure") {
        if let json = try? preview.disclosure.json() {
          ValueBlock(title: "Unpaired preview", text: String(decoding: json, as: UTF8.self))
        }
        Text(
          "Pairing adds the installation, device, boot and approval identifiers. You review that report before sending it."
        )
        .foregroundStyle(.secondary)
      }
    }
  }
}

struct Limits: View {
  let policy: OwnerPolicy
  var body: some View {
    GroupBox {
      VStack(spacing: 8) {
        LabeledContent("Reserve for this Mac", value: bytes(policy.reserveMemoryBytes))
        LabeledContent("Memory after reserve", value: bytes(policy.memoryLimitBytes))
        LabeledContent("Storage ceiling", value: bytes(policy.storageLimitBytes))
        LabeledContent("Minimum free disk", value: bytes(policy.minimumFreeStorageBytes))
        if case .scheduled(let windows) = policy.schedule, let window = windows.first {
          LabeledContent(
            "Idle only · Daily UTC",
            value: String(
              format: "%02d:00 – %02d:00", window.startMinuteUTC / 60, window.endMinuteUTC / 60))
        } else {
          LabeledContent("Work", value: "Paused")
        }
        Text("One shared slot · Advisory limits · No downloads").font(.callout).foregroundStyle(
          .secondary)
      }.padding(6).frame(maxWidth: .infinity, alignment: .leading)
    }
  }
}

struct ValueBlock: View {
  let title: String
  let text: String
  var body: some View {
    VStack(alignment: .leading, spacing: 4) {
      Text(title).font(.callout).foregroundStyle(.secondary)
      Text(verbatim: text)
        .font(.callout.monospaced()).textSelection(.enabled)
        .fixedSize(horizontal: false, vertical: true).privacySensitive()
    }
    .frame(maxWidth: .infinity, alignment: .leading)
  }
}

private func bytes(_ value: Int64?) -> String {
  guard let value else { return "Unknown" }
  if value.isMultiple(of: 1_048_576) {
    return (value / 1_048_576).formatted() + " MiB"
  }
  return value.formatted() + " bytes"
}

extension AvailabilityReason {
  var guidance: String {
    switch self {
    case .idle: "An idle offer is current. Each turn still requires separate authorization."
    case .active: "Waiting for ten minutes of inactivity. Your tools have priority."
    case .paused: "New work is paused."
    case .asleep: "Waiting for the Mac to wake."
    case .pressure: "Memory pressure is too high."
    case .thermal: "Waiting for normal temperature."
    case .contention: "Personal work has priority."
    case .blocked: "Capacity or authority is unavailable."
    case .onBattery: "Connect this Mac to AC power."
    case .outsideSchedule: "Waiting for the approved daily UTC window."
    case .missingSignal: "A required local signal is missing. Check the worker with your operator."
    }
  }
}
