/// An editable daily window in UTC. Validate both bounds before doing
/// arithmetic, including when an older draft has hidden its hours.
package struct BudgetHours {
  package let starts: ClosedRange<Int>
  package let ends: ClosedRange<Int>

  package init?(_ budget: DeviceBudget) {
    let start = budget.startHourUTC
    let end = budget.endHourUTC
    guard (0...23).contains(start), (1...24).contains(end), start < end else { return nil }
    starts = 0...(end - 1)
    ends = (start + 1)...24
  }
}

extension DeviceBudget {
  /// Recheck the current window if a step arrives after another edit.
  package var editableStartHourUTC: Int {
    get { startHourUTC }
    set {
      guard idleAllowed, BudgetHours(self)?.starts.contains(newValue) == true else { return }
      startHourUTC = newValue
    }
  }

  package var editableEndHourUTC: Int {
    get { endHourUTC }
    set {
      guard idleAllowed, BudgetHours(self)?.ends.contains(newValue) == true else { return }
      endHourUTC = newValue
    }
  }

  /// Explicit recovery for an invalid draft. Keep the resource limits and
  /// leave work off. If later enabled, start with a single reviewable hour.
  package mutating func resetInvalidHours() {
    guard BudgetHours(self) == nil else { return }
    idleAllowed = false
    if !(0...23).contains(startHourUTC) { startHourUTC = 0 }
    endHourUTC = startHourUTC + 1
  }
}
