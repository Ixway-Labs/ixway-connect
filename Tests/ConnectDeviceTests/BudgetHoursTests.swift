import ConnectDeviceControl
import ConnectPreview
import Testing

@Test func dailyHoursKeepAnOrderedWindowForEveryStartAndEnd() throws {
  for start in 0...23 {
    for end in (start + 1)...24 {
      var budget = DeviceBudget()
      budget.idleAllowed = true
      budget.startHourUTC = start
      budget.endHourUTC = end
      let hours = try #require(BudgetHours(budget))
      #expect(hours.starts == 0...(end - 1))
      #expect(hours.ends == (start + 1)...24)
      let original = budget
      budget.editableStartHourUTC = end
      budget.editableEndHourUTC = start
      budget.editableStartHourUTC = .min
      budget.editableEndHourUTC = .max
      budget.resetInvalidHours()
      #expect(budget == original)
      budget.editableStartHourUTC = end - 1
      #expect(budget.startHourUTC == end - 1)
      #expect(budget.endHourUTC == end)
      budget = original
      budget.editableEndHourUTC = start + 1
      #expect(budget.startHourUTC == start)
      #expect(budget.endHourUTC == start + 1)
    }
  }
}

@Test func staleScheduleActionsRespectNewBoundsAndInventoryOnly() throws {
  var budget = DeviceBudget()
  budget.idleAllowed = true
  budget.editableStartHourUTC = 10
  budget.editableEndHourUTC = 12
  let selected = budget
  budget.editableEndHourUTC = 8
  budget.editableStartHourUTC = 13
  #expect(budget == selected)
  budget.idleAllowed = false
  budget.editableStartHourUTC = 1
  budget.editableEndHourUTC = 24
  #expect(try budget.policy().schedule == .paused)
  budget.idleAllowed = true
  #expect(budget == selected)
}

@Test func invalidHoursRequireExplicitRecoveryAndKeepResourceLimits() throws {
  for (start, end) in [
    (12, 12), (18, 8), (0, 0), (24, 24), (-1, 24), (0, 25), (Int.min, Int.max),
    (Int.max, Int.min),
  ] {
    for idle in [false, true] {
      var budget = DeviceBudget()
      budget.idleAllowed = idle
      budget.startHourUTC = start
      budget.endHourUTC = end
      budget.reserveMiB = 2048
      budget.memoryMiB = 4096
      budget.storageMiB = 512
      budget.minimumFreeMiB = 1024
      let original = budget
      #expect(BudgetHours(budget) == nil)
      #expect(throws: PreviewError.invalidSchedule) { _ = try budget.policy() }
      budget.editableStartHourUTC = 0
      budget.editableEndHourUTC = 24
      #expect(budget == original)
      budget.resetInvalidHours()
      var expected = original
      expected.idleAllowed = false
      expected.startHourUTC = (0...23).contains(start) ? start : 0
      expected.endHourUTC = expected.startHourUTC + 1
      #expect(budget == expected)
      let policy = try budget.policy()
      #expect(policy.schedule == .paused)
      #expect(!policy.allowWorkWhenIdle)
    }
  }
}
