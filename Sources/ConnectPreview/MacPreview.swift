import AppKit
import Darwin
import IOKit.ps
import Metal

/// Transient observations, without individual input events, process names or paths.
struct MacReading: Sendable {
  var observedAtMS: Int64
  var sampled: ContinuousClock.Instant
  var macOS: OperatingSystemVersion
  var appleSilicon: Bool
  var memory, freeMemory, storage, freeStorage, cores, gpu: Int64?
  var onAC, idle, pressureNormal, thermalNominal: Bool?
  var awake: Bool

  var supported: Bool { appleSilicon && macOS.majorVersion >= 14 }

  static func milliseconds(_ date: Date) -> Int64? {
    let ms = date.timeIntervalSince1970 * 1_000
    guard ms.isFinite, ms >= 0, ms <= Double(largestWireInteger) else { return nil }
    return Int64(ms)
  }

  static func isIdle(seconds: Double, uptime: Double) -> Bool? {
    guard seconds.isFinite, uptime.isFinite, seconds >= 0, seconds <= uptime else { return nil }
    return seconds >= 600
  }

  static func normalPressure(_ level: Int32) -> Bool? {
    switch level {
    case 1: return true
    case 2, 4: return false
    default: return nil
    }
  }

  static func freeBytes(pages: UInt32, pageSize: UInt) -> Int64? {
    guard pageSize > 0, pageSize.nonzeroBitCount == 1 else { return nil }
    let (bytes, overflow) = UInt64(pages).multipliedReportingOverflow(by: UInt64(pageSize))
    return overflow ? nil : Int64(exactly: bytes)
  }
}

struct WakeState {
  private(set) var awake = true
  private var woke: ContinuousClock.Instant?

  mutating func sleep() { awake = false }

  mutating func wake(at now: ContinuousClock.Instant) {
    awake = true
    woke = now
  }

  func canCountIdle(at now: ContinuousClock.Instant) -> Bool {
    awake && (woke.map { now - $0 >= .seconds(600) } ?? true)
  }
}

/// Create once in the logged-in Mac app or per-user agent. Keep its main run
/// loop active for sleep and pressure notifications. Every check samples again.
/// No sleep assertion, input tap, network call, scan or background polling.
@MainActor
public final class MacPreview {
  private var wakeState = WakeState()
  private var pressureNormal: Bool?
  private let monitor = Monitor()
  private let invalidate: @MainActor @Sendable () -> Void

  /// Invalidate any cached offer on sleep, wake or memory pressure changes.
  /// The owner of an execution lease controls draining and resumption.
  public init(invalidate: @escaping @MainActor @Sendable () -> Void = {}) {
    self.invalidate = invalidate
    let source = monitor.pressure
    source.setEventHandler { [weak self] in
      MainActor.assumeIsolated {
        guard let self else { return }
        let event = self.monitor.pressure.data
        self.pressureNormal = event == .normal
        self.invalidate()
      }
    }
    source.activate()
    for name in [NSWorkspace.willSleepNotification, NSWorkspace.didWakeNotification] {
      let token = monitor.center.addObserver(forName: name, object: nil, queue: .main) {
        [weak self] _ in
        MainActor.assumeIsolated {
          guard let self else { return }
          if name == NSWorkspace.willSleepNotification {
            self.wakeState.sleep()
          } else {
            self.wakeState.wake(at: .now)
          }
          // A pre-sleep pressure observation cannot authorize a post-wake offer.
          self.pressureNormal = nil
          self.invalidate()
        }
      }
      monitor.tokens.append(token)
    }
  }

  /// Defaults to a paused, unpaired preview. A missing contention signal
  /// withholds availability even if an engine currently lists no models.
  public func inspect(
    policy: OwnerPolicy? = nil, consent: Bool = false, paused: Bool = true,
    personalContention: Bool? = nil
  ) throws -> OfflinePreview {
    let sampled = ContinuousClock.now
    guard let ms = MacReading.milliseconds(Date()) else { throw PreviewError.invalidClock }
    let process = ProcessInfo.processInfo
    let metal = MTLCreateSystemDefaultDevice()
    #if arch(arm64)
      let supported = metal?.hasUnifiedMemory == true
    #else
      let supported = false
    #endif
    let volume = Self.disk()
    let reading = MacReading(
      observedAtMS: ms, sampled: sampled, macOS: process.operatingSystemVersion,
      appleSilicon: supported, memory: Int64(exactly: process.physicalMemory),
      freeMemory: Self.freeMemory(), storage: volume?.volumeTotalCapacity.map(Int64.init),
      freeStorage: volume?.volumeAvailableCapacity.map(Int64.init),
      cores: Int64(process.processorCount),
      gpu: metal.flatMap { Int64(exactly: $0.recommendedMaxWorkingSetSize) },
      onAC: Self.power(), idle: wakeState.canCountIdle(at: sampled) ? Self.idle() : false,
      pressureNormal: pressureNormal == false ? false : Self.pressure(),
      thermalNominal: Self.thermal(process.thermalState),
      awake: wakeState.awake
    )
    return try OfflinePreview(
      reading: reading, policy: policy, consent: consent, paused: paused,
      personalContention: personalContention, now: Date(), clock: .now
    )
  }

  // Bound to the local startup volume only. A deployment on another volume
  // needs its own checked storage facts before any load.
  private static func disk() -> URLResourceValues? {
    let volume = try? URL(fileURLWithPath: "/").resourceValues(
      forKeys: [.volumeIsLocalKey, .volumeTotalCapacityKey, .volumeAvailableCapacityKey])
    return volume?.volumeIsLocal == true ? volume : nil
  }

  // Conservative floor from HOST_VM_INFO64. Exclude inactive pages. The free
  // count already includes speculative pages. Never add Metal as separate RAM.
  private static func freeMemory() -> Int64? {
    let host = mach_host_self()
    defer { mach_port_deallocate(mach_task_self_, host) }
    var size: vm_size_t = 0
    guard host_page_size(host, &size) == KERN_SUCCESS else { return nil }
    var stats = vm_statistics64()
    let words = MemoryLayout<vm_statistics64>.stride / MemoryLayout<integer_t>.stride
    var count = mach_msg_type_number_t(words)
    let result = withUnsafeMutablePointer(to: &stats) {
      $0.withMemoryRebound(to: integer_t.self, capacity: words) {
        host_statistics64(host, HOST_VM_INFO64, $0, &count)
      }
    }
    guard result == KERN_SUCCESS, count >= 1 else { return nil }
    return MacReading.freeBytes(pages: stats.free_count, pageSize: size)
  }

  // Read the current level on every check. A dispatch source only reports
  // changes. No notification at startup or after wake is not a baseline.
  private static func pressure() -> Bool? {
    var level: Int32 = 0
    var size = MemoryLayout<Int32>.size
    guard sysctlbyname("kern.memorystatus_vm_pressure_level", &level, &size, nil, 0) == 0,
      size == MemoryLayout<Int32>.size
    else { return nil }
    return MacReading.normalPressure(level)
  }

  private static func power() -> Bool? {
    guard let info = IOPSCopyPowerSourcesInfo()?.takeRetainedValue(),
      let source = IOPSGetProvidingPowerSourceType(info)?.takeUnretainedValue()
    else { return nil }
    switch source as String {
    case kIOPMACPowerKey: return true
    case kIOPMBatteryPowerKey: return false
    default: return nil
    }
  }

  private static func thermal(_ state: ProcessInfo.ThermalState) -> Bool? {
    switch state {
    case .nominal: return true
    case .fair, .serious, .critical: return false
    @unknown default: return nil
    }
  }

  private static func idle() -> Bool? {
    guard let any = CGEventType(rawValue: UInt32.max) else { return nil }
    // Consult physical and combined-session activity. Discard both elapsed
    // times immediately. Never request access to individual input events.
    for state in [CGEventSourceStateID.hidSystemState, .combinedSessionState] {
      let seconds = CGEventSource.secondsSinceLastEventType(state, eventType: any)
      guard
        let idle = MacReading.isIdle(seconds: seconds, uptime: ProcessInfo.processInfo.systemUptime)
      else { return nil }
      if !idle { return false }
    }
    return true
  }
}

private final class Monitor {
  let pressure = DispatchSource.makeMemoryPressureSource(
    eventMask: [.normal, .warning, .critical], queue: .main)
  let center = NSWorkspace.shared.notificationCenter
  var tokens: [NSObjectProtocol] = []

  deinit {
    pressure.cancel()
    for token in tokens { center.removeObserver(token) }
  }
}
