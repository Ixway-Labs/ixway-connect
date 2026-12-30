import Foundation
import Testing

@testable import ConnectDeviceControl
@testable import ConnectReport
@testable import ConnectWorkerPipe

private let plan = String(repeating: "0123456789abcdef", count: 4)
private let proposal = Data(#"{"plan_sha256":"\#(plan)"}"#.utf8)

/// Exercise the typed calls without starting a process or granting any authority.
private func worker(
  _ operation: WorkerOperation, _ timeout: Int, _ response: String,
  body: Data = Data("{}".utf8)
) -> InstalledControl {
  InstalledControl(
    isOpen: { true }, invalidate: {},
    request: { op, sent, milliseconds in
      #expect(op == operation)
      #expect(sent == body)
      #expect(milliseconds == timeout)
      return Data(response.utf8)
    })
}

@Test @MainActor func runtimeCapabilityIsPinnedAtEveryHandshake() async throws {
  let fixture = try InstalledScenario()
  defer { fixture.device.stop() }
  let session = try await fixture.pair().session
  let sent = Data(#"{"receipt":"#.utf8) + session.receipt + Data("}".utf8)

  for expected in [false, true] {
    let hello = #"{"version":1,"enrollment":true,"runtime":\#(expected)}"#
    let current = #"{"current":true,"runtime":\#(expected)}"#
    let start = worker(.hello, 5_000, hello)
    let accept = worker(.session, 5_000, current, body: sent)
    let status = worker(.status, 2_000, current)
    try await start.greet(runtime: expected)
    try await accept.accept(session, runtime: expected)
    try await status.check(runtime: expected)
    await #expect(throws: EnrollmentError.invalidReply) {
      try await start.greet(runtime: !expected)
    }
    await #expect(throws: EnrollmentError.denied) {
      try await accept.accept(session, runtime: !expected)
    }
    await #expect(throws: EnrollmentError.denied) { try await status.check(runtime: !expected) }
  }
}

@Test func runtimeCapabilityRejectsInexactValuesAndUntrustedFields() async {
  for reply in [
    #"{"version":1,"enrollment":true,"runtime":1}"#,
    #"{"version":1,"enrollment":true,"runtime":"true"}"#,
    #"{"version":1.0,"enrollment":true,"runtime":true}"#,
    #"{"version":1,"enrollment":1,"runtime":true}"#,
    #"{"version":1,"enrollment":true,"runtime":true,"authority":true}"#,
  ] {
    await #expect(throws: EnrollmentError.invalidReply) {
      try await worker(.hello, 5_000, reply).greet(runtime: true)
    }
  }
  for reply in [
    #"{"current":true,"runtime":1}"#, #"{"current":1,"runtime":true}"#,
    #"{"current":false,"runtime":true}"#, #"{"current":true,"runtime":true,"fallback":true}"#,
  ] {
    await #expect(throws: EnrollmentError.denied) {
      try await worker(.status, 2_000, reply).check(runtime: true)
    }
  }
}

@Test func runtimeWireOnlySendsTheReviewedDigestAndFixedOperations() async throws {
  let preview = try await worker(
    .preview, 5_000,
    #"{"plan_sha256":"\#(plan)","storage_bytes":1906365525,"additional_free_bytes":1309401746}"#
  ).preview()
  #expect(
    preview
      == WorkerPreview(
        planSHA256: plan, storageBytes: 1_906_365_525, additionalFreeBytes: 1_309_401_746))
  try await worker(.apply, 65_000, #"{"phase":"started"}"#, body: proposal)
    .apply(planSHA256: preview.planSHA256)
  try await worker(.load, 35_000, #"{"phase":"loaded"}"#, body: proposal)
    .load(planSHA256: preview.planSHA256)
  let loaded = worker(.doctor, 18_000, #"{"phase":"loaded","resident_bytes":4294967296}"#)
  #expect(try await loaded.doctor(bound: false) == 4_294_967_296)
  try await worker(.bind, 25_000, "{}").bind()
  let bound = worker(.doctor, 18_000, #"{"phase":"bound","resident_bytes":4294967296}"#)
  #expect(try await bound.doctor(bound: true) == 4_294_967_296)
  try await worker(.sample, 2_000, "{}").report(resume: false)
  try await worker(.resume, 2_000, "{}").report(resume: true)
}

@Test func onlyCanonicalPlanDigestsReachTheWorker() async {
  let unreachable = InstalledControl(
    isOpen: { true }, invalidate: {},
    request: { _, _, _ in
      Issue.record("An invalid plan reached the pipe")
      throw EnrollmentError.denied
    })
  for digest in [
    "", String(plan.dropLast()), plan + "0", plan.uppercased(),
    String(repeating: "g", count: 64), " " + plan, "/tmp/x",
  ] {
    await #expect(throws: EnrollmentError.invalidReply) {
      try await unreachable.apply(planSHA256: digest)
    }
    await #expect(throws: EnrollmentError.invalidReply) {
      try await unreachable.load(planSHA256: digest)
    }
    let reply = #"{"plan_sha256":"\#(digest)","storage_bytes":2,"additional_free_bytes":1}"#
    await #expect(throws: EnrollmentError.invalidReply) {
      try await worker(.preview, 5_000, reply).preview()
    }
  }
}

@Test func runtimeObservationsRejectInvalidByteCounts() async {
  for value in [
    "true", "false", "null", #""1""#, "-1", "0", "1.5", "1.0", "1e0",
    "9007199254740992", "18446744073709551615",
  ] {
    for (storage, extra) in [(value, "1"), ("2", value)] {
      let reply =
        #"{"plan_sha256":"\#(plan)","storage_bytes":\#(storage),"additional_free_bytes":\#(extra)}"#
      await #expect(throws: EnrollmentError.invalidReply) {
        try await worker(.preview, 5_000, reply).preview()
      }
    }
    let reply = #"{"phase":"bound","resident_bytes":\#(value)}"#
    await #expect(throws: EnrollmentError.invalidReply) {
      try await worker(.doctor, 18_000, reply).doctor(bound: true)
    }
  }
}

@Test func runtimeWireRejectsPhaseDriftAndAdditionalInstructions() async {
  for reply in [
    #"{"plan_sha256":"\#(plan)","storage_bytes":2}"#,
    #"{"plan_sha256":"\#(plan)","storage_bytes":2,"additional_free_bytes":1,"owner_epoch":1}"#,
    #"{"plan_sha256":"\#(plan)","storage_bytes":2,"additional_free_bytes":1,"\u0073torage_bytes":2}"#,
    #"{"plan_sha256":"\#(plan)","storage_bytes":2,"additional_free_bytes":1}"#
      + String(repeating: " ", count: 8192),
  ] {
    await #expect(throws: EnrollmentError.invalidReply) {
      try await worker(.preview, 5_000, reply).preview()
    }
  }
  for reply in [#"{"phase":"loaded"}"#, #"{"phase":"started","path":"example"}"#] {
    await #expect(throws: EnrollmentError.invalidReply) {
      try await worker(.apply, 65_000, reply, body: proposal).apply(planSHA256: plan)
    }
  }
  for reply in [#"{"phase":"started"}"#, #"{"phase":"loaded","approved":true}"#] {
    await #expect(throws: EnrollmentError.invalidReply) {
      try await worker(.load, 35_000, reply, body: proposal).load(planSHA256: plan)
    }
  }
  for reply in [
    #"{"phase":"loaded","resident_bytes":1}"#,
    #"{"phase":"bound","resident_bytes":1,"allow_work":true}"#,
  ] {
    await #expect(throws: EnrollmentError.invalidReply) {
      try await worker(.doctor, 18_000, reply).doctor(bound: true)
    }
  }
  await #expect(throws: EnrollmentError.invalidReply) {
    try await worker(.doctor, 18_000, #"{"phase":"bound","resident_bytes":1}"#)
      .doctor(bound: false)
  }
  for reply in [#"{"mode":"automatic"}"#, #"{"fallback":true}"#, #"{"credential":"x"}"#] {
    await #expect(throws: EnrollmentError.invalidReply) {
      try await worker(.bind, 25_000, reply).bind()
    }
    for resume in [true, false] {
      await #expect(throws: EnrollmentError.invalidReply) {
        try await worker(resume ? .resume : .sample, 2_000, reply).report(resume: resume)
      }
    }
  }
}

@Test func runtimeFrameRefusesIntegralFloatsBeforeReencoding() throws {
  let id = UUID()
  func frame(_ body: String) -> Data {
    Data(#"{"v":1,"id":"\#(id.uuidString.lowercased())","ok":true,"body":\#(body)}"#.utf8)
  }
  for value in ["1.0", "1e0", "-1", "9007199254740992"] {
    let body = #"{"observations":[{"resident_bytes":\#(value)}]}"#
    #expect(throws: WorkerPipeError.invalidResponse) { try WorkerFrame.reply(frame(body), id: id) }
    #expect(throws: WorkerPipeError.invalidRequest) {
      try WorkerFrame.request(.sample, id: id, body: Data(body.utf8))
    }
  }
  let valid = #"{"current":true,"observations":[0,9007199254740991],"runtime":false}"#
  let reply = try WorkerFrame.reply(frame(valid), id: id)
  #expect(reply.body == Data(valid.utf8))
}
