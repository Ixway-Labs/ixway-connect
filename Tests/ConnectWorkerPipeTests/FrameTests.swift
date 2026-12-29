import ConnectWire
import Foundation
import Testing

@testable import ConnectWorkerPipe

private let ticket = UUID(uuidString: "fbd537b3-e748-4932-8803-de8defae0d1a")!

@Test func exactOperationsAndClosedWireObjects() throws {
  let operations =
    "hello prepare certification install session inventory preview apply load doctor status bind sample resume pause drain stop"
  #expect(WorkerOperation.allCases.map(\.rawValue).joined(separator: " ") == operations)
  #expect(WorkerOperation(rawValue: "run") == nil)
  for op in WorkerOperation.allCases {
    let frame = try WorkerFrame.request(op, id: ticket, body: Data(#"{"a":"✓"}"#.utf8))
    #expect(frame.prefix(4).reduce(0) { $0 * 256 + Int($1) } == frame.count - 4)
    let value = try CheckedJSON.object(frame.dropFirst(4))
    #expect(value.count == 4)
    #expect(value["op"] as? String == op.rawValue)
    #expect(value["v"] as? Int == 1)
    #expect(value["id"] as? String == ticket.uuidString.lowercased())
    #expect(value["body"] as? [String: String] == ["a": "✓"])
  }
  let response = Data(
    #"{"id":"\#(ticket.uuidString.lowercased())","v":1,"ok":false,"body":{"reason":"refused"}}"#
      .utf8)
  let reply = try WorkerFrame.reply(response, id: ticket)
  #expect(!reply.ok)
  #expect(reply.body == Data(#"{"reason":"refused"}"#.utf8))
  #expect(!String(reflecting: reply).contains("reason"))
}

@Test func invalidEnvelopeTypesAndNestedDuplicatesAreRefused() {
  let key = ticket.uuidString.lowercased()
  let json = #"{"v":1,"id":"\#(key)","ok":true,"body":{}}"#
  for (old, new) in [
    ("1,", "1.0,"), ("1,", "true,"), ("1,", "2,"), ("1,", "1e0,"),
    (key, ticket.uuidString), (key, UUID().uuidString.lowercased()), ("true", "1"),
    ("true", "null"), ("true", "\"true\""), ("{}", "null"), ("{}", "[]"),
    ("{}", #"{"n":1,"\u006e":2}"#), ("{}", #"{},"v":1"#),
    ("{}", #"{},"extra":1"#), ("true", #"true,"ok":false"#),
    ("{}", #"{"credentials":"hidden"}"#),
  ] {
    let wire = Data(json.replacingOccurrences(of: old, with: new).utf8)
    #expect(throws: WorkerPipeError.invalidResponse) { try WorkerFrame.reply(wire, id: ticket) }
  }
}

@Test func maximumIncludesEnvelopeAndEncodedByteLength() throws {
  let sample = Data(#"{"padding":""}"#.utf8)
  let size = try WorkerFrame.request(.load, id: ticket, body: sample).count - 4
  let fill = String(repeating: "a", count: 65_536 - size)
  let maximum = Data(#"{"padding":"\#(fill)"}"#.utf8)
  let frame = try WorkerFrame.request(.load, id: ticket, body: maximum)
  #expect(frame.count == 65_540)
  #expect(Array(frame.prefix(4)) == [0, 1, 0, 0])
  #expect(throws: WorkerPipeError.invalidRequest) {
    try WorkerFrame.request(.load, id: ticket, body: maximum + Data(" ".utf8))
  }
  #expect(throws: WorkerPipeError.invalidResponse) {
    try WorkerFrame.reply(Data(repeating: 0, count: 65_537), id: ticket)
  }
}

@Test func publicFactsAreDistinctFromAccessSecretsAndProcessInputs() throws {
  let allowed = Data(
    #"""
    {"public_key_sha256":"1234","server_sha256":"1234","root":"MIIB","point":"BB-9",
    "server":"example.invalid","challenge":"S-34","request_sha256":"abc","signature":"MEQC",
    "certificate":"MIIC","channel_sha256":"c12","receipt":{"scopes":["inventory:write","desired:read"]},
    "policy":{"allow_provisioning":false},"inventory":{"observed_at_ms":123456},
    "context_tokens":2048,"max_output_tokens":16}
    """#.utf8)
  _ = try WorkerFrame.request(.certification, id: ticket, body: allowed)
  for key in [
    "path", "cmd", "command", "disk_path", "ownerPath", "args", "cwd", "program", "env", "argv",
    "executable", "rpc", "shell", "script", "eval", "file", "api_key", "TOKEN", "secret",
    "password", "Authorization", "cookie", "refreshToken", "privateKey", "credentials", "bearer",
    "private_key_data", "commandLine", "commandline", "authorizationheader", "Options",
  ] {
    let item = Data(#"{"inner":[{"\#(key)":"x"}]}"#.utf8)
    #expect(throws: WorkerPipeError.invalidRequest) {
      try WorkerFrame.request(.prepare, id: ticket, body: item)
    }
  }
  for json in [
    #"{"scopes":["desired:read","admin"]}"#,
    #"{"tag":"file:///tmp/example"}"#, #"{"tag":"../a"}"#, #"{"a":"\u002fexample"}"#,
    #"{"extra":["Bearer test"]}"#, #"{"tag":"private key"}"#,
    #"{"context_tokens":"opaque"}"#, #"{"total_tokens":true}"#,
    #"{"inner":{"h":1,"\u0068":2}}"#, #"{"v":1,"v":2}"#, "null", "[]", "{}{}",
  ] {
    #expect(throws: WorkerPipeError.invalidRequest) {
      try WorkerFrame.request(.prepare, id: ticket, body: Data(json.utf8))
    }
  }
}
