import ConnectReport
import ConnectWorkerPipe

struct WorkerPreview: Equatable, Sendable {
  let planSHA256: String
  let storageBytes: Int64
  let additionalFreeBytes: Int64
}

/// The broker obtains approval, custody, inventory and policy independently.
/// The only runtime input from this process is the digest of the reviewed plan.
enum InstalledRuntimeWire {
  static func preview(_ reply: [String: Any]) throws -> WorkerPreview {
    guard reply.count == 3,
      let digest = reply["plan_sha256"] as? String, InstalledBytes.isDigest(digest),
      let storage = WorkerReply.integer(reply["storage_bytes"]), storage > 0,
      let additional = WorkerReply.integer(reply["additional_free_bytes"]), additional > 0
    else { throw EnrollmentError.invalidReply }
    return WorkerPreview(planSHA256: digest, storageBytes: storage, additionalFreeBytes: additional)
  }

  static func plan(_ digest: String) throws -> [String: String] {
    guard InstalledBytes.isDigest(digest) else { throw EnrollmentError.invalidReply }
    return ["plan_sha256": digest]
  }

  static func require(_ reply: [String: Any], phase: String) throws {
    guard reply.count == 1, reply["phase"] as? String == phase else {
      throw EnrollmentError.invalidReply
    }
  }

  static func resident(_ reply: [String: Any], bound: Bool) throws -> Int64 {
    guard reply.count == 2, reply["phase"] as? String == (bound ? "bound" : "loaded"),
      let bytes = WorkerReply.integer(reply["resident_bytes"]), bytes > 0
    else { throw EnrollmentError.invalidReply }
    return bytes
  }

  static func empty(_ reply: [String: Any]) throws {
    guard reply.isEmpty else { throw EnrollmentError.invalidReply }
  }
}
