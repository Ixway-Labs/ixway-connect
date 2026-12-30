import CryptoKit
import Foundation

struct ManagedFile: Codable {
  let path: String
  let original: FileImage?
  let installed: Data
  let port: UInt16
  // Older journals must stay readable for exact restoration. Only the
  // reviewed renderer can mark a file as using the current retry settings.
  var retryPolicyRevision: Int?
}

struct FileChange {
  let path: String
  let before: FileImage?
  let after: FileImage?
}

/// The journal contains prior client settings, possibly including provider
/// credentials. The key lives in the service's Keychain, separate from grants.
struct ConfigurationJournal {
  struct Pending: Codable {
    let path: String
    let previous: FileImage?
    let intended: Data?
  }

  struct Snapshot: Codable {
    var version = 1
    var managed: [ProxyTool: ManagedFile] = [:]
    var pending: [Pending] = []
  }

  struct Current {
    let snapshot: Snapshot
    let revision: Data?

    func requireClean() throws {
      if !snapshot.pending.isEmpty { throw ProxyError.recoveryRequired }
    }
  }

  let files: ConfigurationFiles
  let identity: LocalIdentity

  func load() throws -> Current {
    guard let file = try files.read(ConfigurationFiles.journal) else {
      return Current(snapshot: Snapshot(), revision: nil)
    }
    do {
      guard file.mode == 0o600 else { throw ProxyError.recoveryRequired }
      let box = try AES.GCM.SealedBox(combined: file.bytes)
      let data = try AES.GCM.open(
        box, using: identity.journalKey, authenticating: identity.scope.fingerprint)
      let stored = try JSONDecoder().decode(Snapshot.self, from: data)
      guard stored.version == 1, Set(stored.managed.values.map(\.port)).count <= 1,
        stored.managed.keys.allSatisfy({ identity.scope.tools[$0] != nil })
      else { throw ProxyError.recoveryRequired }
      return Current(snapshot: stored, revision: file.fingerprint)
    } catch {
      throw ProxyError.recoveryRequired
    }
  }

  private func save(_ state: Snapshot, replacing previous: Data?) throws -> Data? {
    let image: FileImage?
    if state.pending.isEmpty && state.managed.isEmpty {
      image = nil
    } else {
      do {
        let data = try JSONEncoder().encode(state)
        let box = try AES.GCM.seal(
          data, using: identity.journalKey, authenticating: identity.scope.fingerprint)
        guard let bytes = box.combined else { throw ProxyError.storageUnavailable }
        image = FileImage(bytes)
      } catch {
        throw ProxyError.storageUnavailable
      }
    }
    try files.replace(ConfigurationFiles.journal, with: image, expecting: previous)
    return image?.fingerprint
  }

  /// Persist all prior images before the first write. Changes to files outside
  /// this process are checked both here and immediately before each replacement.
  func prepare(_ changes: [FileChange], current: Current) throws -> Data {
    try current.requireClean()
    var state = current.snapshot
    for change in changes {
      guard try files.read(change.path) == change.before else {
        throw ProxyError.configurationChanged
      }
      state.pending.append(
        Pending(path: change.path, previous: change.before, intended: change.after?.fingerprint))
    }
    guard !changes.isEmpty, let revision = try save(state, replacing: current.revision) else {
      throw ProxyError.storageUnavailable
    }
    return revision
  }

  /// Call with the configuration lock held. A crash leaves the prior state
  /// available for explicit recovery by a newly started service.
  func transact(_ changes: [FileChange], current: Current, managed: [ProxyTool: ManagedFile]) throws
  {
    let revision = try prepare(changes, current: current)
    do {
      for change in changes {
        try files.replace(change.path, with: change.after, expecting: change.before?.fingerprint)
      }
      _ = try save(Snapshot(managed: managed), replacing: revision)
    } catch {
      guard (try? recover()) == true else { throw ProxyError.recoveryRequired }
      throw error
    }
  }

  /// Preflight every file, even the ones that may never have been written.
  /// A conflict anywhere leaves the whole transaction available for inspection.
  func recover() throws -> Bool {
    let current = try load()
    var previous = current.snapshot
    guard !previous.pending.isEmpty else { return false }
    for change in previous.pending {
      let found = try files.read(change.path)?.fingerprint
      guard found == change.previous?.fingerprint || found == change.intended else {
        throw ProxyError.configurationChanged
      }
    }
    for change in previous.pending.reversed() {
      if try files.read(change.path)?.fingerprint != change.previous?.fingerprint {
        try files.replace(change.path, with: change.previous, expecting: change.intended)
      }
    }
    previous.pending.removeAll()
    _ = try save(previous, replacing: current.revision)
    return true
  }
}
