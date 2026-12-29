import CryptoKit
import Darwin
import Foundation

struct FileImage: Codable, Equatable {
  let bytes: Data
  let mode: UInt16

  init(_ bytes: Data, mode: UInt16 = 0o600) {
    self.bytes = bytes
    self.mode = mode
  }

  var fingerprint: Data {
    var hash = SHA256()
    hash.update(data: Data([UInt8(mode >> 8), UInt8(mode & 255)]))
    hash.update(data: bytes)
    return Data(hash.finalize())
  }
}

/// File operations walk from the approved home using directory descriptors.
/// Neither links nor special files are valid configuration or journal targets.
struct ConfigurationFiles: Sendable {
  static let journal = "Library/Application Support/Ixway Connect/Tools/configuration.enc"
  static let fileLimit = 4_000_000
  let home: URL

  init(home: URL) throws {
    guard home.isFileURL, home.path.hasPrefix("/"), home.path != "/" else {
      throw ProxyError.unsafePath
    }
    self.home = home.standardizedFileURL
    let fd = try root()
    Darwin.close(fd)
  }

  func relative(_ url: URL) throws -> String {
    let prefix = home.path + "/"
    let absolute = url.standardizedFileURL.path
    guard url.isFileURL, absolute.hasPrefix(prefix), !absolute.utf8.contains(0) else {
      throw ProxyError.unsafePath
    }
    return String(absolute.dropFirst(prefix.count))
  }

  func locked<T>(_ perform: () throws -> T) throws -> T {
    guard let (directory, _) = try parent(Self.journal, create: true) else {
      throw ProxyError.storageUnavailable
    }
    defer { Darwin.close(directory) }
    guard flock(directory, LOCK_EX | LOCK_NB) == 0 else { throw ProxyError.busy }
    defer { _ = flock(directory, LOCK_UN) }
    return try perform()
  }

  func read(_ path: String) throws -> FileImage? {
    guard let (directory, name) = try parent(path, create: false) else { return nil }
    defer { Darwin.close(directory) }
    return try read(directory, name, limit: path == Self.journal ? 32_000_000 : Self.fileLimit)
  }

  func replace(_ path: String, with image: FileImage?, expecting previous: Data?) throws {
    guard let (directory, name) = try parent(path, create: image != nil) else {
      if previous == nil { return }
      throw ProxyError.configurationChanged
    }
    defer { Darwin.close(directory) }
    let limit = path == Self.journal ? 32_000_000 : Self.fileLimit
    let temporary = ".ixway-" + UUID().uuidString
    if let image {
      guard image.bytes.count <= limit else { throw ProxyError.unsupportedConfiguration }
      let fd = openat(
        directory, temporary, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0o600)
      guard fd >= 0 else { throw ProxyError.storageUnavailable }
      defer { Darwin.close(fd) }
      do {
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
        try file.write(contentsOf: image.bytes)
        guard fchmod(fd, image.mode) == 0, fsync(fd) == 0 else {
          throw ProxyError.storageUnavailable
        }
      } catch {
        unlinkat(directory, temporary, 0)
        throw ProxyError.storageUnavailable
      }
    }
    defer { if image != nil { unlinkat(directory, temporary, 0) } }
    guard try read(directory, name, limit: limit)?.fingerprint == previous else {
      throw ProxyError.configurationChanged
    }
    if image == nil {
      if previous != nil && unlinkat(directory, name, 0) != 0 {
        throw ProxyError.storageUnavailable
      }
    } else if previous == nil {
      guard renameatx_np(directory, temporary, directory, name, UInt32(RENAME_EXCL)) == 0 else {
        throw ProxyError.configurationChanged
      }
    } else {
      guard renameat(directory, temporary, directory, name) == 0 else {
        throw ProxyError.storageUnavailable
      }
    }
    guard fsync(directory) == 0 else { throw ProxyError.storageUnavailable }
  }

  private func read(_ directory: Int32, _ name: String, limit: Int) throws -> FileImage? {
    let fd = openat(directory, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)
    if fd < 0 && errno == ENOENT { return nil }
    guard fd >= 0 else { throw ProxyError.unsafePath }
    defer { Darwin.close(fd) }
    var info = stat()
    guard fstat(fd, &info) == 0, info.st_uid == geteuid(), info.st_nlink == 1,
      (info.st_mode & S_IFMT) == S_IFREG, info.st_mode & 0o7000 == 0, info.st_size >= 0,
      info.st_size <= limit
    else { throw ProxyError.unsafePath }
    do {
      let data =
        try FileHandle(fileDescriptor: fd, closeOnDealloc: false).read(upToCount: limit + 1)
        ?? Data()
      guard data.count == info.st_size else { throw ProxyError.configurationChanged }
      return FileImage(data, mode: info.st_mode & 0o777)
    } catch let error as ProxyError {
      throw error
    } catch {
      throw ProxyError.storageUnavailable
    }
  }

  private func root() throws -> Int32 {
    let fd = open(home.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
    guard fd >= 0 else { throw ProxyError.unsafePath }
    var info = stat()
    guard fstat(fd, &info) == 0, info.st_uid == geteuid(), info.st_mode & 0o022 == 0 else {
      Darwin.close(fd)
      throw ProxyError.unsafePath
    }
    return fd
  }

  private func parent(_ path: String, create: Bool) throws -> (Int32, String)? {
    var pieces = path.components(separatedBy: "/")
    guard !pieces.isEmpty, pieces.count <= 64,
      pieces.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." && !$0.utf8.contains(0) })
    else { throw ProxyError.unsafePath }
    let name = pieces.removeLast()
    var directory = try root()
    for piece in pieces {
      let flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
      var next = openat(directory, piece, flags)
      if next < 0 && errno == ENOENT {
        if !create {
          Darwin.close(directory)
          return nil
        }
        if mkdirat(directory, piece, 0o700) == 0 || errno == EEXIST {
          next = openat(directory, piece, flags)
        }
      }
      Darwin.close(directory)
      guard next >= 0 else { throw ProxyError.unsafePath }
      var info = stat()
      guard fstat(next, &info) == 0, info.st_uid == geteuid(), info.st_mode & 0o022 == 0 else {
        Darwin.close(next)
        throw ProxyError.unsafePath
      }
      directory = next
    }
    return (directory, name)
  }
}
