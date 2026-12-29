import ConnectWire
import CryptoKit
import Darwin
import Foundation

/// The update tree holds only an installer in a fresh private directory.
/// It never contains user settings, device credentials or execution journals.
public struct StagedInstaller: Sendable {
  public let manifest: VerifiedRelease
  public let file: URL
  fileprivate let volume: dev_t
  fileprivate let inode: ino_t

  public func verify(now: Int64) throws {
    try manifest.requireFresh(now)
    try verifyFile()
  }

  private func verifyFile() throws {
    let fd = Darwin.open(file.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
    guard fd >= 0 else { throw UpdateError.storage }
    let reader = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    defer { try? reader.close() }
    var info = stat()
    guard fstat(fd, &info) == 0, info.st_uid == geteuid(), info.st_dev == volume,
      info.st_ino == inode,
      info.st_nlink == 1, info.st_mode & S_IFMT == S_IFREG, info.st_mode & 0o777 == 0o600,
      info.st_size == manifest.release.bytes
    else { throw UpdateError.stale }
    var h = SHA256()
    var bytes = 0
    while let chunk = try reader.read(upToCount: 65_536), !chunk.isEmpty {
      bytes += chunk.count
      guard bytes <= manifest.release.bytes else { throw UpdateError.corrupt }
      h.update(data: chunk)
    }
    guard bytes == manifest.release.bytes,
      h.finalize().map({ String(format: "%02x", $0) }).joined() == manifest.release.sha256
    else { throw UpdateError.corrupt }
  }

  /// Refuse to remove changed content. Never recurse into the directory.
  public func discard() throws {
    try verifyFile()
    guard unlink(file.path) == 0 else { throw UpdateError.storage }
    _ = rmdir(file.deletingLastPathComponent().path)
  }
}

private final class NoRedirect: NSObject, URLSessionTaskDelegate {
  func urlSession(
    _ session: URLSession, task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
    completionHandler: @escaping @Sendable (URLRequest?) -> Void
  ) {
    completionHandler(nil)
  }
}

extension VerifiedRelease {
  public func download(to directory: URL) async throws -> StagedInstaller {
    let clock = { Int64(Date().timeIntervalSince1970) }
    try requireFresh(clock())
    let config = Gateway.configuration()
    config.timeoutIntervalForRequest = 15
    config.timeoutIntervalForResource = 300
    let session = URLSession(configuration: config, delegate: NoRedirect(), delegateQueue: nil)
    defer { session.invalidateAndCancel() }
    var request = URLRequest(url: url)
    request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
    do {
      let (stream, reply) = try await session.bytes(for: request)
      guard let http = reply as? HTTPURLResponse, http.statusCode == 200, http.url == url,
        http.expectedContentLength == release.bytes,
        http.value(forHTTPHeaderField: "Content-Range") == nil,
        (http.value(forHTTPHeaderField: "Content-Encoding") ?? "identity").lowercased()
          == "identity"
      else { throw UpdateError.transport }
      let writer = try Transfer(self, directory: directory)
      var buffer = Data()
      for try await byte in stream {
        buffer.append(byte)
        if buffer.count == 65536 {
          try Task.checkCancellation()
          try writer.receive(buffer)
          buffer.removeAll(keepingCapacity: true)
        }
      }
      try Task.checkCancellation()
      if !buffer.isEmpty { try writer.receive(buffer) }
      return try writer.finish(now: clock())
    } catch let issue as UpdateError { throw issue } catch { throw UpdateError.transport }
  }
}

/// A failed or cancelled transfer is never resumed from a caller-supplied
/// offset. A later attempt starts a fresh file and checks the whole digest.
final class Transfer {
  private let candidate: StagedInstaller
  private let writer: FileHandle
  private let deadline: ContinuousClock.Instant
  private var last: ContinuousClock.Instant
  private var bytes = 0
  private var saved = false
  private var failed = false

  init(_ manifest: VerifiedRelease, directory: URL, start: ContinuousClock.Instant = .now) throws {
    guard directory.isFileURL, !directory.path.contains(where: { $0.isNewline }),
      directory.path == directory.resolvingSymlinksInPath().path
    else {
      throw UpdateError.storage
    }
    let root = directory.appendingPathComponent("connect-" + UUID().uuidString, isDirectory: true)
    let url = root.appendingPathComponent("Installer.pkg")
    guard mkdir(root.path, 0o700) == 0 else { throw UpdateError.storage }
    let fd = Darwin.open(url.path, O_WRONLY | O_NOFOLLOW | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
    guard fd >= 0 else {
      _ = rmdir(root.path)
      throw UpdateError.storage
    }
    var info = stat()
    guard fstat(fd, &info) == 0, info.st_mode & 0o777 == 0o600, info.st_nlink == 1 else {
      _ = Darwin.close(fd)
      _ = unlink(url.path)
      _ = rmdir(root.path)
      throw UpdateError.storage
    }
    self.candidate = StagedInstaller(
      manifest: manifest, file: url, volume: info.st_dev, inode: info.st_ino)
    self.writer = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    self.last = start
    self.deadline = start.advanced(by: .seconds(300))
  }

  deinit {
    if !saved {
      try? writer.close()
      var info = stat()
      if lstat(candidate.file.path, &info) == 0, info.st_dev == candidate.volume,
        info.st_ino == candidate.inode, info.st_nlink == 1
      {
        _ = unlink(candidate.file.path)
      }
      _ = rmdir(candidate.file.deletingLastPathComponent().path)
    }
  }

  private func check(_ time: ContinuousClock.Instant) throws {
    guard !failed, !saved, time >= last, time < deadline,
      time < last.advanced(by: .seconds(15))
    else {
      failed = true
      throw UpdateError.transport
    }
  }

  func receive(_ chunk: Data, at time: ContinuousClock.Instant = .now) throws {
    try check(time)
    failed = true
    guard !chunk.isEmpty, chunk.count <= 65536,
      chunk.count <= candidate.manifest.release.bytes - bytes
    else {
      throw UpdateError.corrupt
    }
    try writer.write(contentsOf: chunk)
    bytes += chunk.count
    last = time
    failed = false
  }

  func finish(now: Int64, at time: ContinuousClock.Instant = .now) throws -> StagedInstaller {
    try check(time)
    failed = true
    guard bytes == candidate.manifest.release.bytes else { throw UpdateError.incomplete }
    try writer.synchronize()
    try writer.close()
    try candidate.verify(now: now)
    saved = true
    return candidate
  }
}
