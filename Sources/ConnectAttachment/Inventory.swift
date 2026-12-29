import Darwin
import Foundation

/// Hashes and signatures are checked before startup. Keep a cheap independent
/// change detector for every file, directory and library link in the owned
/// immutable trees. Do not assume second-resolution modification times.
struct Inventory: Equatable {
  private struct Stamp: Equatable {
    let device: dev_t
    let inode: ino_t
    let mode: mode_t
    let links: nlink_t
    let length: off_t
    let seconds: Int
    let nanos: Int

    init?(_ path: String) {
      var info = stat()
      guard lstat(path, &info) == 0, info.st_uid == geteuid() else { return nil }
      device = info.st_dev
      inode = info.st_ino
      mode = info.st_mode
      links = info.st_nlink
      length = info.st_size
      seconds = info.st_ctimespec.tv_sec
      nanos = info.st_ctimespec.tv_nsec
    }
  }

  private var records: [String: Stamp] = [:]

  init?(root: String) {
    for name in [".ixway-owned-v1", "runtime", "models"] {
      guard add(root + "/" + name, depth: 0) else { return nil }
    }
  }

  private mutating func add(_ path: String, depth: Int) -> Bool {
    guard records.count < 128, depth < 8, let stamp = Stamp(path) else { return false }
    records[path] = stamp
    switch stamp.mode & S_IFMT {
    case S_IFDIR:
      guard stamp.mode & 0o022 == 0,
        let children = try? FileManager.default.contentsOfDirectory(atPath: path),
        children.count < 128
      else { return false }
      for name in children {
        if !add(path + "/" + name, depth: depth + 1) { return false }
      }
      return true
    case S_IFREG:
      return stamp.links == 1 && stamp.mode & 0o022 == 0
    case S_IFLNK:
      guard let target = try? FileManager.default.destinationOfSymbolicLink(atPath: path) else {
        return false
      }
      return !target.contains("/") && target.hasSuffix(".dylib")
    default: return false
    }
  }
}
