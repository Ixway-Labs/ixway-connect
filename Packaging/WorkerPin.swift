import Darwin
import Foundation

/// Release-host helper. The device uses this same tree algorithm with root
/// ownership and a pinned, signed device application on the installed host.
@main
struct WorkerPin {
  static func main() {
    guard CommandLine.arguments.count == 3, geteuid() != 0 else { exit(64) }
    let directory = CommandLine.arguments[1]
    let version = CommandLine.arguments[2]
    var tree = WorkerTree(owner: geteuid(), version: version)
    do {
      print(try tree.digest(directory))
    } catch {
      FileHandle.standardError.write(Data("Cannot verify worker payload.\n".utf8))
      exit(65)
    }
  }
}
