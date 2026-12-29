import ConnectServiceCore
import Foundation

// The access proxy owns its own state. Starting this agent never launches
// the inference worker or reads a device credential.
do {
  guard geteuid() != 0 else { throw ServiceError.untrustedIdentity }
  switch Array(CommandLine.arguments.dropFirst()) {
  case ["--serve"]:
    _ = try KeychainAccessStore()
    let host = try ServiceHost { .stopped }
    host.start()
    withExtendedLifetime(host) {
      RunLoop.main.run()
    }
  case ["--check"]:
    try ServiceHost.checkLocalChannel().stop()
    print("Ixway Connect local channel ready, registration and access unchecked")
  case ["--idle-lab"]:
    // Park without a login item, real credential or externally named endpoint.
    let host = try ServiceHost.checkLocalChannel()
    withExtendedLifetime(host) { RunLoop.main.run() }
  default:
    FileHandle.standardError.write(
      Data("Usage: ixway-connect-service --serve | --check | --idle-lab\n".utf8))
    exit(64)
  }
} catch {
  FileHandle.standardError.write(
    Data("Ixway Connect service unavailable. Check installation and signing.\n".utf8))
  exit(1)
}
