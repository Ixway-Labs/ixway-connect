import Darwin
import Foundation

/// The only process started by this component is a verified, immutable
/// packaged worker. It inherits stdin and stdout pipes and a null stderr.
struct WorkerChild: Sendable {
  let reader: Int32
  let writer: Int32
  let pid: pid_t?

  static func launch(_ release: WorkerRelease, cancelled: @Sendable () -> Bool) throws -> Self {
    let executable = try release.verifiedLauncher()
    let home = try accountHome()
    guard !cancelled() else { throw WorkerPipeError.cancelled }
    return try spawn(executable, home: home)
  }

  private static func accountHome() throws -> String {
    var account = passwd()
    var result: UnsafeMutablePointer<passwd>?
    var scratch = [CChar](repeating: 0, count: 16_384)
    return try scratch.withUnsafeMutableBufferPointer { buffer in
      let uid = getuid()
      guard getpwuid_r(uid, &account, buffer.baseAddress!, buffer.count, &result) == 0,
        result != nil, account.pw_uid == uid,
        let value = String(validatingCString: account.pw_dir), value.hasPrefix("/"),
        value != "/", !value.contains("\n"), !value.contains("\r")
      else { throw WorkerPipeError.unavailable }
      return value
    }
  }

  private static func spawn(_ executable: String, home: String) throws -> Self {
    var owned = Set<Int32>()
    defer { for fd in owned { close(fd) } }

    func pair() throws -> (Int32, Int32) {
      var fds = [Int32](repeating: -1, count: 2)
      guard pipe(&fds) == 0 else { throw WorkerPipeError.unavailable }
      owned.formUnion(fds)
      for index in fds.indices {
        let fd = fds[index]
        if fd <= STDERR_FILENO {
          let replacement = fcntl(fd, F_DUPFD_CLOEXEC, 3)
          guard replacement >= 0 else { throw WorkerPipeError.unavailable }
          owned.insert(replacement)
          owned.remove(fd)
          close(fd)
          fds[index] = replacement
        } else if fcntl(fd, F_SETFD, FD_CLOEXEC) != 0 {
          throw WorkerPipeError.unavailable
        }
      }
      return (fds[0], fds[1])
    }

    let (input, writer) = try pair()
    let (reader, output) = try pair()
    try configure(reader: reader, writer: writer)

    var actions: posix_spawn_file_actions_t?
    var attributes: posix_spawnattr_t?
    guard posix_spawn_file_actions_init(&actions) == 0 else { throw WorkerPipeError.unavailable }
    defer { posix_spawn_file_actions_destroy(&actions) }
    guard posix_spawnattr_init(&attributes) == 0 else { throw WorkerPipeError.unavailable }
    defer { posix_spawnattr_destroy(&attributes) }

    let chdir: Int32
    if #available(macOS 26, *) {
      chdir = posix_spawn_file_actions_addchdir(&actions, "/")
    } else {
      chdir = posix_spawn_file_actions_addchdir_np(&actions, "/")
    }
    let flags = Int16(POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF)
    var empty = sigset_t()
    var signals = sigset_t()
    guard chdir == 0,
      posix_spawn_file_actions_adddup2(&actions, input, STDIN_FILENO) == 0,
      posix_spawn_file_actions_adddup2(&actions, output, STDOUT_FILENO) == 0,
      posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) == 0,
      sigemptyset(&empty) == 0, sigemptyset(&signals) == 0,
      sigaddset(&signals, SIGPIPE) == 0, sigaddset(&signals, SIGTERM) == 0,
      posix_spawnattr_setsigmask(&attributes, &empty) == 0,
      posix_spawnattr_setsigdefault(&attributes, &signals) == 0,
      posix_spawnattr_setflags(&attributes, flags) == 0
    else { throw WorkerPipeError.unavailable }

    func duplicate(_ value: String) -> UnsafeMutablePointer<CChar>? {
      value.withCString { pointer in Darwin.strdup(pointer) }
    }
    var args = [executable, "--control"].map(duplicate)
    var env = ["PATH=/usr/bin:/bin", "LANG=C", "HOME=" + home].map(duplicate)
    defer {
      for item in args { free(item) }
      for item in env { free(item) }
    }
    guard !args.contains(nil), !env.contains(nil) else { throw WorkerPipeError.unavailable }
    args.append(nil)
    env.append(nil)
    var pid: pid_t = 0
    guard posix_spawn(&pid, executable, &actions, &attributes, &args, &env) == 0 else {
      throw WorkerPipeError.unavailable
    }
    owned.remove(reader)
    owned.remove(writer)
    return WorkerChild(reader: reader, writer: writer, pid: pid)
  }

  static func configure(reader: Int32, writer: Int32) throws {
    for fd in [reader, writer] {
      let flags = fcntl(fd, F_GETFL)
      guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0,
        fcntl(fd, F_SETFD, FD_CLOEXEC) == 0
      else { throw WorkerPipeError.unavailable }
    }
    // Per-file suppression, including on a write racing a closed receiver.
    guard fcntl(writer, F_SETNOSIGPIPE, 1) == 0, fcntl(writer, F_GETNOSIGPIPE) == 1 else {
      throw WorkerPipeError.unavailable
    }
  }

  /// Sole waiter for this direct child. Give stdin EOF a chance to trigger
  /// orderly shutdown before escalating. Never signal a process group.
  func reap() {
    guard let pid, pid > 1 else { return }
    DispatchQueue.global(qos: .utility).async {
      var status: Int32 = 0
      for step in 0...120 {
        var result: pid_t
        repeat { result = waitpid(pid, &status, WNOHANG) } while result < 0 && errno == EINTR
        guard result == 0 else { return }
        if step == 20 || step == 120 {
          _ = kill(pid, step == 20 ? SIGTERM : SIGKILL)
        }
        usleep(10_000)
      }
      while waitpid(pid, &status, 0) < 0 && errno == EINTR {}
    }
  }
}
