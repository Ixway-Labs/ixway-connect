import Darwin
import Foundation

/// Keep the launch observation and the accepted file descriptor check local.
/// A PID or a matching port number alone cannot identify an incarnation.
struct Boot: Equatable {
  let pid: pid_t
  let seconds: UInt64
  let micros: UInt64

  static func observe(_ pid: pid_t, parent: pid_t, executable: String) -> Boot? {
    var info = proc_bsdinfo()
    let length = Int32(MemoryLayout.stride(ofValue: info))
    var path = [UInt8](repeating: 0, count: 4_096)
    let size = path.withUnsafeMutableBytes {
      proc_pidpath(pid, $0.baseAddress, UInt32($0.count))
    }
    guard size > 0, size < path.count,
      String(bytes: path.prefix(Int(size)), encoding: .utf8) == executable,
      proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, length) == length,
      info.pbi_pid == pid, info.pbi_ppid == parent, info.pbi_uid == geteuid(),
      info.pbi_start_tvsec > 0
    else { return nil }
    return Boot(pid: pid, seconds: info.pbi_start_tvsec, micros: info.pbi_start_tvusec)
  }
}

enum RuntimeSockets {
  /// Verify the exact TCP four-tuple on the managed server's descriptors.
  /// Refuse oversized, missing or inconsistent process observations.
  static func owns(pid: pid_t, port: UInt16, remote: UInt16?) -> Bool {
    var entries = [proc_fdinfo](repeating: proc_fdinfo(), count: 1_024)
    let size = MemoryLayout<proc_fdinfo>.stride
    let bytes = entries.withUnsafeMutableBytes {
      proc_pidinfo(pid, PROC_PIDLISTFDS, 0, $0.baseAddress, Int32($0.count))
    }
    guard bytes > 0, bytes < entries.count * size, Int(bytes) % size == 0,
      port > 0, remote != 0
    else { return false }

    var listening = false
    var accepted = remote == nil
    for entry in entries.prefix(Int(bytes) / size) where entry.proc_fdtype == PROX_FDTYPE_SOCKET {
      var socket = socket_fdinfo()
      let count = Int32(MemoryLayout.stride(ofValue: socket))
      guard proc_pidfdinfo(pid, entry.proc_fd, PROC_PIDFDSOCKETINFO, &socket, count) == count
      else { return false }

      guard socket.psi.soi_kind == SOCKINFO_TCP else { continue }
      let tcp = socket.psi.soi_proto.pri_tcp
      let endpoint = tcp.tcpsi_ini
      let local = endpoint.insi_laddr.ina_46.i46a_addr4.s_addr
      let loopback = UInt32(INADDR_LOOPBACK).bigEndian
      let expected =
        socket.psi.soi_family == AF_INET && local == loopback
        && endpoint.insi_lport == Int32(port.bigEndian)
      if tcp.tcpsi_state == TSI_S_LISTEN {
        guard expected, !listening else { return false }
        listening = true
      }
      if expected, let remote, tcp.tcpsi_state == TSI_S_ESTABLISHED,
        endpoint.insi_fport == Int32(remote.bigEndian),
        endpoint.insi_faddr.ina_46.i46a_addr4.s_addr == loopback
      {
        accepted = true
      }
    }
    return accepted && listening
  }
}
