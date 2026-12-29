import Darwin

@main
enum AttachmentHelper {
  static func main() {
    umask(0o077)
    let args = CommandLine.arguments
    guard args.count == 4, let port = UInt16(args[3]) else {
      Control.serve(nil)
      return
    }
    Control.serve(OwnedProcess.start(Launch(root: args[1], models: args[2], port: port)))
  }
}
