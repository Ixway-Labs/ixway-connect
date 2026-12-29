import CryptoKit
import Foundation

// Ephemeral in-memory test issuer for exercising the real enrollment
// verifier. No stored signing keys, certificate files or TLS listener.
struct InstalledFixtureIssuer: Sendable {
  private let key = P256.Signing.PrivateKey()

  func certificate(for point: Data? = nil) throws -> Data {
    let ca = point == nil
    let serial = Data([2, 1, ca ? 1 : 2])
    let algorithm = Data([0x30, 10, 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2])
    let ec = Data([
      0x30, 0x13, 6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1, 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3,
      1, 7,
    ])
    let subject = tag(0x30, ec + tag(3, Data([0]) + (point ?? key.publicKey.x963Representation)))
    let constraints = tag(0x30, ca ? Data([1, 1, 255]) : Data())
    let usage = tag(3, ca ? Data([1, 6]) : Data([7, 128]))
    var extensions = item(19, constraints) + item(15, usage)
    if !ca {
      let client = Data([6, 8, 0x2b, 6, 1, 5, 5, 7, 3, 2])
      extensions += item(37, tag(0x30, client), critical: false)
    }
    let issuer = name("Temporary inventory issuer")
    var body = Data([0xa0, 3, 2, 1, 2]) + serial + algorithm + issuer
    body += tag(0x30, utc(-60) + utc(3600))
    body += (ca ? issuer : name("test-client"))
    body += subject + tag(0xa3, tag(0x30, extensions))
    let signed = tag(0x30, body)
    let signature = try key.signature(for: signed).derRepresentation
    return tag(0x30, signed + algorithm + tag(3, Data([0]) + signature))
  }

  private func name(_ label: String) -> Data {
    let attribute = Data([6, 3, 0x55, 4, 3]) + tag(12, Data(label.utf8))
    return tag(0x30, tag(0x31, tag(0x30, attribute)))
  }

  private func utc(_ offset: TimeInterval) -> Data {
    let date = DateFormatter()
    date.locale = Locale(identifier: "en_US_POSIX")
    date.timeZone = TimeZone(secondsFromGMT: 0)
    date.dateFormat = "yyMMddHHmmss'Z'"
    return tag(23, Data(date.string(from: Date(timeIntervalSinceNow: offset)).utf8))
  }

  private func item(_ code: UInt8, _ value: Data, critical: Bool = true) -> Data {
    var record = Data([6, 3, 0x55, 0x1d, code])
    if critical { record += Data([1, 1, 255]) }
    return tag(0x30, record + tag(4, value))
  }

  private func tag(_ type: UInt8, _ body: Data) -> Data {
    let n = body.count
    if n < 128 { return Data([type, UInt8(n)]) + body }
    if n < 256 { return Data([type, 0x81, UInt8(n)]) + body }
    return Data([type, 0x82, UInt8(n >> 8), UInt8(n & 255)]) + body
  }
}
