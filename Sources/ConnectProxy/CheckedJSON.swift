import ConnectWire
import Foundation

enum CheckedJSON {
  static func object(_ bytes: Data) throws -> [String: Any] {
    guard let value = try? ConnectWire.CheckedJSON.object(bytes) else {
      throw ProxyError.unsupportedConfiguration
    }
    return value
  }

  static func updatingEnvironment(_ bytes: Data, values: [String: String]) throws -> Data {
    guard let output = try? ConnectWire.CheckedJSON.updatingEnvironment(bytes, values: values)
    else {
      throw ProxyError.unsupportedConfiguration
    }
    return output
  }
}
