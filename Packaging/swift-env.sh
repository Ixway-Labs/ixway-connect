# shellcheck shell=bash
# Sourced by the local Swift test and staging commands with a temporary directory.
swift_environment() {
  local temporary="$1" toolchain api module target private
  toolchain=$(dirname "$(dirname "$(xcrun --find swiftc)")")
  api="$toolchain/lib/swift/pm/ManifestAPI"
  module="$api/PackageDescription.swiftmodule"
  target="$(uname -m)-apple-macos"
  private="$module/$target.private.swiftinterface"

  # A CLT update can leave an older, incompatible private interface alongside
  # Swift 6. Prefer the matching public interface without altering the SDK.
  if [[ -z "${SWIFTPM_CUSTOM_LIBS_DIR:-}" && -f "$private" ]] &&
     grep -q swiftLanguageModes "$module/$target.swiftinterface" &&
     ! grep -q swiftLanguageModes "$private"; then
    export SWIFTPM_CUSTOM_LIBS_DIR="$temporary/swift-libs"
    local destination="$SWIFTPM_CUSTOM_LIBS_DIR/ManifestAPI"
    mkdir -p "$destination/PackageDescription.swiftmodule"
    cp "$api/libPackageDescription.dylib" "$destination/"
    cp "$module/$target.swiftinterface" "$module/$target.swiftdoc" \
      "$destination/PackageDescription.swiftmodule/"
  fi
}
