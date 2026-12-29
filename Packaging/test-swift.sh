#!/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
scratch=$(mktemp -d "${TMPDIR:-/tmp}/connect-test.XXXXXXXX")
trap 'rm -rf "$scratch"' EXIT
source Packaging/swift-env.sh
swift_environment "$scratch"
toolchain=$(dirname "$(dirname "$(xcrun --find swiftc)")")
plugins="$toolchain/lib/swift/host/plugins/testing"
if [[ "$toolchain" == */CommandLineTools/usr && -d "$plugins" ]]; then
  set -- -Xswiftc -plugin-path -Xswiftc "$plugins" "$@"
fi
swift test -j 3 --disable-xctest -Xswiftc -warnings-as-errors "$@"
