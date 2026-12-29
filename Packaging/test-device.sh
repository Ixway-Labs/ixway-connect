#!/bin/bash
# Inspect a development device application without starting the UI or worker.
set -euo pipefail
umask 077
export LC_ALL=C
[[ $# == 1 || $# == 2 ]] || { echo "Usage: Packaging/test-device.sh DEVICE [ACCESS]" >&2; exit 64; }
here=$(cd "$(dirname "$0")" && pwd -P)
contents="$1/Contents"
executable="$contents/MacOS/ixway-connect-device"
plist="$contents/Info.plist"
"$here/audit.sh" "$1"
[[ $(find "$1" -type f | wc -l) -eq 4 && -x "$executable" ]] || exit 65
[[ $(plutil -extract CFBundleIdentifier raw "$plist") == ai.ixway.connect.device ]] || exit 65
[[ $(plutil -extract CFBundleExecutable raw "$plist") == ixway-connect-device ]] || exit 65
for key in CFBundleShortVersionString CFBundleVersion; do
  [[ $(plutil -extract "$key" raw "$plist") == "$(cat "$here/../VERSION")" ]] || exit 65
done
cmp "$here/../LICENSE" "$contents/Resources/LICENSE"
cmp "$here/../VERSION" "$contents/Resources/VERSION"
exclude() {
  if grep -raqlE "$1" "$2"; then
    echo 'Unexpected component in application' >&2
    exit 65
  else
    [[ $? == 1 ]] || exit 65
  fi
}
exclude 'ConnectAccess|ConnectProxy|ConnectServiceCore|ai\.ixway\.connect\.service' "$contents"
if [[ $# == 2 ]]; then
  "$here/audit.sh" "$2"
  exclude 'ConnectDeviceControl|ConnectReport|ConnectWorkerPipe|ai\.ixway\.connect\.device' "$2/Contents"
fi
echo 'Separate device application checks passed'
