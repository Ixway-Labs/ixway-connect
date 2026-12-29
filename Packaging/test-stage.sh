#!/bin/bash
# Run only on freshly built, unsigned development components.
set -euo pipefail
umask 077
[[ $# == 1 || $# == 2 ]] || { echo "Usage: Packaging/test-stage.sh ACCESS [WORKER]" >&2; exit 64; }
here=$(cd "$(dirname "$0")" && pwd -P)
scratch=$(mktemp -d "${TMPDIR:-/tmp}/connect-stage-test.XXXXXXXX")
trap 'rm -rf "$scratch"' EXIT
export HOME="$scratch/empty home"
mkdir "$HOME"

reject() {
  local expected="$1"
  shift
  if "$@" >/dev/null 2>&1; then
    echo "Unexpected success" >&2; exit 1
  else
    [[ $? == "$expected" ]]
  fi
}

cp -R "$1" "$scratch/Access Only"
contents="$scratch/Access Only/Contents"
helper="$contents/Helpers/ixway-connect-service"
"$here/audit.sh" "$scratch/Access Only"
[[ $(find "$contents" -type f | wc -l) -eq 6 ]]
[[ -x "$contents/MacOS/ixway-connect" ]]
[[ $(plutil -extract CFBundleExecutable raw "$contents/Info.plist") == ixway-connect ]]
[[ $(plutil -extract CFBundleIdentifier raw "$contents/Info.plist") == ai.ixway.connect ]]
[[ $(plutil -extract CFBundleShortVersionString raw "$contents/Info.plist") == "$(cat "$here/../VERSION")" ]]
cmp "$here/../LICENSE" "$contents/Resources/LICENSE"
/usr/bin/env -i HOME="$HOME" PATH=/usr/bin:/bin "$helper" --check
reject 1 "$helper" --serve
reject 64 "$helper" --check extra
reject 73 "$here/stage.sh" access "$scratch/Access Only"
ln -s "$helper" "$contents/link"
reject 1 "$here/audit.sh" "$contents"

if [[ $# == 2 ]]; then
  worker="$scratch/Optional Worker"
  cp -R "$2" "$worker"
  "$here/audit.sh" "$worker"
  [[ -z $(find "$worker" \( -name COOKIE -o -name epmd -o -name erl_call -o -name remote.vm.args \) -print -quit) ]]
  cmp "$here/../LICENSE" "$worker/LICENSE"
  [[ ! -e "$1/Contents/Helpers/ixway-connect-attachment" ]]
  [[ $("$worker/bin/ixway-connect-attachment" </dev/null) == REFUSED ]]
  launcher="$worker/bin/ixway-worker"
  /usr/bin/env -i HOME="$HOME" PATH=/usr/bin:/bin ERL_FLAGS=invalid \
    ERL_LIBS=/invalid RELEASE_DISTRIBUTION=name "$launcher" --check
  reject 64 "$launcher" --eval
  reject 64 "$launcher" --run extra
  echo '../bad 0.1.0' > "$worker/releases/start_erl.data"
  reject 65 "$launcher" --check
fi
echo "Development component checks passed"
