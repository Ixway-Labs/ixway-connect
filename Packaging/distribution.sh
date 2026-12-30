#!/bin/bash
# Local packaging only. Signing requires a separately authorized release
# workspace. This command never submits, installs or publishes a package.
set -euo pipefail
umask 077
export LC_ALL=C
usage() {
  echo 'Usage: distribution.sh rehearse|sign access|device OUT | rehearse|sign worker OUT OTP_ROOT' >&2
  exit 64
}

require_release_workspace() {
  [[ "${CONNECT_SOURCE:-}" =~ ^[0-9a-f]{40}$ ]] || exit 65
  [[ "${GATEWAY_SOURCE:-}" =~ ^[0-9a-f]{40}$ ]] || exit 65
  [[ $(git rev-parse HEAD) == "$CONNECT_SOURCE" ]] || exit 65
  [[ -z $(git status --porcelain --untracked-files=all) ]] || exit 65
  [[ "${TEAM_ID:-}" =~ ^[A-Z0-9]{10}$ ]] || exit 65
  [[ "${APP_IDENTITY:-}" == "Developer ID Application: "*" ($TEAM_ID)" ]] || exit 65
  [[ "${INSTALLER_IDENTITY:-}" == "Developer ID Installer: "*" ($TEAM_ID)" ]] || exit 65
}

sign_code() {
  local subject="$1"
  shift
  codesign --force --sign "$APP_IDENTITY" --timestamp --options runtime "$@" "$subject"
  codesign --verify --strict -R="anchor apple generic and certificate leaf[subject.OU] = \"$TEAM_ID\"" "$subject"
}

decode_profile() {
  /usr/bin/security cms -D -i "$1" -o "$2"
}

prepare_bundle() {
  local target="$1" id="$2" template="$3" profile="$4"
  local decoded="$work/$template.plist" claims="$work/$template.entitlements"
  local embedded="$target/Contents/embedded.provisionprofile"
  [[ "$profile" == /* && -f "$profile" && ! -L "$profile" ]] || exit 65
  # Decode the copy that goes into the bundle. Never reopen the source.
  cp "$profile" "$embedded"
  chmod 644 "$embedded"
  decode_profile "$embedded" "$decoded"
  sed "s/\$(DEVELOPMENT_TEAM)/$TEAM_ID/g" "Packaging/$template.entitlements" > "$claims"
  plutil -lint -s "$claims"
  /usr/bin/python3 -I Packaging/check-profile.py "$decoded" "$claims" "$TEAM_ID" "$id" || exit 65
}

sign_bundle() {
  sign_code "$1" --identifier "$2" --entitlements "$work/$3.entitlements" --generate-entitlement-der
}

check_application_modes() {
  local invalid
  invalid=$(cd "$1" && find . ! \
    \( \( -type d -perm 0755 \) -o \
       \( -type f -path '*/Contents/MacOS/*' -perm 0755 \) -o \
       \( -type f ! -path '*/Contents/MacOS/*' -perm 0644 \) \) -print -quit)
  [[ -z "$invalid" ]] || { echo "Unexpected application permissions" >&2; exit 65; }
}

write_source_receipt() {
  local receipt="$1/Sources-$CONNECT_SOURCE-$GATEWAY_SOURCE.txt"
  [[ ! -e "$receipt" && ! -L "$receipt" ]] || exit 65
  (set -C; printf 'connectCommit=%s\ngatewayCommit=%s\n' "$CONNECT_SOURCE" "$GATEWAY_SOURCE" > "$receipt") || exit 65
  chmod 644 "$receipt"
}

sign_application() {
  local app="$1" agent="$1/Contents/Helpers/Ixway Connect Service.app"
  if [[ "$component" == access ]]; then
    prepare_bundle "$agent" ai.ixway.connect.service Service "$SERVICE_PROFILE"
    prepare_bundle "$app" ai.ixway.connect App "$APP_PROFILE"
  else
    prepare_bundle "$app" ai.ixway.connect.device Device "$DEVICE_PROFILE"
  fi
  write_source_receipt "$app/Contents/Resources"
  if [[ "$component" == access ]]; then
    sign_bundle "$agent" ai.ixway.connect.service Service
    sign_bundle "$app" ai.ixway.connect App
  else
    sign_bundle "$app" ai.ixway.connect.device Device
  fi
  # Signing adds resources after initial staging under a private umask.
  normalize_modes "$app"
  check_application_modes "$app"
  codesign --verify --deep --strict "$app"
}

normalize_modes() {
  # Staging is owner-only. The installed payload should be readable by
  # ordinary users, with modifications restricted to the installer.
  find "$1" -type d -exec chmod 755 {} +
  find "$1" -type f -perm -0100 -exec chmod 755 {} +
  find "$1" -type f ! -perm -0100 -exec chmod 644 {} +
}

package_access() {
  local app="$work/content/Ixway Connect.app"
  Packaging/stage.sh access "$app"
  Packaging/test-stage.sh "$app"
  normalize_modes "$app"
  if [[ "$mode" == sign ]]; then
    sign_application "$app"
  fi

  package_application "Ixway Connect.app"
}

package_device() {
  local app="$work/content/Ixway Connect Device.app"
  Packaging/stage.sh device "$app"
  Packaging/test-device.sh "$app"
  normalize_modes "$app"
  if [[ "$mode" == sign ]]; then
    sign_application "$app"
  fi
  package_application "Ixway Connect Device.app"
}

package_application() {
  local components="$work/components.plist"
  pkgbuild --analyze --root "$work/content" "$components"
  [[ $(plutil -extract 0.RootRelativeBundlePath raw "$components") == "$1" ]] || exit 65
  plutil -replace 0.BundleIsRelocatable -bool false "$components"
  plutil -replace 0.BundleHasStrictIdentifier -bool true "$components"
  plutil -replace 0.BundleIsVersionChecked -bool true "$components"
  plutil -replace 0.BundleOverwriteAction -string upgrade "$components"
  build_component /Applications --component-plist "$components"
}

package_worker() {
  local worker="$work/content/$version"
  Packaging/stage.sh worker "$worker" "$otp"
  normalize_modes "$worker"
  if [[ "$mode" == sign ]]; then
    write_source_receipt "$worker"
    local file
    while IFS= read -r -d '' file; do
      if [[ $(/usr/bin/file -b "$file") == Mach-O* ]]; then
        sign_code "$file"
      fi
    done < <(find "$worker" -type f -print0)
  fi
  # Measure the final signed tree, including helpers and configuration.
  # Both staged and expanded copies must match the installed verifier.
  swiftc -package-name IxwayConnect -parse-as-library -warnings-as-errors \
    Sources/ConnectWorkerPipe/WorkerTree.swift Packaging/WorkerPin.swift -o "$work/pin"
  tree_pin=$("$work/pin" "$worker" "$version")
  build_component "/Library/Application Support/Ixway Connect/Workers"
}

build_component() {
  local destination="$1" package="$work/installer.pkg"
  shift
  chmod 755 "$work/content"
  if [[ "$mode" == sign ]]; then
    set -- "$@" --sign "$INSTALLER_IDENTITY" --timestamp
  fi
  pkgbuild --root "$work/content" --ownership recommended \
    --identifier "ai.ixway.connect.$component" --version "$version" \
    --install-location "$destination" "$@" "$package"
  if [[ "$mode" == sign ]]; then
    pkgutil --check-signature "$package"
  fi
  pkgutil --expand-full "$package" "$work/check"
  diff -qr "$work/content" "$work/check/Payload"
  [[ ! -e "$work/check/Scripts" ]] || exit 65
  if [[ "$mode" == sign && "$component" != worker ]]; then
    check_application_modes "$work/check/Payload"
  fi
  if [[ "$component" == worker ]]; then
    local expanded
    expanded=$("$work/pin" "$work/check/Payload/$version" "$version")
    [[ "$expanded" == "$tree_pin" ]] || exit 65
    printf 'Worker payload SHA-256 (%s) %s\n' "$mode" "$tree_pin"
  fi
  ln "$package" "$out"
  shasum -a 256 "$out"
}

# The offline fixture sources just the functions above.
[[ "${BASH_SOURCE[0]}" == "$0" ]] || return 0
[[ $(uname -sm) == "Darwin arm64" && $EUID != 0 ]] || exit 77
[[ $# -eq 3 && ( "$2" == access || "$2" == device ) || $# -eq 4 && "$2" == worker ]] || usage
[[ "$1" == rehearse || "$1" == sign ]] || usage
mode="$1"
component="$2"
parent=$(cd "$(dirname "$3")" && pwd -P)
out="$parent/$(basename "$3")"
[[ "$out" == *.pkg && ! -e "$out" && ! -L "$out" ]] || exit 73
otp=
if [[ "$component" == worker ]]; then otp=$(cd "$4" && pwd -P); fi
cd "$(dirname "$0")/.."
version=$(cat VERSION)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 65
work=$(mktemp -d "$parent/.pkg.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir "$work/content"

if [[ "$mode" == sign ]]; then
  require_release_workspace
  if [[ "$component" == access ]]; then
    : "${SERVICE_PROFILE:?Missing service provisioning profile}"
    : "${APP_PROFILE:?Missing app provisioning profile}"
  elif [[ "$component" == device ]]; then
    : "${DEVICE_PROFILE:?Missing device provisioning profile}"
  fi
fi

package_"$component"
if [[ "$mode" == rehearse ]]; then
  echo "UNSIGNED package rehearsal only. Do not install or distribute."
else
  echo "Local signing finished. Notarization, provenance and release approval are still pending."
fi
