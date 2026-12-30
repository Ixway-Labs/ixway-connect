#!/bin/bash
# Exercise the signer boundary with synthetic decoded plists and empty files.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
# shellcheck source=Packaging/distribution.sh
source Packaging/distribution.sh
work=$(mktemp -d "${TMPDIR:-/tmp}/distribution.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
TEAM_ID=EXAMPLE123
CONNECT_SOURCE=1111111111111111111111111111111111111111
GATEWAY_SOURCE=2222222222222222222222222222222222222222
receipt="Sources-$CONNECT_SOURCE-$GATEWAY_SOURCE.txt"
app="$work/Fixture.app"
helper="$app/Contents/Helpers/Ixway Connect Service.app"
mkdir -p "$helper/Contents/MacOS" "$app/Contents/MacOS" "$app/Contents/Resources"
touch "$app/Contents/MacOS/main" "$helper/Contents/MacOS/helper"
chmod 755 "$app/Contents/MacOS/main" "$helper/Contents/MacOS/helper"

# No CMS, identities, system signing or installation.
decode_profile() { cp "$1" "$2"; }
sign_code() {
  [[ -f "$app/Contents/Resources/$receipt" ]] || exit 1
  echo "$3" >> "$work/order"
  mkdir -p "$1/Contents/_CodeSignature"
  : > "$1/Contents/_CodeSignature/CodeResources"
}
codesign() { [[ "$*" == "--verify --deep --strict $app" ]]; }

/usr/bin/python3 -I - "$work" "$TEAM_ID" <<'PY'
import datetime
import pathlib
import plistlib
import sys

work, team = pathlib.Path(sys.argv[1]), sys.argv[2]
now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
day = datetime.timedelta(days=1)
service = team + ".ai.ixway.connect.service"
groups = "keychain-access-groups"


def fixture(name, suffix="", entitlements=None, **overrides):
    profile = {
        "TeamIdentifier": [team], "Platform": ["OSX"], "ProvisionsAllDevices": True,
        "CreationDate": now - day, "ExpirationDate": now + day,
        "Entitlements": {
            "com.apple.application-identifier": team + ".ai.ixway.connect" + suffix,
            "com.apple.developer.team-identifier": team,
            **(entitlements or {}),
        },
        **overrides,
    }
    (work / name).write_bytes(plistlib.dumps(profile))


fixture("app")
fixture("service", ".service", {groups: [service], "get-task-allow": False})
fixture("device", ".device", {groups: [team + ".*", "com.apple.token"]})
fixture("expired", ExpirationDate=now - day)
fixture("early", CreationDate=now + day)
fixture("date", ExpirationDate="later")
fixture("platform", Platform=["iOS"])
fixture("team", TeamIdentifier=[team, "OTHER12345"])
fixture("entitlement", entitlements={"com.apple.developer.team-identifier": "OTHER12345"})
fixture("devices", ProvisionsAllDevices=1)
fixture("limited", ProvisionedDevices=["example"])
fixture("debug", entitlements={"get-task-allow": True})
fixture("debug-type", entitlements={"com.apple.security.get-task-allow": 0})
fixture("identifier", ".device")
fixture("missing", ".service")
fixture("crossed", ".service", {groups: [team + ".ai.ixway.connect.device"]})
fixture("wildcard", ".service", {groups: ["*"]})
fixture("type", ".service", {groups: service})
PY

reject() {
  local status
  : > "$work/order"
  set +e
  (set -e; "$@") >/dev/null 2>&1
  status=$?
  set -e
  [[ "$status" == 65 && ! -s "$work/order" ]] || { echo "Unexpected acceptance" >&2; exit 1; }
}

component=access
SERVICE_PROFILE="$work/service"
ln -s "$work/app" "$work/link"
for issue in expired early date platform team entitlement devices limited debug debug-type identifier link; do
  APP_PROFILE="$work/$issue"
  reject sign_application "$app"
done
APP_PROFILE=$(/usr/bin/python3 -I -c 'import os, sys; print(os.path.relpath(sys.argv[1]))' "$work/app")
reject sign_application "$app"
APP_PROFILE="$work/app"
for issue in missing crossed wildcard type; do
  SERVICE_PROFILE="$work/$issue"
  reject sign_application "$app"
done

SERVICE_PROFILE="$work/service"
sign_application "$app"
[[ $(cat "$work/order") == $'ai.ixway.connect.service\nai.ixway.connect' ]]
cmp "$SERVICE_PROFILE" "$helper/Contents/embedded.provisionprofile"
cmp "$APP_PROFILE" "$app/Contents/embedded.provisionprofile"
[[ ! -e "$helper/Contents/Resources/$receipt" ]]
reject sign_application "$app"
plutil -replace keychain-access-groups.0 -string "$TEAM_ID.*" "$work/Service.entitlements"
reject /usr/bin/python3 -I Packaging/check-profile.py "$SERVICE_PROFILE" \
  "$work/Service.entitlements" "$TEAM_ID" ai.ixway.connect.service
printf 'connectCommit=%s\ngatewayCommit=%s\n' "$CONNECT_SOURCE" "$GATEWAY_SOURCE" |
  cmp - "$app/Contents/Resources/$receipt"
cp -R "$app" "$work/restricted"
chmod 700 "$work/restricted"
reject check_application_modes "$work/restricted"
cp -Rp "$app" "$work/expanded"
check_application_modes "$work/expanded"
chmod 600 "$work/expanded/Contents/_CodeSignature/CodeResources"
reject check_application_modes "$work/expanded"
chmod 644 "$work/expanded/Contents/_CodeSignature/CodeResources"
chmod 777 "$work/expanded/Contents/MacOS/main"
reject check_application_modes "$work/expanded"

component=device
app="$work/Device.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
DEVICE_PROFILE="$work/device"
sign_application "$app"
[[ $(cat "$work/order") == ai.ixway.connect.device ]]
mkdir "$work/worker"
ln -s "$work/absent" "$work/worker/$receipt"
reject write_source_receipt "$work/worker"
[[ ! -e "$work/absent" ]]
unlink "$work/worker/$receipt"
write_source_receipt "$work/worker"
[[ $(stat -f %Lp "$work/worker/$receipt") == 644 ]]
cmp "$work/worker/$receipt" "$app/Contents/Resources/$receipt"
echo "Offline profile, signing order, source receipt and permission checks passed"
