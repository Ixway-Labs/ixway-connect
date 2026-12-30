"""Check a decoded Developer ID profile and the exact entitlements to sign."""

import datetime
import plistlib
import sys


def valid(profile, claims, team, bundle):
    identifier = team + "." + bundle
    expected = {
        "com.apple.application-identifier": identifier,
        "com.apple.developer.team-identifier": team,
    }
    if bundle in ("ai.ixway.connect.service", "ai.ixway.connect.device"):
        expected["keychain-access-groups"] = [identifier]
    elif bundle != "ai.ixway.connect":
        return False
    if not isinstance(profile, dict) or claims != expected:
        return False

    # plistlib reads dates as naive UTC. Never coerce strings or numbers to bool.
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    start, end = profile.get("CreationDate"), profile.get("ExpirationDate")
    if not (isinstance(start, datetime.datetime) and isinstance(end, datetime.datetime)
            and start <= now < end and profile.get("TeamIdentifier") == [team]
            and profile.get("ProvisionsAllDevices") is True
            and profile.get("ProvisionedDevices", []) == []):
        return False
    if "Platform" in profile:
        platforms = profile["Platform"]
        if not (isinstance(platforms, list) and all(isinstance(p, str) for p in platforms)
                and ("OSX" in platforms or "macOS" in platforms)):
            return False

    allowed = profile.get("Entitlements")
    if not isinstance(allowed, dict):
        return False
    for key in ("com.apple.application-identifier", "com.apple.developer.team-identifier"):
        if allowed.get(key) != expected[key]:
            return False
    if allowed.get("application-identifier", identifier) != identifier:
        return False
    for key in ("get-task-allow", "com.apple.security.get-task-allow"):
        if allowed.get(key, False) is not False:
            return False

    # Profiles can authorize a team wildcard. Only an exact, single group
    # goes into a service or device signature. The outer app requests none.
    groups = allowed.get("keychain-access-groups", [])
    if not isinstance(groups, list) or not all(isinstance(g, str) and g for g in groups):
        return False
    return ("keychain-access-groups" not in expected or identifier in groups
            or team + ".*" in groups)


def main():
    decoded, entitlements, team, bundle = sys.argv[1:]
    with open(decoded, "rb") as file:
        profile = plistlib.load(file)
    with open(entitlements, "rb") as file:
        claims = plistlib.load(file)
    return valid(profile, claims, team, bundle)


if __name__ == "__main__":
    try:
        if main():
            sys.exit(0)
    except (OSError, ValueError, plistlib.InvalidFileException):
        pass
    print("Refusing profile or entitlement mismatch", file=sys.stderr)
    sys.exit(65)
