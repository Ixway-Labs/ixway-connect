# Experimental Mac distribution

> [!WARNING]
> No supported release is available. Never install a rehearsal, a source build
> or a package supplied by a serving gateway. Use disposable test accounts and
> synthetic data. Keep signing material, packages and receipts outside Git.

## Components

Each Apple Silicon package targets macOS 14 or later. Build personal access,
the device app and the worker as separate packages from reviewed revisions, using the
[documented toolchain and notices](../README.md#development). Preserve the
matching gateway revision, tests, exact source and dependency inventory with
the artifacts. Keep corresponding source available under the repository
license. The extra runtime and model have their own consent and license checks.

| Component | Package identifier | Destination | Required protocol |
| --- | --- | --- | --- |
| Personal access | `ai.ixway.connect.access` | `/Applications/Ixway Connect.app` | Access 1 |
| Optional device app | `ai.ixway.connect.device` | `/Applications/Ixway Connect Device.app` | Control 1 |
| Optional worker | `ai.ixway.connect.worker` | `/Library/Application Support/Ixway Connect/Workers/<version>` | Worker 2 and Tether wire 6 |

The per-user service is nested at `Contents/Helpers/Ixway Connect Service.app`.
Its separate bundle lets the service carry the provisioning profile needed
for its [Keychain group](https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains).
See [Apple's bundle guidance](https://developer.apple.com/documentation/xcode/signing-a-daemon-with-a-restricted-entitlement).
The outer app requests login item approval. No installer script starts a
process, creates an account, grants access or enables hardware sharing.
There is no background worker login item. Keep credentials, personal
settings, holds, revocation records and generation checkpoints outside all
package trees. Refuse a modified destination or an unexpected occupant.

## Local package rehearsal

Run as a non-root developer after the normal source and dependency checks.
Supply an empty, private output directory and the minimal bundled OTP build.

```sh
Packaging/distribution.sh rehearse access "$OUT/access.pkg"
Packaging/distribution.sh rehearse device "$OUT/device.pkg"
Packaging/distribution.sh rehearse worker "$OUT/worker.pkg" "$OTP_ROOT"
```

The builder audits linked binaries, builds a script-free package, expands
it and compares every payload file. Inspect the installation location,
permissions and bill of materials separately. Delete rehearsal outputs only
from their private staging directory after inspection.

Rehearsal uses Python 3 for the optional worker pipe tests. Verify
`Packaging/test-device.sh DEVICE ACCESS` and
`Packaging/test-stage.sh ACCESS WORKER` on the expanded development packages.
The worker output includes a SHA-256 of the normalized payload tree. It
covers the executable, native libraries, BEAM files, boot configuration and
relative names and modes. The signed package digest is a different value.
Never promote an unsigned tree digest.

## Release owner

1. Require a clean checkout and the exact tested 40-character source commits
   in `CONNECT_SOURCE` and `GATEWAY_SOURCE`. Use a controlled build host and
   independent release approval. Confirm the developer's `TEAM_ID`,
   `APP_IDENTITY` (Developer ID Application) and `INSTALLER_IDENTITY`
   (Developer ID Installer). Access also needs the two approved absolute
   provisioning profile paths in `APP_PROFILE` and `SERVICE_PROFILE`.
   The device app needs its own `DEVICE_PROFILE` and the single Keychain
   group `TEAM_ID.ai.ixway.connect.device`. Keep it out of the access app
   and service. Review entitlements and identifiers before use. No device, workload,
   transport or gateway authority may sign software.
2. With explicit permission for signing and timestamping, use the same
   commands with `sign` and fresh destinations. Signing runs inside out,
   including native worker libraries. Validate profiles, hardened runtime,
   signed nested code, actual app and helper groups and installer chain.
   A local signature alone is insufficient.
3. Follow [Apple's notarization procedure](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution)
   only with separate approval to submit. Require an accepted submission,
   staple and validate the ticket, and assess the installer with Gatekeeper.
   Keep the notarization record private. Freeze the final bytes after stapling.
   Recheck on a clean Mac with no developer runtime, both online and offline.

### Pairing device and worker builds

The offline preview contains no approved serving site. For an integrated
release, freeze a reviewed worker revision first. After signing the worker
and validating its source, contents and chain, independently confirm its
payload digest on a trusted release host. Review the exact version, team
and signed tree digest together with the site and issuer pins in the
device app's code. This pinning step changes the device source revision.
Keep both commits and the gateway commit with the corresponding package
receipts. Require a fresh paired qualification of those exact builds.
The worker tree must be root-owned with no unknown contents or additional
writers after installation. A worker update requires a matching device
approval. Stop sharing throughout the transition, preserve both old
receipts and leave the worker disabled if any digest differs.

## Prepare independent signatures

Build the separate owner tool with `swift build -c release --product ixway-connect-release`.
Use an approved immutable trust document, distributed independently of the
package server and the serving gateway. Its exact JSON fields are `origin`
(an HTTPS release origin on 443), `team`, `signingKey`, `rollbackKey`,
`servingOrigins` and `otherKeys`. The latter two are arrays of all approved
serving origins and other authority public keys. Use padded base64 for each
raw public key. Use separate Ed25519 public keys for release and recovery.

Supply the following JSON fields in the metadata file.

| Field | Meaning |
| --- | --- |
| `format`, `component` | Integer 1 and component `access`, `device` or `worker` |
| `origin`, `team` | Exact approved release origin and Apple team identifier |
| `sequence`, `issued`, `expires` | Increasing positive sequence per component, Unix seconds, validity up to seven days |
| `version`, `minimum` | Three decimal components, no leading zeroes or suffixes, monotone floor |
| `rollbackFrom` | Empty for upgrade, exact installed SHA-256 for approved downgrade |
| `connectCommit`, `gatewayCommit` | Lowercase exact commits from the paired qualification |
| `protocolMin`, `protocolMax`, `tetherWire`, `journal` | Inclusive negotiated range, wire 0 for access and device, 6 for worker, journal format 1 |

```sh
tool="$(swift build -c release --show-bin-path)/ixway-connect-release"
"$tool" prepare trust.json metadata.json Installer.pkg "$NEW"
# Separate release and recovery owners sign the required message files.
"$tool" verify trust.json "$NEW/release.json" Installer.pkg "$NEW"
```

The tool checks the package using macOS and computes its byte count and
SHA-256. Review the exact sorted `release.json` before signing. Sign the exact
binary `release.message` using the approved release system. A downgrade
also requires the recovery custodian to sign `rollback.message`, which has
a distinct domain and binds the same manifest. Place the raw 64-byte
signatures in `release.sig` and, when required, `rollback.sig`. Verify using
[CryptoKit](https://developer.apple.com/documentation/cryptokit/curve25519/signing/publickey/isvalidsignature%28_%3Afor%3A%29).
Keep release verification, publication and deployment separately authorized.
The installer path is exactly `/connect/<component>/<sha256>.pkg` on the
approved release origin. Redirects, partial responses, changed hashes and
stalls stop the transfer. The worker connection cannot push updates or code.

## Canary and rollback

The `ConnectUpdates` library is a release integration boundary. This source
experiment does not register an updater or install packages automatically.
Keep upgrades disabled until the signed service has independently trusted
installed receipts, a persistent checkpoint, verified drains and a scoped
post-update probe. A Keychain or owner failure keeps the component disabled.

1. On first install verify the manifest, Apple signature, package contents,
   supported system and component receipt. Provision the service checkpoint
   once. Never initialize it to recover from a missing record.
2. Choose one consenting device. Compare the local receipt with the signed
   target and version floor. Obtain local approval for the exact digest.
   Close admissions and verify zero executing and unresolved attempts.
   Preserve the custody journal, consent, credentials, revocation records
   and generation fences. Never discard unresolved attempts for an upgrade.

3. Persist a pending checkpoint before system handoff. Revalidate the staged
   file and signature. Install only the approved immutable package with the
   system installer. Keep admission closed across restarts. Confirm the new
   local receipt against the installed code independently. Claim the single
   reconnect probe before executing it. Check current credentials and proxy
   reachability for access. For the device app require an approved enrollment,
   verification of the pinned worker and confirmation that admission is
   still closed. A worker also needs a new lease and one separately
   approved bounded test. Recheck custody and revocation. Reopening still
   requires current policy and consent.
4. Halt on any failure or ambiguity. Never repeat an unacknowledged check.
   Reconcile the original attempt with the physical owner. Preserve all
   evidence, leaving the affected component disabled. A functioning access
   installation can continue separately while worker sharing stays off.
5. Roll back only from the verified installed digest to an independently
   approved, signed earlier release with a **higher** sequence and compatible
   journal, wire and protocol, at or above the retained minimum. Require
   explicit local approval of both digests and repeat all canary checks.
   macOS version checks can refuse replacement. Leave the component disabled
   if the installer, existing receipt or owner cannot prove safe recovery.
   Never lower the floor, overwrite a changed file or erase Keychain state.
6. After a verified drain and separate removal approval, remove only the
   recognized unmodified package tree. Preserve unrelated files and the
   ownership journals. Unregister the user agent and restore tools through
   the app before removing access. Verify startup and network behavior again
   on each supported OS before extending a rollout.
