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
permissions and bill of materials separately. Both apps must include the
version and license. Access includes exactly its own service and LaunchAgent.
Signed app packages need the provisioning profile and signature resources
for every bundle. The worker inventory must include its versioned boot files,
one interpreter, the packaged applications and native libraries, the license
and every [dependency notice](Notices/README.md). Reconcile these checks with
the staging script whenever the payload changes. File names alone cannot
verify contents, signatures or the approved payload digest. Delete rehearsal
outputs only from their private staging directory after inspection.

Run `Packaging/test-distribution.sh` for offline profile, receipt and
permission checks. It uses synthetic plists and empty files. The fixture
and signed application preflight use the build host's `/usr/bin/python3`.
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
   including native worker libraries. Before signing any bundle, the
   builder checks each embedded profile copy for dates, team, explicit
   identifier, all-device scope, debug access and requested Keychain coverage.
   A profile can permit the team wildcard. Signed Keychain claims stay exact.
   Independently approve the Apple chain, signing certificate authorization
   and platform. Verify hardened runtime, nested signatures, effective groups
   and installer chain. The builder checks staged and expanded app modes
   after signing. Check installed ownership, ACLs and ordinary-user access
   on the clean Mac.
3. Follow [Apple's notarization procedure](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution)
   only with separate approval to submit. Require an accepted submission,
   staple and validate the ticket, and assess the installer with Gatekeeper.
   Keep the notarization record private. Freeze the final bytes after stapling.
   Recheck on a clean Mac with no developer runtime, both online and offline.

### Signed source receipts

Only `sign` stages a `Sources-${CONNECT_SOURCE}-${GATEWAY_SOURCE}.txt`
receipt. It goes in the outer app's `Contents/Resources` before bundle
signing or at the worker version root before tree measurement. Each value
is a public lowercase 40-hex commit. The two lines are `connectCommit=…`
and `gatewayCommit=…` in that order. The signed package inventory requires
the exact filename derived from both manifest fields. A revision change
requires a new receipt and package. The filename records a declaration.
Independently approve both commits and retain build provenance linking
the tested source pair to the final stapled package digest.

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

From the repository root, use a fresh Bash session on the controlled
build host. Keep temporary files outside the checkout. The same helper
used for staging selects the public Swift manifest interface when the
Command Line Tools have a stale private copy. Use it for both commands.

```bash
set -euo pipefail
umask 077
scratch=$(mktemp -d "${TMPDIR:-/tmp}/ixway-release.XXXXXXXX")
source Packaging/swift-env.sh
swift_environment "$scratch"
build=(swift build -j 1 -c release --scratch-path "$scratch/build")
"${build[@]}" --product ixway-connect-release
bin=$("${build[@]}" --show-bin-path)
tool="$bin/ixway-connect-release"
test -x "$tool"
```

This builds only the owner tool. Keep this session and its private
`$scratch` directory until verification finishes.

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

For an approved release, set three absolute paths in private storage
outside Git and the temporary build directory. Set `TRUST` to the
independent trust file, `INPUT` to the directory with `metadata.json` and
the final stapled `Installer.pkg`, and `NEW` to a separate output directory
that does not yet exist.

```bash
"$tool" prepare "${TRUST:?}" "${INPUT:?}/metadata.json" "$INPUT/Installer.pkg" "${NEW:?}"
```

The tool checks the package using macOS and computes its byte count and
SHA-256. Review the exact sorted `release.json` before signing. Sign the exact
binary `release.message` using the approved release system. A downgrade
also requires the recovery custodian to sign `rollback.message`, which has
a distinct domain and binds the same manifest. Place the raw 64-byte
signatures in `$NEW/release.sig` and, when required, `$NEW/rollback.sig`.
Once the independent owners return the signatures, verify the manifest
and package with the tool, which uses
[CryptoKit](https://developer.apple.com/documentation/cryptokit/curve25519/signing/publickey/isvalidsignature%28_%3Afor%3A%29).

```bash
"$tool" verify "$TRUST" "$NEW/release.json" "$INPUT/Installer.pkg" "$NEW"
```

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
   reconnect probe before executing it. Use `Canary.finish` for access or
   device only. Both require an unchanged journal digest before and after
   reconnect. Check credentials and proxy reachability for access. For the
   device app verify enrollment, the pinned worker and closed admission.
   Use the worker procedure below for sharing. Reopening always requires
   current policy and consent.
4. Halt on any failure or ambiguity. Never repeat an unacknowledged check.
   Reconcile the original attempt with the physical owner. Preserve all
   evidence, leaving the affected component disabled. Pending, interrupted
   and failed probes cannot authorize another update or a downgrade. Older
   checkpoints, including version 2 decisions based on two snapshots,
   require independent recovery. Never reset them or treat an earlier
   success as current.
   A functioning access installation can continue while sharing stays off.
5. Roll back only from a passed canary and verified digest to an independently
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

### Worker canary evidence

Keep sharing closed. Before calling `Canary.finishWorker`, authorize one
bounded check and prepare its `WorkerAttempt` locally. Bind the attempt ID,
the canonical assignment digest from `Transport.Wire.digest/1`, the turn and
authority fingerprints from the journal, and the expected delivery path.
The native bridge records `partialThenComplete` when it emits the first
response bytes. Use `complete` only for a direct check with no partial event.
Never construct approval from the result.

The signed service must obtain both quiet `WorkerWitness` observations and
every `WorkerPublication` from an independent local custodian. Keep sharing
disabled until that custodian and the installed receipt verifier are trusted.
The reconnect callback cannot supply its own proof. A final completed row can
hide a cancellation request made after the last response bytes.

1. Claim the single attempt in the protected version 3 checkpoint. Before
   reconnect, the custodian must hold exclusive access, verify the initial
   quiet head against the handoff and start observing all journal commits.
   Reconnect with current credentials, a fresh lease and permission for
   only the approved attempt.
2. At each synchronous journal publication, capture the complete
   `attempts.v1` frame before another commit. Pair it with the sequence
   and SHA-256 received independently through the worker's checkpoint
   publisher. Keep at most seven frames in memory, each under 4 MiB. Do
   not persist this trace. Treat overflow or an observation gap as failure.
3. Supply these pairs in order through `nextPublication`. Return `nil` only
   at a confirmed end of the interval. Throw on any uncertainty. Expect one
   activation if the fence changes, then admission, handoff, acceptance,
   the approved delivery events and completion. Every step must preserve
   the nonce and all prior receipts. Any unrelated movement, cancellation
   or retention sweep halts the canary.
4. With admission still closed, confirm a fresh quiet head matching the
   last publication. Preserve revocation state and reject regressing
   generations. Keep exclusive custody through the protected decision.
   A failed write or lost acknowledgement requires independent recovery.
   A stored pass alone cannot establish current consent or safe admission.
