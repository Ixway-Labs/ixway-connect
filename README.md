# Ixway Connect

> [!WARNING]
> **Experimental. Do not use with production accounts, real prompts or sensitive data.**
> Interfaces and storage formats can change. There is no supported installer or
> qualified inference worker yet.

Ixway Connect is a Mac app for using an [Ixway gateway](https://github.com/Ixway-Labs/ixway)
from your development tools. Personal access is independent of hardware sharing.

The optional worker is a separate, opt-in process. Only offer a machine for
authorized test work. The machine running a turn can see its input. Pairing a
device does not give it access to any project's traffic.

## License

Ixway Connect is licensed under the [GNU Affero General Public License, version 3 only](LICENSE)
(`AGPL-3.0-only`). Third-party components retain their respective licenses.

## Development

Use an isolated test account, a disposable home and synthetic requests.
Keep credentials, personal tool settings, keys, signed artifacts and application
data out of source control and issue reports.

Connect has its own version and release process. A release custodian must verify
the source pair, compatibility tests, dependency inventory, signatures,
notarization and rollback policy before a build is eligible for distribution.

### Mac app and access service

The experimental service targets Apple Silicon and macOS 14 or later.
Use the Swift 6.4.2 Apple toolchain with Swift Build. Run from the repository
root as an ordinary user. Each staging command requires a fresh output path.

```sh
mkdir -p dist
Packaging/test-swift.sh
Packaging/stage.sh access dist/access
Packaging/test-stage.sh dist/access
```

The service can build and run its local channel check without Elixir,
a model runtime, gateway access or a sharing grant. The test wrapper uses
Swift Testing. If Command Line Tools has a stale private manifest interface,
the wrapper selects the current public interface in temporary storage.

Staging builds the SwiftUI app in `Contents/MacOS`, its helper in
`Contents/Helpers` and the per-user LaunchAgent in
`Contents/Library/LaunchAgents`. The output is an unsigned development tree.
The local check performs an anonymous XPC round trip without installation or
registration. A signed `Ixway Connect.app` and a compatible test gateway with
personal access enabled are prerequisites for the following experiment.

1. In **My tools**, enable the background service. If macOS asks for approval,
   allow the item in System Settings → General → Login Items & Extensions.
   Enter the exact HTTPS gateway origin. Check that same address in your
   browser, select a project and approve a model and login mode for each tool.
   Trace upload permission is separate. The service does not upload traces.
2. Run **Doctor** for a model check without generating text. Close your tools,
   review the proposed changes and apply them. Codex uses Responses and Claude
   Code uses Messages. Each receives its own local credential. A gateway login
   can use project providers and approved translations. Client login keeps
   the provider login in your tool and requires a compatible passthrough.
   Connect sets the Ixway provider's request and stream retries to zero in
   Codex. In Claude Code's user settings, it disables request retries and
   non-streaming fallback. These settings affect Claude Code while configured.
   If an older Connect configuration lacks these controls, the proxy stays
   paused. Close the affected tools, disconnect them in Connect to restore
   the previous files, start the proxy, then review and apply the new settings.
3. Restart each tool. Check for shell, project and managed settings that can
   override a selection made by a login service. In a disposable test project,
   send a synthetic prompt only after checking the active configuration and
   budget. Confirm each proxy response and the actual route at the gateway.
   The time of the last response is held in memory. A response alone cannot
   establish which upstream handled a request. If a stream breaks or you
   lose the reply, check the original request at the gateway before you
   try again. A tool version, override or manual retry can submit work twice.
4. A stopped or offline proxy leaves the tool pointed at loopback. For a
   remote machine, use the manual instructions on the tool card and a separate
   scoped credential. Never export a local key. If a renewal outcome is
   unknown, use **Personal connections in browser** to revoke the grant
   before starting over.
5. **Service** separates revocation, settings restoration and local removal.
   Connect refuses to overwrite unrelated edits. Preserve them before you
   reconcile a conflict. Recover any interrupted change, restore the tools,
   remove local access, then remove the login item. Move the app to the Trash
   only after resolving any independently installed worker.

**Share this Mac** offers an optional offline disclosure preview. Opening it
does not boot a worker or enroll a device.

- The containing app calls `ServiceAgent` for status, explicit registration
  and removal through [SMAppService](https://developer.apple.com/documentation/servicemanagement/smappservice).
  Show approval requirements to the user. Never install a system daemon.
- `ServiceClient.status()` reads version 1 health off the UI thread.
  The named channel checks the effective user and
  [code signing requirements](https://developer.apple.com/documentation/foundation/nsxpclistener/setconnectioncodesigningrequirement%28_%3A%29)
  in both directions. The app and service identifiers are
  `ai.ixway.connect` and `ai.ixway.connect.service` on the same team.
  This interface cannot send arbitrary commands or exchange credentials.
- The helper uses the [Data Protection Keychain](https://developer.apple.com/documentation/security/ksecusedataprotectionkeychain).
  Assign a new local UUID for each origin, project and user binding.
  The renewable personal secret stays in a service-only group, on this device.
  The worker must never receive this entitlement. The helper entitlement
  template requires the approved team and matching provisioning profile.
  An unsigned build refuses to serve. Tests use in-memory Keychain responses.

Stopping the service, revoking a grant and restoring a tool configuration
are separate actions. Before removing the app, stop new work, preserve
unresolved attempts, restore owned settings, handle outstanding grants
and unregister the per-user agent. Closing the UI alone must not revoke
the user's access. The real signed lifecycle remains unqualified. See the
[package rehearsal and canary procedure](Packaging/Distribution.md).

### Optional device app

[Ixway Connect Device](Packaging/Device.md) has a separate bundle, user
decision and hardware-backed enrollment key. The standalone source build
offers an offline preview. An approved release needs a reviewed gateway,
an independent issuer and the exact signed worker payload. Packaging the
application alone cannot enable serving.

```sh
Packaging/stage.sh device dist/device
Packaging/test-device.sh dist/device dist/access
```

### Optional inference worker

Build this component only for an explicit opt-in experiment. The development
toolchain uses Elixir 1.20.5, Erlang/OTP 29.2.1, Hex and rebar3. The worker
uses Tether at a pinned revision. See its [dependency notices](Packaging/Notices/README.md).
For packaging, put the source archives for
[OTP 29.2.1](https://github.com/erlang/otp/releases/download/OTP-29.2.1/otp_src_29.2.1.tar.gz)
and [OpenSSL 4.1.1](https://github.com/openssl/openssl/releases/download/openssl-4.1.1/openssl-4.1.1.tar.gz)
in a dedicated directory. Set `ARCHIVES` to that directory.
The runtime builder verifies pinned SHA-256 digests and builds a private
interpreter with static libcrypto, without JIT or a system installation.

```sh
(cd worker && mix deps.get --check-locked && mix test --warnings-as-errors test ../Packaging/worker_test.exs)
otp=$(Packaging/build-runtime.sh "$ARCHIVES")
Packaging/stage.sh worker dist/worker "$otp"
Packaging/test-stage.sh dist/access dist/worker
```

The worker stages independently of the access service. Running both
checks together needs both output trees. Keep the runtime build directory
printed by the builder until review is complete, then remove just that
temporary directory. Never distribute raw Mix output. It includes development
commands and release files excluded from the staged payload.

The launcher accepts `--check`, `--run` and the device application's
[private commissioning pipe](worker/README.md#device-commissioning)
(`--control`). Check the latter with Python 3 during package testing.
The launcher clears the inherited
environment and uses a separate home under the user's Application Support
directory. The worker starts with Erlang distribution disabled, no listening
endpoint, no device identity and no permission to accept a turn. Its local
check loads the crypto module and Tether without connecting to a gateway.
The service does not start the worker. Pairing, sharing consent and project
authorization are independent requirements.

`Packaging/audit.sh` inventories all staged native code, rejects development
paths, links and non-system dynamic libraries, and checks architecture and
deployment target. Recheck these results with the signed build on a clean
Mac. Before any release, verify actual tool routing, isolation, idle cost,
updates and rollback. Keep admission closed on an incompatible build.
Preserve unresolved attempts and credentials across an approved rollback.
