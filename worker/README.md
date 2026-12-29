# Optional inference worker

> **Experimental. Do not use with production accounts, real prompts or sensitive data.**

The application starts an empty supervisor. It opens no listener and creates no identity, engine, ledger or connection. Distribution must be disabled. Personal access does not require the worker. Only trusted code in the local coordinator can opt in to this controller.

## One physical owner

Provision one private directory for the Mac with `IxwayWorker.Journal.initialize/1` at first enrollment. Persist an independent durable witness of the resulting checkpoint. Keep the same directory across restarts, sessions, credentials, aliases, upgrades and rollback. Never bootstrap over lost state. A missing witness, diverging head or unresolved writer marker requires offline recovery.

Call `IxwayWorker.Controller.start/1` from a long-lived local owner. Keep its handle in that process. The supervisor allows one temporary controller, regardless of how many connections the device has. Loss of the local owner terminates the controller without restarting it. All serving links share one journal and one recovery gate.

The following options come from trusted local construction. Do not deserialize callback names, modules, executable paths, transport targets or policy decisions from the wire. Fail closed on any missing authority.

| Option | Local contract |
| --- | --- |
| `journal_dir` | The existing durable physical journal directory |
| `channel` | A fixed IP, port, server name, issuer DER, leaf pin, installation, device, enrollment fingerprint and `current?/1` for the exact committed session, as required by `IxwayWorker.Channel` |
| `consent?/0` | True only during explicit local permission to participate |
| `checkpoint/0` | `{:ok, %{sequence: n, sha256: digest}}` from an independent durable source |
| `publish/1` | `:ok` only after that source durably acknowledges the next head |
| `verify/2` | For a matching original attempt query and audited reference, return `{:ok, :completed}`, `{:ok, :cancelled}` or `{:ok, :not_started}` only with independent evidence |
| `confirm/2` | For the exact assignment and response facts, return `:completed` only with independent physical termination evidence. Otherwise return `:unknown` |
| `current/2` | Recheck the approved identity and owner epoch, policy, evidence, current hardware availability, posture and budget |
| `authorize/1` | Recheck the exact assignment, route permission, model, context, deadline and limits |
| `check/0` and `drained?/0` | The trusted local capacity sample and independent drain check required by `IxwayWorker.Attachment` |

Both authority checks must return `:ok` to proceed. Keep callbacks bounded and local. Never wait for network requests or call back into the controller or journal. Protect the witness independently of the application bundle. A local reread of the same file cannot establish freshness.

## Explicit lifecycle

1. Give only `public_key/1` to the trusted certificate issuer. Use distinct issuer and leaf subject names. Install the matching short-lived client DER with `install/2`. Complete the separate signed enrollment with the same certificate fingerprint. Keep the durable signing key outside the worker.
2. Use `preview/2` with the trusted Attachment options except the two callbacks already supplied. The template must be for this enrolled device, its exact physical resource and the pinned recipe. Obtain separate approval for all plan actions. Call `apply_plan/3` with that digest and those actions, then explicitly `load/2`. No arbitrary command, remote download or takeover of a running engine is available.
3. Use `doctor/1` locally to identify the observed runtime boot. Review and measure the exact deployment through independent authority. The plan and runtime status give no execution permission. Protect plan fields, file paths and runtime identifiers.
4. Supply the committed session receipt, checked identity and current owner epoch to `connect/4`. The worker dials separate control and data links. Check `status/1` before requesting a fresh manually authorized positive `report/3`. A successful handshake alone authorizes nothing.
5. Send new observations in `:sample` mode before the previous window expires. Positive publication is capped at five seconds from the original observation. A replacement connection cannot inherit an earlier grant. Request `:automatic` only when both parties opted in to an unchanged deployment before and after an eligible transient interruption. Never silently promote a refusal to manual approval.
6. On local pause or pressure use `withdraw/2` immediately, independently of any outstanding report. Send a new negative observation where possible. Pause and drain deny new assignments while permitting a bounded existing owner to finish. Cancellation or interrupted delivery can leave an unknown physical outcome. Revocation, blocking and offline retirement end the session.
7. Call `stop/1` to retire this controller. Shutdown never establishes termination evidence. A new session needs fresh key material and authorization. Recheck the owned runtime workspace under the Attachment recovery rules before any reinstall.

## Reconciliation and rollback

Use `holds/1` only from the trusted coordinator. Keep the original attempt ID and assignment digest together. `verify/3` closes admission and asks the local verifier for independent evidence. A completed response, process loss, deadline, missing acknowledgement, disconnect or cancel request alone cannot release a disputed slot. The gateway must independently verify and settle the original attempt once. Never retry uncertain work, splice a partial stream or trigger paid fallback.

If a runtime is unavailable, `connect_status/4` can establish a control-only session before preview. Send a fresh negative sample to register an approved remote binding. This mode cannot load a runtime or accept positive reports. A new deployment generation can remain blocked at the gateway until an authorized independent review resolves the original hold.

Before rollback, deny admission, drain or cancel, retire both links and preserve the physical ledger and witness. A stale writer marker may be cleared only offline after independently fencing the prior writer and verifying the same head through `Journal.release_fenced_writer/3`. If the older version cannot interpret the current ledger or the prior process cannot be fenced, leave sharing disabled. Never create a fresh empty ledger as a recovery action.

## Local checks

Run `mix test --warnings-as-errors test ../Packaging/worker_test.exs` from this directory with the locked dependencies. Tests require no gateway checkout, employee credentials or hardware trial. The release has no built-in production evidence provider. Synthetic tests cannot establish strict engine custody or qualify a signed installation.
