# Ixway Connect Device

**Experimental. Use only synthetic inputs and disposable test accounts.**
Anyone who controls the machine running a turn could see that turn's input.
The standalone source build offers an offline preview. Pairing needs a
separately verified, signed device app with an approved gateway and worker
adapter. The enrollment profile permits pairing and inventory only.
Optional runtime controls require a separate reviewed profile in both the
app and worker. Neither profile ships with this source build. There is no
supported installer or qualified worker yet.

## Decide what to share

Personal sign-in, your tools and the access service work independently.
The **Share this Mac** section in the access app can preview local resources.
It cannot control or display the state of a separately running device app.

1. Open **Ixway Connect Device** on an Apple silicon Mac with macOS 14 or
   later. Opening the window leaves sharing off. For a previous pairing,
   choose **Load saved registration** and check the original gateway.
2. Leave **Allow work only while idle** off for inventory only. Set the
   memory reserve for your Mac, the engine limit after that reserve, the
   storage ceiling and the space to keep free. One MiB is 1,048,576 bytes.
   Limits are advisory for an attached runtime. The app requests one shared
   slot. Preview and enrollment never install an engine or download a model.
3. To preview an idle policy, select a daily UTC window. This does not
   enable inference. The start hour is included
   and the end hour is excluded. Your Mac must be awake, on AC power, idle
   for at least ten minutes and free of personal work, pressure and thermal
   warnings. Missing required readings close admission. The app allows sleep.
4. Choose **Preview on this Mac** and inspect the exact local disclosure.
   It stays on this Mac. Available memory changes. This preview makes no
   request to a runtime.

### Optional local Ollama check

Before pairing or loading a saved registration, choose **Inspect local
Ollama** only if you want to query the service at `127.0.0.1:11434`. This
separate action sends up to three HTTP GET requests to `/api/version`,
`/api/tags` and `/api/ps`. It does not start a service, load a model,
run inference, change settings or download files. Skip it freely.

The service reports its version and separate lists of stored and resident
models. The panel shows counts and the range of individual reported sizes
in bytes. These lists can overlap. The check cannot verify the installation,
ownership, actual disk or memory use, or availability for work. An incomplete
or unsupported response leaves the result unknown.

The reading expires 15 seconds after the check starts. **Cancel check**
stops a pending check. **Clear results** dismisses a reading. Leaving the
app or starting pairing also clears it. The app never refreshes this check
automatically. These details stay out of pairing, published inventory and
work decisions.

## Pair with an approved test installation

1. Check the complete HTTPS origin and installation ID with your operator.
   Refresh an old preview. Review the disclosure before consenting to send
   the installation, device and boot IDs, device public key, worker key
   or certificate fingerprint, scopes and a proposal for Apple silicon,
   one shared slot, memory reserve, engine memory and a storage ceiling to the
   gateway. For online issuance the worker proves its separate public key.
   The approved issuer receives that public key and a temporary name.
   Publishing inventory adds the schedule. The free disk rule stays local.
   Choose **Request pairing code** only if these match your intent. This
   starts a separate local worker for enrollment. No engine starts.
2. Open **Review this Mac in browser**. Verify the gateway, signed-in owner,
   code, key fingerprint and resource proposal. Reject discrepancies in the
   browser and choose **Stop** in the app. An operator must also approve the
   same request. Choose **Finish after both approvals** before expiry.
3. Check the verified owner ID and read the first report. It includes device,
   boot, installation and approval identifiers and measured capacity. Input
   events stay local. Refresh after 15 seconds. Only **Publish reviewed
   inventory** releases this report and permits updates for this session.
   Wait for **Gateway confirmed inventory** and check the sequence number.
   A pending report has no confirmed receipt. While waiting for operator
   review, **Send fresh inventory** updates capacity under that same consent.
   The gateway verifies a separate device signature for each fresh report.
4. Reports expire within 30 seconds. Ask your operator to check the current
   inventory in **Gateway → Providers & Models → Add inference device**.
   A desired deployment in a response gives no permission to run it. This
   worker stays paused even after a successful review.

## Queue one idle window

This experiment needs an idle policy, an independently reviewed site
integration and a matching worker. The source build supplies none of the
site approvals. The enrollment profile alone supports inventory only.
Personal access works with the device app closed.

1. After **Gateway confirmed inventory**, choose **Review local plan**.
   This reads the site proposal locally. Check the gateway, owner, session
   expiry, plan fingerprint, license terms, local files, destination,
   loopback port, storage and memory estimate. Expand **Sources and
   verification** to compare the recipe, revision and inventory hashes
   with your operator. The worker verifies the local files later. No
   download or change to an existing Ollama service is requested.
2. Review each of the seven choices under **Prepare once**. They cover
   installation, licenses, loopback access, storage, launch, a single
   model load with a health check and one fresh paused inventory sent
   to the gateway. Other local programs may reach the listener. Installed
   files can remain after you stop. A changed plan needs a new review.
3. For preparation alone, leave both optional choices off and select
   **Queue preparation**. A successful check ends at **Prepared · Paused**.
   You cannot offer work later in that session. Choose **Stop** before
   returning to this Mac and ask your operator about the installed files.
4. To request an offer instead, first arrange an independent review on
   another device using your site's trusted channel. Select both optional
   choices, then **Queue preparation and offer**. One choice permits a
   second paused inventory and two outbound links for a matching deployment.
   The other requests one manual offer while idle. If that separate
   review channel is unavailable, use preparation alone.
5. Keep the app open and leave this Mac alone. It must remain awake,
   plugged in, within the approved hours and idle for ten minutes.
   Check the session expiry before queuing. The session lasts at most
   15 minutes from issuance and can end earlier. The queue cannot extend
   the deadline or move to another session. A failed check, loss of
   authority or expired session can prevent preparation.
6. If you requested an offer, you and the operator have at most 30 seconds
   after the health check to confirm the exact running deployment, including
   its runtime boot and evidence, through the separate trusted channel.
   Do not interact with this Mac to approve it. The worker stays paused
   while the gateway confirms the additional fresh inventory and the
   deployment is checked. The matching gateway record must stay current
   until the worker acknowledges the first offer. The app rechecks the
   exact independent approval for the rest of that window. Availability
   reports expire within five seconds and never extend the approval.
   Missing, changed or expired approval closes admission.
   Check the status at the top of the window. An offer request alone
   cannot authorize a turn.

The worker checks local conditions and outstanding work again before
serving. A model can leave memory. The app will not reload it automatically,
resume after restart or queue another idle window. If the worker loses
authority or an attempt is uncertain, stop and review the outcome with
your operator.

## Pause, withdraw and recover

- **Pause** (Shift–Command–P), **Drain** and **Stop** cancel queued
  preparation and refuse new work on this Mac. After an offer, Pause and
  Drain end that offer for this session. Existing work may finish. To
  share again, review unfinished work with your operator, choose **Stop**
  and request a fresh session and approvals.
- If you press **Pause** or **Drain** again while waiting for either
  reply, the app keeps only the latest of those requests to send next.
  The session can stay open with new work blocked. The worker tries at
  most once to notify the gateway that a confirmed offer has ended.
  Even after the worker confirms local withdrawal, the gateway may still
  show this Mac as available.
- If inventory, an offer or an availability update is awaiting a reply,
  all three controls close the session. The worker may never receive
  the drain command. Keep uncertain work on hold. Before requesting
  another session, ask your operator to check each original attempt ID
  and whether any pending inventory arrived. The app never resends an
  uncertain report. If the report was refused, check gateway access
  and your enrollment before reconnecting.
- During installation, loading or binding, **Pause**, **Drain** and **Stop**
  withdraw the session. Inspect the installation and process state before
  continuing. Loss of a reply leaves the outcome unknown. Do not repeat
  an installation over existing files. Recovery and removal require
  separate operator checks and approval outside the device app.
- **Stop** (Escape), closing the window or quitting withdraws this session.
  Stop cannot prove a running attempt ended. Check uncertain attempts with
  the operator by attempt ID. Preserve the worker journal and outstanding
  capacity holds. Never rerun an uncertain turn to test recovery.
- A network failure during approval can leave a completed enrollment.
  Check it in the browser. For a confirmed enrollment, use the saved
  registration, preview the same limits and choose **Request a new
  session**. Confirm the renewal explicitly. A fresh serving key replaces
  the earlier session. Review the report again. A refused or expired
  session cannot admit work.
- For a lost key, changed gateway, changed trust, new limits or retirement,
  stop locally. Have the original operator verify revocation and account for
  outstanding work. Verify that any unfinished pairing request was canceled.
  Reconcile unfinished work by the original attempt ID. If an outcome is
  unknown, preserve the records and files and keep the resource unavailable.
  Confirm **Remove local key** only after that review. Canceling or starting
  another session clears the confirmation. The action deletes the saved
  registration and local key. Gateway enrollment, runtime files, journals and
  unresolved holds remain. Pairing again needs a fresh choice and approval.
  If removal fails, the key might already be gone while the registration
  remains. Keep sharing off. Check the saved state and confirm revocation
  with the original operator before reviewing another removal.
- Have a trusted local owner independently verify the exact installation,
  completed drain and previous process shutdown before recovery. Removing
  an owned runtime requires separate review and approval. Leave existing
  Ollama services, unrelated models and personal tool settings alone.
- Before replacing or removing an optional test build, stop and reconcile
  the worker. Preserve the existing runtime, user files and journal. Use
  only an independently verified compatible release authorized by your
  operator. If none is available, leave sharing off. Personal access and
  its settings can remain in place.

## Integration boundary

The separate Swift product `ixway-connect-device` uses the bundle identifier
`ai.ixway.connect.device` and one team-scoped Keychain access group. See
`Device-Info.plist` and `Device.entitlements`. The permanent enrollment key
stays in the Secure Enclave. The app stores registration details locally in
a device-only, nonsynchronized Data Protection Keychain item accessible
while unlocked. The worker uses a separate, short-lived serving key. Keep
software signing, gateway trust, enrollment and worker issuance separate.

The checked-in `approvedSite` in `Sources/ConnectDevice/Composition.swift`
is empty. An independently reviewed release can compile an `InstalledSite`
with the exact HTTPS origin and installation ID, separate HTTPS and channel
roots, channel server name, leaf digest, canonical IP and port, and approved
worker version, whole-tree digest and signing team. Use public certificates
in unpadded base64url DER and lowercase hexadecimal SHA-256 digests.
These values cannot come from user settings, links, environment variables
or the worker. Keep signing keys and deployment-specific profiles outside
the source tree.

The device app verifies its signing identity and the complete protected
worker installation before launch. The enrollment profile rejects runtime
capabilities. The gateway authenticates both keys and both approvals before
issuing a certificate. The device app verifies the certificate, checks the
worker's installation receipt and accepts only the matching device session.
The worker receives no personal credentials, owner account or inventory.
The app sends inventory directly to the approved gateway over HTTPS.

Runtime builds additionally provide an independently reviewed local
`RuntimeReview` and a matching worker decision source. Both must keep
authorizing the same session, policy and plan. Queuing requires site
support for independent idle checks and exact approvals after launch.
A plan display, local checkbox or gateway response alone cannot supply
that approval. A site must close admission synchronously on withdrawal.
Only the initial binding barrier may retain the unused approval for this
exact deployment. The owner pressing Pause or Drain withdraws it.
Fresh inventory reports have their own timestamps and
sequence numbers. The original plan stays bound to its reviewed inventory.

The app checks the worker every two seconds. Six seconds without current
status closes authority.
A bounded operation before binding has its own deadline on the same pipe.
Publication stays closed until a fresh status check succeeds. A closed
connection or expired session always ends local authority. Local status
alone cannot detect a remote revocation. The gateway checks authority on
each inventory exchange. A refusal closes the session. Operator approval,
inventory and local status alone cannot launch a runtime.

Run `Packaging/test-swift.sh --filter ConnectDeviceTests` in an isolated test
environment. The tests use synthetic measurements, ephemeral signing keys
and in-memory storage. A real signed installation, Keychain entitlements,
operator approvals, attached runtime and cross-network inference require
separate qualification.
