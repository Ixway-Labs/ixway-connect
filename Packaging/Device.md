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
   It stays on this Mac. Available memory changes. Unknown runtime versions,
   resident models and engine ownership require separate checks.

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

## Optional runtime review

These controls appear only with a separately approved runtime profile and
an idle policy. Use synthetic data throughout.

1. After inventory confirmation, choose **Preview the runtime plan**. Check
   the fingerprint, license terms, local files, destination, loopback port,
   memory estimate and required storage. Compare them with the reviewed
   deployment. The worker checks its own plan independently. The app cannot
   supply an executable, download URL or alternate destination.
2. If you agree to all five choices, **Install and start this copy** starts a
   dedicated Ollama instance from verified local files. **Load this model
   into memory** needs a separate decision. **Check runtime health** reads
   measured usage. None of these operations permits a turn.
3. Ask the operator to review the exact deployment. Send fresh inventory
   after the review if the prior receipt expired. Check the returned identity
   before choosing **Connect this deployment**. The worker stays paused.
4. **Offer when idle** requests one manual resume after the next eligible
   idle reading. Wait for confirmation. Permission, local conditions and
   outstanding work are checked again on the worker. No report or response
   grants exclusive custody of an engine.

## Pause, withdraw and recover

- **Pause** (Shift–Command–P) closes new admissions. **Drain** refuses new
  work while existing work may finish. During a pending publication, either
  control closes the session and cancels the upload. If inventory may have
  arrived, check with your operator before requesting another session.
  The app never resends an uncertain report. If the report was refused,
  check gateway access and your enrollment before reconnecting.
- During installation, loading or binding, **Pause**, **Drain** and **Stop**
  withdraw the session. Inspect the installation and process state before
  continuing. Loss of a reply leaves the outcome unknown.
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
  Only then confirm **Remove local key**. Deleting a key cannot revoke a
  gateway enrollment. Pairing again needs a fresh local choice and approval.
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
authorizing the same session, policy and plan. The app checks the worker
every two seconds. Six seconds without current status closes authority.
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
