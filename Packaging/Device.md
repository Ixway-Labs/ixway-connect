# Ixway Connect Device

**Experimental. Use only synthetic inputs and disposable test accounts.**
Anyone who controls the machine running a turn could see that turn's input.
The standalone source build offers an offline preview. Pairing needs a
separately verified, signed device app with an approved gateway and worker
adapter. There is no supported installer or qualified worker yet.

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
   slot and never installs an engine or downloads a model.
3. To offer idle time, select a daily UTC window. The start hour is included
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
   Choose **Request pairing code** only if these match your intent.
2. Open **Review this Mac in browser**. Verify the gateway, signed-in owner,
   code, key fingerprint and resource proposal. Reject discrepancies in the
   browser and choose **Stop** in the app. An operator must also approve the
   same request. Choose **Finish after both approvals** before expiry.
3. Check the verified owner ID and read the first report. It includes device,
   boot, installation and approval identifiers and measured capacity. Input
   events stay local. Refresh after 15 seconds. Only **Publish reviewed
   inventory** releases this report and permits updates for this session.
   Work remains paused. While waiting for operator review, **Send fresh
   inventory** updates capacity without offering work.
4. An operator separately checks the deployment, evidence and project access.
   Inspect the selected deployment and exact revision. Under an idle policy,
   choose **Offer when idle** to request a fresh local check. Each attempt
   still requires independent authorization. A current device session alone
   grants inventory submission and access to approved desired state.

## Pause, withdraw and recover

- **Pause** (Shift–Command–P) closes new admissions. **Drain** refuses new
  work while an existing attempt may finish. Keep the session open so the
  worker can reconcile outstanding work. After a drain, choose **Pause**
  before offering again.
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

A reviewed integration supplies `DeviceTrust` and `DeviceLink` together in
`Sources/ConnectDevice/Composition.swift`. The adapter must verify the owner
for the exact authenticated receipt, enforce expiry and revocation, close
new work immediately on withdrawal and reconcile outstanding attempts before
resume. Require a current local decision at reservation and engine handoff.
No personal proxy credentials, arbitrary endpoint settings, browser-provided
trust roots or general-purpose command channel belong in this interface.

Run `Packaging/test-swift.sh --filter ConnectDeviceTests` in an isolated test
environment. The tests use synthetic measurements, ephemeral signing keys
and in-memory storage. A real signed installation, Keychain entitlements,
operator approvals, attached runtime and cross-network inference require
separate qualification.
