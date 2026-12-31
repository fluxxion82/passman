# Pairing

Pairing is how two devices you own come to trust each other. When you tap **Confirm pairing**, that device saves its own pairing. For a new pair, confirm on both devices before you sync. Cancelling on one device leaves any confirmation already saved on the other in place. A saved pairing stays on the device until you remove or replace it. There is no trust-on-first-use: the sync server refuses any device that is not paired.

## Before you start

- Both devices able to reach each other directly. The same local network is the usual setup, though routed addresses can work. Guest or public Wi-Fi may block devices from reaching each other.
- Both signed in to Passman. Use the same app version on both devices for [sync](sync.md#running-a-sync).
- Firewalls allowing inbound TCP 2323 (sync) and 2324 (pairing) on both devices.
- Settings → **Manage Paired Devices** open on both. The screen is titled **Manage paired devices**.

Opening that screen starts the pairing listener on port 2324. It sends and accepts public identity bundles and serves the legacy RSA public key at `GET /download/publicKey`. No vault data is reachable on that port. Bundles are capped at 16 KiB, and downloads and submissions share a limit of eight bundle requests per 60 seconds per listener. Leaving the screen closes the pairing listener.

## Three ways to run the ceremony

Every completed pairing leaves each device with the other's public identity and your confirmation. By default you pair using the displayed code, either by scanning it or by pasting it. You can also type the peer's address and compare the safety numbers yourself. Use a code when you can: it does the comparison for you.

### Scan a code

One device shows a QR code. The other scans it on Android. **Scan QR** appears only on devices where the app supports camera scanning.

1. Device A shows its pairing code under **Pair with this device**. If A has several network addresses, pick the one B can reach and Passman rebuilds the code for it.
2. On device B, tap **Scan QR** and point the camera at A's code. You can also [paste the code](#paste-a-code).
3. B fetches A's identity bundle from the address in the code and checks it against the digest in the code. Then B sends its own bundle to A with a proof, an HMAC over both bundles keyed by the code's single-use nonce.
4. B shows the confirmation card after checking the digest and sending its bundle. A shows its card after verifying the proof. Both cards also show the 60-digit safety number, which you can compare if you want to. A device with 1.0.7 or older shows 25 digits instead. Skip the comparison then; the code has already checked the pairing.
5. Once both screens show a confirmation card, enter a name for the other device on each one and tap **Confirm pairing** on each.

### Paste a code

Use this option on desktop or whenever you prefer to paste. On device A tap **Copy code**. If clipboard expiry is enabled, Passman clears the copied code the same way it clears a copied password. On device B tap **Enter address manually**, paste into **Peer address or pairing code**, then tap **Start pairing**. Passman recognises the code and uses the same exchange as a scan. Confirm on both devices as above.

A pairing code looks like this:

```text
passman-pair:v1?host=192.168.1.20&port=2324&digest=…&nonce=…
```

It carries an address, the pairing port, a SHA-256 digest of A's identity bundle, and a random nonce. The device's keys are exchanged separately. Use the code currently on screen. A verified proof spends the nonce, so reusing that code cannot open another confirmation card on the device that displayed it. Showing a fresh code, switching to manual entry, or leaving the screen retires the old code.

### Type the address

On each device, choose **Enter address manually**, type the IP address shown on the other device into **Peer address or pairing code**, then tap **Start pairing**. Both devices fetch each other's bundle and display a 60-digit safety number in four rows of three groups. Compare every row and tick each one that matches. **Confirm pairing** becomes available once all four rows are ticked and you have entered a name for the other device. Tap it on each device. If any row differs, tap **Cancel**. The devices are comparing different bundles, which can happen if an address was mistyped or someone interfered with the exchange.

Passman 1.0.7 and older show 25 digits here. The two formats cannot be compared, so cancel, then update the older device or pair with a code. Codes work between the older and newer versions.

If you type this device's own address, Passman refuses the exchange and asks you to check it.

If a code proof fails, the device showing the code displays "Pairing failed" with **Show QR again** and **Enter address manually**. Tap **Show QR again** to get a fresh code and scan that one. **Enter address manually** is still there for a device that can neither scan nor paste a code.

## What the safety number is

The number is made of two halves of 30 digits, one for each device. Passman takes the SHA-256 digest of a device's canonical bundle and computes `SHA-256("passman-device-safety-half-v2" ‖ digest)`. Each of the first six 5-byte blocks of that result, read as a big-endian number modulo 100,000, gives one group of five digits. The two halves are shown in ascending order, so both screens display the same number.

Each half depends on one device's bundle and nothing else, including all three of its public keys. Compare all four rows: a row you skip is a part of the number that was not checked. Different digits mean you should cancel the exchange.

## Checking a saved pairing

On a device labelled **Post-quantum signed sync**, tap **Check safety number** on its card. Do the same on the other device and compare the rows. Passman works the number out from what it saved when you paired, so nothing is sent and the pairing is not changed.

If the numbers match, each device holds the other's real keys. If they differ, remove the pairing on both devices and pair again with a code. A new pairing allows all kinds of sync, so set **Allowed sync** again on both devices before syncing. Numbers can also differ because one device has replaced its keys since you paired. Both devices need a version that shows 60 digits.

## What gets pinned

On confirm, each device stores the other's:

- SHA-256 fingerprint of the peer's DER-encoded RSA-2048 public key (SPKI), used as the mutual TLS pin on every sync
- X25519 + ML-KEM-768 public key, used to seal sync payloads
- ML-DSA-65 public key, used to verify the signature on sync payloads
- a digest of the whole identity bundle

A confirmed signed pairing uses the stored keys for sync. Run the ceremony again to update them. Legacy pairings use the stored TLS pin and fetch peer keys over that pinned connection, as described below.

You have five minutes to confirm a pending exchange. If it expires or you cancel it, start a fresh exchange on that device.

## Per-device permissions

A new pairing allows all three kinds of sync. To change permissions, go to **Manage Paired Devices** after pairing and use the **Allowed sync** checkboxes on the other device's card (**Passwords**, **PGP**, and **Keystore**). The device receiving a sync request checks these permissions every time. If you clear **PGP** on a peer's card, that peer cannot push or pull your keyrings.

## Device names

Use a name you will recognise later. When you confirm a pairing, Passman replaces any saved record with the same name or TLS pin and saves the address and keys from the new exchange. If you reuse a name for a device with a different TLS pin, the new pairing takes that name and loses the old device's address history. If you pair the same TLS pin under a new name, the records become one and the history for that pin carries over. An artifact stays allowed only if every record being replaced allowed it.

## Pairing security states

The label on each paired device's card tells you which keys sync uses and whether you need to run the ceremony again.

| State | Meaning |
| --- | --- |
| **Legacy transport pin** | Sync fetches the peer's hybrid key over pinned mutual TLS and sends hybrid-encrypted payloads, signed when the peer supports it. It accepts unsigned or signed hybrid payloads. Tap **Upgrade pairing security** to pair again with a code, pin the post-quantum keys, and require ML-DSA signatures. |
| **Re-verification needed — sync is paused until the safety number is re-confirmed** | Passman can put signed pairings in this state after setting aside an unusable post-quantum key file on this device. Sync is paused in both directions for those pairings. Tap **Re-verify pairing** to pair again with a code. |
| **Post-quantum signed sync** | Sync uses the pinned hybrid key for sealing and requires payloads signed by the peer's pinned ML-DSA key. |

Both buttons open the pairing code with the device's name already filled in. Scan or paste it on the other device, or scan the other device's code here. If neither works, choose **Enter address manually**; the saved address is filled in too. Confirming replaces the saved pairing of that name, so change the name first if you end up pairing a different device. **Stop re-pairing** leaves the saved pairing as it is.

A successful sync never promotes a pairing. Only a confirmed ceremony does.

## When a device's address changes

Passman tries the saved address first, then up to four addresses where a sync succeeded, most recent first. An address joins that history only after a completed sync. If Passman can tell that none of the saved addresses is on a network this device is on, it gives them 10 seconds instead of 60. An address reached through a route can still work.

To change the saved address, open **Sync with device**, tap the pencil beside the peer (for example, **Edit address for Laptop**), enter the new address, and tap **Save**. **Devices** on a sync error opens the same dialog, even if you have just one pairing. Editing the address leaves the pinned keys in place.

See [Syncing](sync.md#when-the-peer-moved) for how this behaves when neither device is where it was.

## Removing a device

Tap the **Remove device** icon on the peer's card, then tap **Remove** in **Remove device?**. This stops future syncs with that pairing in both directions. Any data the other device already copied stays with it. To sync with it again, run the pairing ceremony again.

## What an observer on your network sees

During pairing, the public identity bundles travel in the clear on port 2324. The pairing exchange uses plaintext because the devices have yet to establish trust. With a code, the digest ties the fetched bundle to the code and the proof ties the two bundles to the same exchange. With manual entry, you check the bundles by comparing the safety numbers on the two screens.

Pairing uses direct connections to the peer's address, with no broadcast discovery. Leaving **Manage paired devices** closes the pairing listener. Sync and **Receive** mode under **Transfer Passwords** can open the separate data listener on port 2323.
