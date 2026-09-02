# Pairing

Pairing is how two devices you own come to trust each other. It happens once per pair of devices, it is explicit and mutual, and there is no trust-on-first-use: until both of you have confirmed, an unpaired device is simply refused by the sync server.

## Before you start

- Both devices on the same local network. Guest Wi-Fi with client isolation will not work.
- Both signed in to Passman, on the same app version.
- Firewalls allowing inbound TCP 2323 (sync) and 2324 (pairing) on both devices.
- Settings → **Manage Paired Devices** open on both.

Opening that screen is what starts the pairing listener on port 2324. It serves exactly one thing, this device's public identity bundle, and it stops the moment you leave the screen. No vault data is reachable on it.

## Three ways to run the ceremony

Every pairing ends the same way: both devices hold the other's public identity, and both humans have confirmed. What differs is how you prove there is nobody in the middle.

### Scan a code

The default. One device shows a QR code; the other scans it.

1. Device A shows its pairing code on screen. If A has several network addresses, pick the one B can reach; the code is rebuilt for it.
2. On device B, scan the code (Android) or paste it into the address field (see below).
3. B fetches A's identity bundle from the address in the code, checks it against the digest in the code, then pushes its own bundle to A together with a proof: an HMAC keyed by the code's single-use nonce over both bundles.
4. A verifies the proof. Both devices now show a **Confirm** card. The 25-digit safety number is still displayed, but you do not have to compare it: the proof already shows that B saw A's screen and that the two identities are bound to each other.
5. On each device, enter a name for the other device, choose what it may sync, and confirm.

### Paste a code

For a desktop with no camera. On device A tap **Copy code**; the code goes through the same expiring clipboard as a password. On device B paste it into the address field and begin pairing. Passman recognises a pairing code and treats it exactly like a scan.

A pairing code looks like this:

```text
passman-pair:v1?host=192.168.1.20&port=2324&digest=…&nonce=…
```

It carries an address, the pairing port, a SHA-256 digest of A's identity bundle, and a random nonce. There is no key material in it. The nonce is what gives the code meaning, and it is single-use: a verified proof spends it, showing a fresh code retires the old one, and a scan of an already-spent code is dropped.

### Type the address

Choose **Enter address manually** and type the peer's IP address, which the peer's screen shows. Both devices fetch each other's bundle and both screens show the same **25-digit safety number** in five groups of five. Compare them by eye, tick the box saying you did, and confirm on both. A mismatch means a mistyped address or someone on the path substituting keys. Cancel, and nothing is recorded.

You also land here automatically when a scanned code's proof does not hold up: an app that predates pairing codes, a stale code, a re-scan of a spent code, or someone on the network trying their luck. Nothing is armed by a failed proof; the humans fall back to comparing numbers.

## What the safety number is

`SHA-256("passman-device-safety-number-v1" ‖ bundleA ‖ bundleB)`, with the two bundles ordered by their own digests so both sides compute the same value, rendered as 25 decimal digits. It commits to both devices' public keys at once. Anyone who swapped a key on the wire would produce a different number on one screen.

## What gets pinned

On confirm, each device stores the other's:

- RSA-2048 public key (SPKI) pin, used for mutual TLS on every sync
- X25519 + ML-KEM-768 public key, used to seal sync payloads
- ML-DSA-65 public key, used to verify the signature on sync payloads
- a digest of the whole identity bundle

These are never re-fetched. Every future sync verifies against the copies pinned at the ceremony.

The pending exchange stays open for 5 minutes. After that, or if you cancel, it is discarded and you start again.

## Per-device permissions

While pairing, and later from the device's row, each device chooses what the other is allowed to sync: **passwords**, **PGP keys**, **keystores**. These are enforced on the receiving side on every request, not only in the UI. A device without the PGP box ticked cannot push or pull your keyrings no matter what it asks for.

## Device names

The name you give a peer is the identity key of the pairing record. Re-running the ceremony under the **same name** updates the address and the post-quantum keys while the TLS pin carries over. Use a name you will recognise later, and reuse it deliberately.

## Pairing security states

Pairings made before post-quantum sealing shipped carry a weaker state until upgraded.

| State | Meaning |
| --- | --- |
| Legacy RSA | Made before the ceremony existed. Syncs use classical RSA-OAEP + AES-GCM sealing, unsigned, with peer keys fetched over the pinned TLS channel each time. Run **Upgrade pairing security** from the device's row to re-run the ceremony. |
| Awaiting confirmation | The peer's pinned post-quantum keys went stale, for example because it had to regenerate a key file. Sync is refused in both directions until the ceremony is re-run. |
| Signed hybrid required | Current. Only signed post-quantum payloads are accepted, under exactly the keys pinned at pairing. |

A successful sync never promotes a pairing. Only a confirmed ceremony does.

## When a device's address changes

The address is what you paired *at*, not what you paired *with*. Passman remembers every address a peer has answered on, and before a sync it checks which of them sit on a network this device is currently attached to. Back on your home network after a trip, the old address is tried first and usually just works. If the peer's address changed on the same network, the sync target chooser lets you enter the new one, or you re-run pairing under the same name.

See [Syncing](sync.md#when-the-peer-moved) for how this behaves when neither device is where it was.

## Removing a device

Removing a paired device stops every future sync with it, in both directions. It cannot take back what that device already copied. If a device is lost, remove it, and treat every credential it held as exposed.

## What an observer on your network sees

During pairing: the public identity bundles, in the clear, on port 2324. Those are public keys, and substituting them is exactly what the safety number or the code's proof detects. The pairing exchange is plaintext by design: there is no shared trust yet to authenticate a TLS channel with, so authenticity comes from the humans, not the wire.

There is no broadcast, no discovery, and nothing listening when the screen is closed. If you see Passman traffic you did not initiate, that is a bug worth reporting.
