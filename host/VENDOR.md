# Vendored libwebauthn

`vendor/libwebauthn/` is a copy of the `libwebauthn` crate from
<https://github.com/linux-credentials/libwebauthn> at the commit recorded in
`vendor/libwebauthn/UPSTREAM_COMMIT` (v0.11.0), wired in through
`[patch.crates-io]` in `Cargo.toml`. The `pxp` dependency is taken from
crates.io (same version) instead of the upstream workspace path, and the
examples were dropped.

## Local changes

**Native `largeBlob` extension (phones over hybrid, platform authenticators).**
Upstream only implements the security-key flavour of WebAuthn `largeBlob`:
getInfo option `largeBlobs` + `largeBlobKey` + the `authenticatorLargeBlobs`
command, and silently drops the extension otherwise. Phones (iCloud Keychain,
Google Password Manager) instead advertise a `largeBlob` *extension* in getInfo
and handle storage themselves, the same way they do for `prf`. Chromium calls
this `LargeBlobSupportType::kExtension`. Without it, Apple's sign-in fails
("Your browser needs to be updated to support signing in with a passkey"),
because icloud.com reads device-trust keys out of the passkey's large blob.

- `proto/ctap2/model/get_assertion.rs`: `Ctap2LargeBlobExtensionInput`,
  `Ctap2GetAssertionRequestExtensions::large_blob` (serialised as
  `largeBlob: {read: true}` or `{write: <DEFLATE>, originalSize: n}`),
  `convert_large_blob_to_native`, and the getInfo check in
  `from_webauthn_request`.
- `proto/ctap2/model/make_credential.rs`: `largeBlob: {support: …}` request
  member and `{supported: bool}` output.
- `webauthn.rs`: `native_large_blob_output` reads
  `unsignedExtensionOutputs["largeBlob"]` (`{blob, originalSize}` /
  `{written}`), inflating the DEFLATE payload with a size cap.
- `ops/webauthn/large_blob.rs`: `deflate_large_blob`, `inflate_large_blob`
  (inflated output capped at 4 MiB), re-exported from `ops/webauthn/mod.rs`.
- `ops/webauthn/make_credential.rs`: reports `largeBlob: {supported}` from
  the authenticator's unsigned extension outputs when a phone answers natively.

**Optional attestation statement (security keys).** Keys that honour
`attestationFormatsPreference: ["none"]` may omit `attStmt` from the
makeCredential response. Upstream rejected that as an invalid response, so
registration failed after the touch. `proto/ctap2/model/make_credential.rs`
now treats it as optional and substitutes the empty statement.

These are the only source changes: `diff -r` against upstream at
`UPSTREAM_COMMIT` shows exactly the files listed above, plus `Cargo.toml`
(`pxp` from crates.io) and the dropped `examples/`.

The change is meant to go upstream; once it lands and a release includes it,
delete `vendor/` and the `[patch.crates-io]` entry.

## Updating

```sh
git clone https://github.com/linux-credentials/libwebauthn /tmp/libwebauthn
cp -r /tmp/libwebauthn/libwebauthn vendor/libwebauthn   # then re-apply the changes above
git -C /tmp/libwebauthn rev-parse HEAD > vendor/libwebauthn/UPSTREAM_COMMIT
```

## vendor/pxp

`pxp` 0.1.0 (the hybrid/caBLE transport libwebauthn uses), copied from
crates.io and wired in through `[patch.crates-io]`. License LGPL-2.1-or-later
(`vendor/pxp/COPYING`).

**Fast proximity check on BlueZ.** Upstream scanned for the phone's BLE
advertisement through btleplug, which always asks BlueZ for an interleaved
BR/EDR + LE discovery, and which reports the first advertisement from a new
address only as `DeviceDiscovered`, without its service data, which upstream
ignored. Many controllers then filter repeats from that address, so iPhones
could sit on "Connecting" for tens of seconds to minutes.

- `src/ble.rs`: rewritten on `bluer` (already a dependency, for L2CAP): an
  LE-only discovery that reads the service data of every device added or
  changed.
- `src/advertisement.rs`: `await_advertisement` uses it.
- `Cargo.toml`: enables bluer's `bluetoothd` feature.

To check: `diff -r` against the crates.io `pxp-0.1.0` source shows only
these three files.
