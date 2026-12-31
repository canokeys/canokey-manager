# What's new

## Unreleased

- Use CanoKey PIV keys and user certificates with [OpenSSH](docs/ssh-agent.md)
  on macOS and Linux. Firmware 4.0.x supports ML-DSA-44 with Ed25519 and
  ML-DSA-87 with P-384 alongside traditional SSH identities.
- Run `ckman agent install` for socket activation and offline key listing.
  The agent waits for the card when signing. macOS provides a native PIN
  prompt and a cancellable card wait.
- Limit SSH logins by host key, account and forwarding path with
  `--destination`. Forwarding requires an explicitly allowed route.
- Upgrade libcanokey to 0.3.0. Set the card link with `--medium usb` or
  `--medium nfc` for PC/SC operations and model-specific reset checks.
- Support P-384 F9 provisioning and attestation on firmware 4.0.x, enforce
  PIN limits and identify the new FIDO SM2 default.
- Require `--overwrite` to replace an OATH credential on 4.0.x. Scripts
  using `--force` alone now stop when the name exists.

## 0.2.4

- Use Ed448 and ML-DSA-44/87 to sign with PIV on firmware 4.0.x. Use X448
  for key agreement and ML-KEM-512/1024 for decapsulation.
- Generate, import and export Ed448 and X448 OpenPGP keys on firmware 4.0.x.
- See ES384, Ed448 and ML-DSA names in `ckman fido info`. On firmware
  4.0.x, COSE `-48` displays as ML-DSA-44.
- Device and PIV certificate serial numbers are displayed in decimal.

## Previous releases

[Release notes](release-notes/) · [Downloads and release history](https://github.com/canokeys/canokey-manager/releases)
