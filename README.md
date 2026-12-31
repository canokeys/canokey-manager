# ckman

Manage CanoKey security keys from the command line. Use ckman to configure
the device, manage OATH accounts and FIDO2 passkeys, and provision PIV or
OpenPGP keys and certificates. [CanoKey](https://www.canokeys.org/)

## Install

| Platform | Command |
| --- | --- |
| macOS (Homebrew) | `brew install canokeys/tap/ckman` |
| Windows (WinGet) | `winget install Canokeys.Ckman` |
| Arch Linux (AUR) | `yay -S ckman-bin` |
| Cargo | `cargo install ckman --locked` or `cargo binstall ckman` |

You can also download a binary or installer for macOS, Linux, or Windows.
[GitHub releases](https://github.com/canokeys/canokey-manager/releases)

On Linux, install pcscd and a CCID driver such as `libccid` for smart-card
commands. If you are replacing the old Python tool installed with pipx, run
`pipx uninstall canokey-manager`. If you have multiple installs, run
`command -v ckman` on macOS or Linux, or `Get-Command ckman` in PowerShell,
to see which one your shell uses.

## Get started

Connect your CanoKey and run:

```sh
ckman list
ckman info
ckman --help
```

Use `--device SERIAL` with the decimal serial printed by `ckman list`, or
`--reader NAME` to select a PC/SC reader. Put either option before the
subcommand. Specify the card link with `--medium usb` for a direct connection
or `--medium nfc` for a contactless reader, even when that reader plugs into
USB. For example, `ckman --reader "ACR" --medium nfc fido info` selects
the standard NFC applet without searching for a USB HID key. Without an
explicit link the PC/SC profile reports `Unknown`.

| To | Run |
| --- | --- |
| View device settings and storage | `ckman config info` |
| List OATH accounts or show a code | `ckman oath accounts list` or `ckman oath accounts code ACCOUNT` |
| Check PIV slots and certificates | `ckman piv info` |
| Check OpenPGP keys and cardholder information | `ckman openpgp info` |
| Check FIDO2 capabilities or list passkeys | `ckman fido info` or `ckman fido credentials list` |
| Generate shell completions | `ckman completions zsh` (also supports bash, fish and PowerShell) |

Add `--help` to any subcommand for its arguments. Prefer entering PINs,
passwords and management keys at prompts where available. Values passed on
the command line can appear in shell history and process listings.
Persisting an OATH access key with `ckman oath access remember` requires
a build with a native credential store. The default build uses memory only.

## Firmware compatibility

Commands use the features supported by the connected key and its firmware.
Run `ckman info` to check its model, card link and firmware. In `config info`,
`unavailable` means the hardware lacks that feature. An available feature
can be turned off.

Whole-device reset requires a blocked Admin PIN and physical confirmation.
Canary requires `--medium usb` and repeated touches. Air requires
`--medium nfc` and a fresh NFC presentation. The same link restrictions
apply to FIDO reset over PC/SC on 4.0.x. FIDO reset has its own ten-second
power-on window and does not require a blocked Admin PIN.

- **PIV on 4.0.x** supports Ed448 and ML-DSA-44/87 signatures, X448 key
  agreement, and ML-KEM-512/1024 decapsulation alongside ML-DSA-65 and
  ML-KEM-768. Availability of configurable algorithms depends on the key's
  PIV configuration. Use 6–8 ASCII digits for the PIN. PIN retries are
  limited to 10 and PUK retries to 15. On 3.1.x both limits are 15.
- **OpenPGP on 4.0.x** supports Ed448 in signing and authentication slots and
  X448 in the decryption slot.
- **FIDO2** uses USB HID by default. Use `--reader NAME` to select CCID.
  `ckman fido info` lists the algorithms the key advertises.
  [How to read SM2 algorithm names](docs/fido-sm2.md)
- **OATH on 3.1.x and 4.0.x** supports `ckman oath challenge-response` for a
  PASS slot configured for HMAC-SHA1, as used by KeePassXC. Air can
  calculate OATH codes but has no PASS slots.

On 4.0.x, `oath accounts add` and `uri` require `--overwrite` to replace a
same-name credential. Adding `--force` skips the replacement prompt.
Replacement resets the secret, counter and properties. PASS bindings can
be lost even if the write fails. Rebind them with `oath accounts set-default`.
For an increasing TOTP credential, wait for the next time step before
requesting another code.

## OpenSSH signatures

On macOS and Linux, use PIV slots as Ed25519, NIST ECDSA or RSA-SHA2
identities. For example, `ckman agent run --identity 9a -- ssh-add -L`
exports the SSH public line for slot 9a. On firmware 4.0.x, pair
ML-DSA-44 with Ed25519 or ML-DSA-87 with P-384. Repeat `--identity`
to combine independent keys, e.g. `--identity 9a+9c --identity 82`.

Use `ckman agent install --identity 9a+9c` to enroll a card once and
activate the agent on demand via launchd or systemd. A cached agent can
list keys while the device is absent and waits for it when signing.
Manage identities with `agent list`, `add`, `remove`, `export` and `update`.
Use `--certificate` for OpenSSH user certificates and `--destination`
to limit logins by host key, account and forwarding path.
[Set up an SSH agent and select it per host](docs/ssh-agent.md)

## Encrypt files with age

Install [age](https://age-encryption.org/) and put it and
`age-plugin-canokey` (included in the `ckman` Cargo package) on `PATH`.
Choose PIV slots with readable public keys. For NFC, set
`export CKMAN_AGE_NFC_READER=ACR1251` in the shell running the plugin
and age, using a unique part of your reader's name.

| `--slot` (default `9d`) | `--mlkem-slot` | Recipient | Sender needs |
| --- | --- | --- | --- |
| X25519 | ML-KEM-768 | `age1pq1…` | age 1.3+ |
| P-256 | ML-KEM-768 | `age1tagpq1…` | age 1.3+ |
| X25519 | omitted | `age1…` | age |
| P-256 | omitted | `age1canokey1…` | age with the plugin |

For post-quantum encryption, pair two slots on the same CanoKey.
For example, with X25519 in `9d` and ML-KEM-768 in `83`, run

```sh
age-plugin-canokey --slot 9d --mlkem-slot 83 > canokey.txt
age-plugin-canokey --slot 9d --mlkem-slot 83 --recipient > recipient.txt
age -R recipient.txt -o notes.age notes.txt
age -d -i canokey.txt -o restored.txt notes.age
```

Use `--device SERIAL` when exporting from a specific CanoKey. Share only
`recipient.txt`. Senders can encrypt offline, as can the plugin with
`age -e -i canokey.txt`. The identity records the serial, slots and public
keys. The plugin checks them before requesting a PIN. Private keys stay
on the card. For recovery, add a second independent recipient when
encrypting. All recipients of a post-quantum file must support it.

If you need new keys, first check for unused slots with `ckman piv info`.
For NFC, pass `--reader ACR1251 --medium nfc` to `ckman` with your reader name.
Run these commands only once, before exporting the identity.

```sh
ckman piv keys generate 9d x25519.pem --algorithm x25519
ckman piv keys generate 83 mlkem768.pem --algorithm ml-kem768
```

## PIV keys and certificates

```sh
ckman piv keys generate 9a public-key.pem --algorithm ecc-p256
ckman piv certificates request 9a public-key.pem request.csr --subject 'CN=Example'
ckman piv keys verify-attest 9a
```

ckman asks before overwriting a PIV key or certificate. Replacing a key
keeps any certificate already stored in its slot. Replace the certificate
too if its public key differs from the new key.

`piv keys verify-attest` verifies a device-generated key against the bundled
CanoKey PIV Root CA No. 1. Use `--ca root.pem` to select a trusted P-256 or P-384 root
of your own. The command checks the certificate chain and matches the
attestation to the slot and connected device. Verification requires a
device-generated key and performs no revocation check.
[CanoKey attestation roots](https://docs.canokeys.org/attestation/)

On firmware 3.1.x and 4.0.x, `piv keys info f9` shows whether the attestation
signer has a key and certificate. Use `piv keys generate`, `import`, or
`export` with slot `f9` to manage its key. F9 requires `ecc-p256` on 3.1.x and
`ecc-p384` on 4.0.x. Use `piv certificates
import`, `export`, or `delete` with the same slot for its certificate.
Replace the certificate after replacing the signer key. A 4.0.x PIV reset
retains the F9 key and certificate and restores the default algorithm map,
F9 policies and label.

`piv access change-management-key --protect` stores the management key
on the device behind the PIV PIN and blocks PUK recovery. If the command
reports that it stored the key but could not finish blocking the PUK,
run the command again with the correct PIV PIN to complete protection.

`piv set-chuid` and `piv set-ccc` write new identifiers. They generate random
values by default. Use `--guid` for a specific CHUID or `--card-id` for a
specific CCC identifier suffix.

## Troubleshooting

- If the key is missing, run `ckman list` and check the connection. On Linux,
  make sure pcscd is running for PC/SC commands.
- For an authenticated read of older device settings, use
  `ckman config info --admin-pin PIN`.
- When reading storage figures, use **Flash usage** to see allocated space and
  **Applet storage** to compare the sizes of stored data.
  [What the storage figures mean](docs/storage-accounting.md)
- Run `ckman --diagnose` for environment details to include in a bug report.

## Install from a checkout

Use Rust 1.85.1 or later. On Linux, install the PC/SC and libudev development
packages and `pkg-config` before building.

```sh
cargo install --path crates/ckman --locked
```

[Contributor instructions](AGENTS.md) · [Release notes](release-notes/) · [Privacy policy](docs/privacy.md) · [Apache 2.0 license](LICENSE)
