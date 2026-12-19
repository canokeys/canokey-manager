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
subcommand.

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
the command line can appear in shell history and process listings. If you use
`ckman oath access remember`, your OS keyring stores a device-bound OATH
access key.

## Firmware compatibility

Commands use the features supported by the connected key and its firmware.
Run `ckman info` to check its firmware version.

- **PIV on 4.0.x** supports Ed448 and ML-DSA-44/87 signatures, X448 key
  agreement, and ML-KEM-512/1024 decapsulation alongside ML-DSA-65 and
  ML-KEM-768. Availability of configurable algorithms depends on the key's
  PIV configuration.
- **OpenPGP on 4.0.x** supports Ed448 in signing and authentication slots and
  X448 in the decryption slot.
- **FIDO2** uses USB HID by default. Use `--reader NAME` to select CCID.
  `ckman fido info` lists the algorithms the key advertises.
  [How to read SM2 algorithm names](docs/fido-sm2.md)
- **OATH on 3.1.x and 4.0.x** supports `ckman oath challenge-response` for a
  PASS slot configured for HMAC-SHA1, as used by KeePassXC.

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
CanoKey PIV Root CA No. 1. Use `--ca root.pem` to select a trusted P-256 root
of your own. The command checks the certificate chain and matches the
attestation to the slot and connected device. Verification requires a
device-generated key and performs no revocation check.
[CanoKey attestation roots](https://docs.canokeys.org/attestation/)

On firmware 3.1.x and 4.0.x, `piv keys info f9` shows whether the attestation
signer has a key and certificate. Use `piv keys generate`, `import`, or
`export` with slot `f9` to manage its P-256 key. Use `piv certificates
import`, `export`, or `delete` with the same slot for its certificate.
Replace the certificate after replacing the signer key.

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
