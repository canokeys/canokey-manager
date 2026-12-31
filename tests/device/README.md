# CanoKey device tests

Run these scripts inside the [canokey-usbip](https://github.com/canokeys/canokey-usbip)
harness. The harness selects a disposable virtual key and supplies its reader
name, firmware version and working directory.

```sh
cargo build --locked
tests/device/smoke.sh
CKMAN_DESTRUCTIVE=1 tests/device/piv-lifecycle.sh
```

The smoke test reads device identity and applet status. The PIV, OpenPGP,
OATH and FIDO lifecycle scripts write credentials and reset applets. Run
them on a disposable virtual key with `CKMAN_DESTRUCTIVE=1`. Set
`CKMAN_BIN` to use a different executable from `target/debug/ckman`.
[CI workflow](../../.github/workflows/usbip.yml)

The firmware matrix controls which lifecycle tests run. Check an individual
entry with `tests/device/firmware.sh status VERSION FEATURE`.
[Feature matrix](features.tsv)

## Firmware 4.0.0

The USB/IP catalog sets `CANOKEY_CORE_SHA`. The pinned prototype
`6ed34c2` uses a P-256 F9 signer and SM2 IDs `9/-54`. For private IFD
runs against that prototype set the same full SHA. Other builds exercise
P-384 F9 provisioning, SM2 defaults `-65537/-65537` and strict increasing
TOTP checks.

The functional suite covers Admin configuration, OATH codes, PIV signatures
and key agreement, OpenPGP provisioning, and FIDO credentials and reset.
Install `requirements.txt` in a Python virtual environment, then run:

```sh
CKMAN_DESTRUCTIVE=1 .venv-device/bin/python tests/device/rust-functional.py \
  --output "$CANOKEY_USBIP_WORK_DIR/functional.json"
```

For an isolated Rust PC/SC IFD, set `CANOKEY_TEST_PRIVATE_IFD=1`,
`CANOKEY_PCSC_READER`, `CANOKEY_FIRMWARE_VERSION`, and
`CANOKEY_USBIP_WORK_DIR`. The resulting report identifies the transport used.

## OpenSSH end-to-end checks

Build OpenSSH portable 10.7p2 as in the USB/IP workflow. Pass its build
directory containing `ssh`, `sshd`, `sshd-session`, `sshd-auth`,
`ssh-keygen` and `ssh-add`. Use a non-root account. The helper runs a
private server over pipes and pins a temporary host key. Each login
allows only the requested algorithm and checks the forced command result.

For a real device, enroll existing slots and approve the local login.
These commands do not provision keys or change the SSH configuration.

```sh
ckman --reader ACR1251 --medium nfc agent cache --identity 9a+82 -o ~/.ssh/air.json
CKMAN_BIN=ckman python3 tests/device/ssh_agent.py --openssh /path/to/openssh-build \
  --cache ~/.ssh/air.json --algorithm ssh-mldsa44-ed25519
```

Only on a disposable 4.0.0 virtual card, run the destructive suite with
`--suite ssh --openssh /path/to/openssh-build` or add `--openssh` to
the full functional suite. It resets PIV, provisions both composite
pairs, lists identities offline, exercises `ssh-add -T` and both logins,
and tests adding and removing a cached identity. It verifies Ed25519 and
composite certificate logins with temporary CAs, hashed host entries,
a host certificate and two private servers for agent forwarding. A wrong
user, host, missing forwarding path or unbound challenge must fail before
the corresponding prompt. The suite then rotates one component and verifies
rejection before PIN use and refreshes just the rotated identity.
The USB/IP job also checks systemd socket activation and idle exit.
Private IFD runs include this check when `systemd-socket-activate` is available.
