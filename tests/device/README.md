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
