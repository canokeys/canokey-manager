# What's new

## 0.2.4

- Use Ed448 and ML-DSA-44/87 to sign with PIV on firmware 4.0.x. Use X448
  for key agreement and ML-KEM-512/1024 for decapsulation.
- Generate, import and export Ed448 and X448 OpenPGP keys on firmware 4.0.x.
- See ES384, Ed448 and ML-DSA names in `ckman fido info`. On firmware
  4.0.x, COSE `-48` displays as ML-DSA-44.
- Device and PIV certificate serial numbers are displayed in decimal.

## Previous releases

[Release notes](release-notes/) · [Downloads and release history](https://github.com/canokeys/canokey-manager/releases)
