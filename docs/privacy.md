# ckman Privacy Policy

This policy covers the CanoKey command-line tool `ckman`, its Windows
package `Canokeys.Ckman` and the `age-plugin-canokey` helper.

## Data ckman uses

`ckman` communicates with the connected security key through the operating
system's smart-card or USB HID interface. Depending on the command, it can
read device and reader information such as the serial number and firmware
version, device settings, and application data. This includes OATH account
names and one-time codes, FIDO2 passkey metadata such as site and user
identifiers, PIV and OpenPGP public keys and certificates, and identifiers
such as PIV card IDs and OpenPGP cardholder information.

Some commands process data you supply, including PINs, passwords, management
keys, OATH secrets and private key files you choose to import. It uses this
data to authenticate or perform the operation you requested on the key.

## Network and sharing

`ckman` processes this data on your computer and the connected security key.
The CLI does not send this data to CanoKey or any other server, and has no
telemetry or automatic diagnostic uploads. Package managers and download
sites handle installation and update traffic under their own policies.

On macOS and Linux, `ckman agent` accepts requests over a local Unix
socket. Clients can list the selected public keys and request signatures
over data they supply. A client such as SSH may send the public key and
signature to a remote host. Enable forwarding only for trusted
paths. The agent keeps session bindings for the lifetime of each connection
and prompts for each signature. The prompt may include a login name, pinned
hostnames and a host key fingerprint.

If you configure an `SSH_ASKPASS` program, it handles the prompt and your
answer, which may include the PIV PIN. Only use a trusted helper.

The local `age-plugin-canokey` helper exchanges encrypted file keys, file
keys and any requested PIV PIN with the age client over standard input and
output. Use a trusted client. The exported identity file records the device
serial number, PIV slots and public keys. It contains no PIN or private
key. Share only the public recipient.
Classic P-256 files contain a short public key fingerprint. Hybrid P-256
files include a tag that lets anyone with the recipient check whether a
file was likely encrypted to it.

Command output can include account names, codes, and device identifiers.
`ckman --diagnose` prints a local report that can include reader names and
device serial numbers. If you share output, reports, or logs in a support
request, review them and remove sensitive values first. Repository issues
are public.

## Storage and deletion

- **On the security key.** Commands that add, import, or change data can keep
  it on the device. Use the relevant applet's delete or reset commands to
  remove device data where supported. Resetting an applet can erase all of
  its data.
- **In the operating system's credential store.** On builds with a native
  credential store enabled, `ckman oath access remember` and applicable
  `--remember` options can save a device-bound access key derived from the
  OATH password. The storage entry uses the device serial number. Run
  `ckman oath access forget` with the device connected to remove its entry,
  or remove the entry in the operating system's credential manager. The
  default build uses an in-memory backend and discards the access key
  when the process exits.
- **SSH agent enrollment.** `agent cache` writes public keys, slot and
  policy information, reader settings and available device serial to the
  chosen file. Optional SSH certificates may contain account names, key
  identifiers, principals and permissions. Destination policies record
  names in plain text even for hashed known_hosts entries, as well as host
  key or CA fingerprints. Delete that file to remove the enrollment. `agent install`
  stores a separate copy in `~/.ckman/agent` and writes a launchd or systemd
  user configuration containing the executable and any configured helper
  path. Run `agent uninstall` to remove the managed files. Neither cache
  contains the PIV PIN or private keys.
- **In files and shell output.** Export commands write to destinations you
  specify. Optional logging can write to a file via `--log-file`. Full
  smart-card traffic logging can contain sensitive command and response data.
  Values passed as command-line arguments may appear in shell history or
  process listings. You control retention and deletion of files, logs, and
  shell history on your computer.

For questions about this policy, contact the maintainers through the
[ckman issue tracker](https://github.com/canokeys/canokey-manager/issues).
