# OpenSSH agent on macOS and Linux

Use `ckman agent run` for one command, `serve` for a foreground agent or
`install` for socket activation. Each `--identity` selects a PIV slot or a
pair of slots on the same CanoKey. The device performs all private key
operations.

## Choose keys

Check `ckman piv info` for provisioned slots and `ssh -Q key` for client
support. Use matching versions of `ssh`, `ssh-add` and `ssh-keygen` and
confirm the server accepts the chosen signature algorithm.

| SSH signature | PIV keys | Compatibility |
| --- | --- | --- |
| `ssh-ed25519` | Ed25519 | Prefer firmware 3.1.x or 4.0.x for streaming |
| `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384` | P-256 or P-384 | Also available on older keys with PIV metadata |
| `ecdsa-sha2-nistp521` | P-521 | Firmware 3.1.x or 4.0.x |
| `rsa-sha2-256`, `rsa-sha2-512` | RSA 2048, 3072 or 4096 | Public lines start with `ssh-rsa`. SHA-1 signing is disabled. |
| `ssh-mldsa44-ed25519` | ML-DSA-44 + Ed25519 | Firmware 4.0.x, OpenSSH 10.6 or later |
| `ssh-mldsa87-p384` | ML-DSA-87 + P-384 | Firmware 4.0.x, OpenSSH 10.7 or later |

The agent requires readable public keys and known PIN and touch policies
in PIV metadata. Explicitly disabled algorithms are rejected. With an
unreadable legacy map, the agent can try the firmware default ID once for
RSA 3072/4096 on 2.0.0–2.0.1 and 3.0.0–3.0.3, and Ed25519 on
3.0.1–3.0.3. The reader must support extended APDUs for legacy RSA.
Firmware 3.0.2 accepts exactly 32 bytes for Ed25519, which prevents
ordinary SSH authentication. Use P-256 or P-384 on that release.

Ed25519 signs the full input. For longer messages the agent uses streaming
when the firmware supports it. This matters for the 1024-byte `ssh-add -T` challenge
and for authentication to servers with large host keys.

The examples use P-384 in 9a, ML-DSA-87 in 9c and a separate Ed25519
key in 82. Substitute your own slots. Use `ckman piv keys generate` to
provision **empty** slots if needed. The agent never provisions keys
or loads private key files.

## Run one command

```sh
ckman agent run --identity 9a+9c -- ssh-add -L > ~/.ssh/ckman.pub
ckman agent run --identity 9a+9c -- ssh-add -T ~/.ssh/ckman.pub
```

Use `--identity 82` instead of `--identity 9a+9c` for a single slot.
The first command exports the public line. The second requests a signature
and verifies it locally. Install the line in the remote account's
`authorized_keys`, then connect with the public identity file.

```sh
ckman agent run --identity 9a+9c -- ssh -o IdentitiesOnly=yes -o ForwardAgent=no -i ~/.ssh/ckman.pub user@host
```

`run` sets `SSH_AUTH_SOCK` only for the child and its descendants. When
the child exits, ckman removes the private temporary socket and returns
the child's exit status. No background service or shell setup is required.

## Start without a card

With the card present, save the public identities once. This example uses
CanoKey Air with ML-DSA-44 in 9a and Ed25519 in 82.

```sh
ckman --reader ACR1251 --medium nfc agent cache --identity 9a+82 -o ~/.ssh/air.json
ckman agent export --cache ~/.ssh/air.json --identity 9a+82 > ~/.ssh/air.pub
ckman agent run --cache ~/.ssh/air.json --wait 45 -- ssh-add -T ~/.ssh/air.pub
```

The first command creates a new owner-only file (0600). It records the
public keys, slots, PIN and touch policies, reader or device selection,
card link and available serial. It stores no PIN or private key. Keep the
file in a directory you control. Symlinks and group- or world-accessible
files are refused. Use a new file when switching readers. Use
`agent update --identity` to refresh rotated keys or changed policies.

Use either `--cache FILE` or one or more `--identity` arguments for
`run`, `serve` and `install`. Put device and link options on the command
that reads the card. A cached agent starts and lists keys without PC/SC.
After local approval it waits up to 30 seconds for a missing reader or
card. If a user or host certificate expires during the prompt or wait,
the request is cancelled. Set `--wait 0` to fail immediately. Disconnecting the client cancels
the wait. A mismatched key or policy fails before the PIN reaches the
device. Busy readers, interrupted exchanges and failed signatures are
never retried.

## Install an on-demand user service

Use a stable installation of ckman. The service records the absolute
executable path. On macOS run in your graphical login session. The
default macOS prompt uses a hidden-input dialog. On Linux use a systemd
user session with a graphical SSH askpass helper available to it.
Specify a trusted executable with `--askpass /absolute/path` or set
`SSH_ASKPASS` when installing. On Linux ckman also checks common
system helper locations.

```sh
ckman agent install --cache ~/.ssh/air.json
ckman agent status
SSH_AUTH_SOCK="$HOME/.ckman/agent/agent.sock" ssh-add -l
```

Alternatively install directly with the card present using
`ckman --reader ACR1251 --medium nfc agent install --identity 9a+82`.
Installation creates a separate public cache in `~/.ckman/agent`.
launchd or systemd owns the socket. The first client starts the worker.
After 300 seconds without clients the worker exits and the socket
remains available. Set `--idle-timeout SECONDS` to change this interval.
Zero disables idle exit and is the default for foreground `serve`.
The `--activated` option is for the service manager.

Installation leaves the current shell and SSH configuration unchanged.
For selected hosts, add a block like this to `~/.ssh/config` after
installing the public line on the server.

```sshconfig
Host air-host
    IdentityAgent ~/.ckman/agent/agent.sock
    IdentityFile ~/.ssh/air.pub
    IdentitiesOnly yes
    PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519
    ForwardAgent no
```

Run `ckman agent uninstall` to stop the service and remove its files and
managed cache. Standalone caches, public key files and card keys remain.

## Manage installed identities

`status` reports the socket, worker PID or idle state, configured
executable, arguments, prompt helper, cache and enrolled identities.
An idle worker with active socket activation is ready to use. For a
Homebrew installation ckman prefers the stable `opt` path when it points
to the running executable. After moving or upgrading ckman, run the new
binary's `agent update` to refresh the path and restart the service.
Unspecified wait, idle and helper settings are preserved.

```sh
ckman agent status
ckman agent list
ckman agent export --identity 9a+82 > ~/.ssh/air.pub
ckman agent add --identity 84
ckman agent update --wait 45 --idle-timeout 600
ckman agent remove --identity 84
```

These commands use the installed copy by default. Add `--cache FILE`
to work on a standalone enrollment. Restart an existing foreground worker
to pick up edits. Service settings only apply to the installed agent.
Updates to the installed copy restart socket activation and can interrupt
pending signatures. Existing SSH sessions stay connected.

`add` reads the enrolled card and checks all existing keys and policies.
`remove` forgets local entries and matching certificates, leaving the card
untouched. To remove the last entry use `uninstall` or delete the standalone
cache. After deliberately rotating a key or changing its policies, use
`ckman agent update --identity 9a+82` with the card present. Compare
the new fingerprint before updating the server. A key change removes
any certificate for the old public key. Other updates can run offline.

## OpenSSH user certificates

Export the plain public key, have your SSH CA sign it as a user key and
enroll the resulting OpenSSH certificate. Each identity can have one
certificate. Repeat `--certificate FILE` for different identities on
`cache`, `install`, `run`, `serve`, `add` or `update`.

```sh
ckman agent update --certificate ~/.ssh/air-cert.pub
ckman agent list
ckman agent export --identity 9a+82 --certificate
SSH_AUTH_SOCK="$HOME/.ckman/agent/agent.sock" ssh -o IdentitiesOnly=yes -i ~/.ssh/air-cert.pub user@host
```

The agent checks the user certificate type, CA signature, validity and
exact match to an enrolled key. The server decides which CAs and principals
it trusts. Classic OpenSSH certificates and the composite types
`ssh-mldsa44-ed25519-cert` and `ssh-mldsa87-p384-cert` are supported.
The agent offers each current certificate before its plain public key.
The plain key remains usable after the certificate expires. Enforce
certificate-only authentication on the server if required. For a separate
`CertificateFile` and plain `IdentityFile`, keep both algorithms enabled
on the client so it can select the matching agent key.

Certificates are copied at enrollment. Run `agent update --certificate FILE`
after renewal, or `agent update --clear-certificates` to forget all of
them. Old public caches still work. Caches containing certificates or
destination paths use version 2 so older agents reject them.

## Limit destinations and agent forwarding

OpenSSH can send a signed session binding to the agent. ckman verifies
the server host signature over the exchange hash and checks the login
request against that session, user, algorithm and key. A host fingerprint
alone does not establish a hostname. To pin names, start with trusted
entries in `~/.ssh/known_hosts` or select a file with `--known-hosts FILE`.
The following example allows a direct login to a jump host and a second
login from there to a specific account.

```sh
ckman agent update --destination alice@jump.example.org \
    --destination 'jump.example.org>deploy@build.example.org'
ckman agent list
```

- Each `--destination` specifies one complete path of at most 16 hosts.
  Only the final host takes an optional username. Omitting it permits any
  account. Quote paths containing `>`. For direct access to the build
  host, add a separate `--destination deploy@build.example.org`.
- The path list applies to **every identity in this enrollment**. Use
  separate caches and sockets for different policies. `agent update`
  with any destinations replaces the entire list. Specify every allowed
  path again after host key rotation or revocation. The agent snapshots
  fingerprints and does not monitor the source file.
- Exact names, IPs, `[host]:port`, hashed names and exact
  `@cert-authority` entries are supported. Use a dedicated file for
  configurations with wildcards or negations. Hosts sharing a key are
  indistinguishable by that key. For a host CA, ckman also checks the
  host certificate's time window and principal.
- Restricted signatures require a verified session. Local listing still
  works, but `ssh-add -T`, Git signing and unbound clients cannot use
  restricted identities. Test with a real SSH login. An invalid binding
  blocks signing for that connection. Forwarded authentication needs
  an explicitly allowed path and OpenSSH host-bound authentication.
  Prefer `ProxyJump` to forwarding when the local client can make both
  connections. With `ProxyJump`, enroll the two direct logins separately.
- Keep `ForwardAgent no` unless you need forwarding. Only cooperating
  clients report forwarding hops. An unbound request without destination
  restrictions can sign arbitrary data after local approval. Use
  `agent update --clear-destinations` only to deliberately restore this
  behavior. The socket rejects key-management operations including
  `ssh-add -h`. Configure paths using ckman.

## Share a foreground agent

Repeat `--identity` to advertise keys in order. Slots within a pair can
appear in either order. The agent never offers either component separately.
Identities cannot share slots or public keys. With multiple cards, select
one with `--device SERIAL` or `--reader NAME` when creating the cache.

```sh
mkdir -m 700 ~/.ssh/ckman
ckman agent cache --identity 9a+9c --identity 82 -o ~/.ssh/ckman/keys.json
ckman agent serve --cache ~/.ssh/ckman/keys.json --socket ~/.ssh/ckman/agent.sock
```

Set `SSH_AUTH_SOCK` or `IdentityAgent` to the printed socket path.
Use `agent export --cache FILE --identity SLOT` to save one public line
per host and select it with `IdentityFile` and `IdentitiesOnly yes`.
Stop the foreground agent with Ctrl+C. It refuses to replace existing
files or sockets. Verify the old process has exited before removing a
stale socket.

## Authorization and device behavior

- Approve only requests you initiated. For a pinned login, check the
  displayed account, destination and any jump hosts. If the agent cannot
  verify a server name, check the host fingerprint against a trusted copy.
  An unbound request appears as a signature request with no verified
  destination.
- Use `--medium nfc` for a contactless reader. Some readers report a generic
  ATR for CanoKey Air, so automatic discovery skips the card. Specify both
  options, e.g. `ckman --reader ACR1251 --medium nfc agent run --identity 9a+82 -- ssh-add -l`.
  A PIV touch policy on firmware 4.0.x requires a live NFC tap within
  15 seconds of power-on. Keep the card on the reader until both
  signatures of a composite request finish.
- Authorize each request at the agent's terminal by entering the PIV PIN, or
  typing `yes` for a PIN-free identity. The prompt times out after 90 seconds.
  PINs are held only for the current request. Each PIN-always slot
  gets a fresh VERIFY. Two touches may be required. PIN failures and partial
  signatures are never retried automatically.
- With no controlling terminal, macOS uses a native secure PIN field or an
  Allow button for a PIN-free key. If the card is absent, a second
  dialog asks you to tap or connect the key and lets you cancel the wait.
  To use a trusted prompt program set `SSH_ASKPASS` to its path.
  Set `SSH_ASKPASS_REQUIRE=force` to always use it, or `never` to
  disable it. The helper receives the prompt as one argument and returns the
  answer on stdout. A nonzero exit cancels the request. Full APDU logging
  (`CKMAN_LOG_TRAFFIC=1`) is refused.
- Key listing uses the enrolled or startup snapshot, even while the
  device is unplugged. Each signature reconnects and checks the device
  serial when available, the public key and slot policies before sending
  the PIN. The agent releases the card between requests and rejects
  concurrent signing requests.

## References

- [OpenSSH 10.7 release notes](https://www.openssh.com/txt/release-10.7)
- [SSH Agent Protocol (RFC 9987)](https://www.rfc-editor.org/rfc/rfc9987.html)
- [OpenSSH portable 10.7p2 source](https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-10.7p2.tar.gz)
  (`ssh-mldsa-ecdsa.c`, `ssh-mldsa-eddsa.c`, `sshbuf-getput-crypto.c`,
  `sshconnect2.c` and `PROTOCOL.agent`)
