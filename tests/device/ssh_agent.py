"""Exercise an enrolled ckman agent against a private OpenSSH 10.7 build.

The server runs in inetd mode over pipes, with a temporary host key and
authorized_keys. No TCP listener, account configuration or card writes.
"""
import argparse
import base64
import os
from pathlib import Path
import pwd
import shlex
import subprocess
import tempfile


def generate_key(tools, path, kind='ed25519'):
    subprocess.run([tools / 'ssh-keygen', '-q', '-N', '', '-t', kind, '-f', path],
                   check=True, timeout=15)
    return path


def client(tools, name, key, known, identity, algorithm, *, ca=None, host_cert=None, inner=None):
    """Connect through a private inetd server. Only the jump server can forward the agent."""
    config = key.with_suffix('.conf')
    command = shlex.join(map(str, inner)) if inner else 'echo ckman-login-ok'
    trust = (f'AuthorizedKeysFile none\nTrustedUserCAKeys "{ca}.pub"' if ca
             else f'AuthorizedKeysFile "{identity}"')
    certificate = f'HostCertificate "{host_cert}"' if host_cert else ''
    config.write_text(f'''HostKey "{key}"
{certificate}
SshdSessionPath "{tools}/sshd-session"
SshdAuthPath "{tools}/sshd-auth"
{trust}
PubkeyAcceptedAlgorithms {algorithm}
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
StrictModes no
DisableForwarding {"no" if inner else "yes"}
AllowAgentForwarding {"yes" if inner else "no"}
AllowTcpForwarding no
PermitUserRC no
PermitTTY no
ForceCommand {command}
''')
    proxy = shlex.join([str(tools / 'sshd'), '-i', '-e', '-f', str(config)])
    cmd = [tools / 'ssh', '-F', '/dev/null', '-T', '-A' if inner else '-a',
           '-o', 'ProxyCommand=' + proxy, '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes',
           '-o', 'PreferredAuthentications=publickey', '-o', 'PubkeyAcceptedAlgorithms=' + algorithm,
           '-o', 'StrictHostKeyChecking=yes', '-o', 'GlobalKnownHostsFile=/dev/null',
           '-o', f'UserKnownHostsFile={known}', '-i', identity]
    if algorithm.startswith('ssh-mldsa') and ca:
        cmd.extend(['-o', 'HostKeyAlgorithms=+' + algorithm.removesuffix('-cert')])
    return [*cmd, '-l', pwd.getpwuid(os.getuid()).pw_name, name, 'true']


def login(binary, openssh, cache, algorithm, *, env=None, challenge=False):
    tools = openssh.resolve()
    agent = [binary, 'agent', 'run', '--cache', cache, '--']
    with tempfile.TemporaryDirectory(prefix='ckman-ssh-', dir='/tmp') as tmp:
        work = Path(tmp)
        host = generate_key(tools, work / 'host')
        public = work / 'identity.pub'
        known = work / 'known_hosts'
        known.write_text('ckman-test ' + host.with_suffix('.pub').read_text())
        lines = subprocess.check_output([*agent, tools / 'ssh-add', '-L'], text=True,
                                        env=env, timeout=15).splitlines()
        selected = [line for line in lines if line.split()[0] == algorithm]
        if len(selected) != 1:
            raise ValueError(f'expected exactly one enrolled {algorithm} identity')
        public.write_text(selected[0] + '\n')
        if challenge:
            subprocess.run([*agent, tools / 'ssh-add', '-T', public], env=env,
                           check=True, timeout=140)

        cmd = client(tools, 'ckman-test', host, known, public, algorithm)
        result = subprocess.check_output([*agent, *cmd], text=True, env=env, timeout=150)
        if result.strip() != 'ckman-login-ok':
            raise RuntimeError('sshd did not execute the isolated forced command')
        print(f'PASS OpenSSH login with {algorithm}', flush=True)


def certificate_login(binary, openssh, cache, identity, algorithm, env, *, forwarding=False):
    """Run only with disposable enrollments and the virtual-card prompt helper."""
    tools = openssh.resolve()
    user = pwd.getpwuid(os.getuid()).pw_name
    agent = [binary, 'agent']
    with tempfile.TemporaryDirectory(prefix='ckman-cert-', dir='/tmp') as tmp:
        work = Path(tmp)
        cache_copy = work / 'cache'
        cache_copy.write_bytes(cache.read_bytes())
        cache_copy.chmod(0o600)
        prompt = work / 'prompts'
        helper = work / 'helper'
        helper.write_text('#!/bin/sh\nprintf "%s\\n" "$1" >> ' + shlex.quote(str(prompt))
                          + '\nexec ' + shlex.quote(env['SSH_ASKPASS']) + ' "$@"\n')
        helper.chmod(0o700)
        env = dict(env, SSH_ASKPASS=str(helper))

        def manage(command, *args, check=True):
            return subprocess.run([*agent, command, '--cache', cache_copy, *args], env=env,
                                  text=True, capture_output=True, check=check, timeout=60 if command == 'run' else 15)

        # Exercise verification of composite host signatures independently
        # from signatures made by the card. Also check an ordinary host CA.
        composite = algorithm.startswith('ssh-mldsa')
        ca = generate_key(tools, work / 'ca', 'ecdsa' if composite else 'ed25519')
        host = generate_key(tools, work / 'host', algorithm[4:-5] if composite else 'ed25519')
        jump = generate_key(tools, work / 'jump')
        known = work / 'known_hosts'
        jump_line = 'jump ' + jump.with_suffix('.pub').read_text()
        host_cert = None
        if not composite:
            subprocess.run([tools / 'ssh-keygen', '-q', '-s', ca, '-h', '-I', 'host', '-n', 'ckman-test',
                            '-V', '-1m:+1h', host.with_suffix('.pub')], check=True, timeout=15)
            host_cert = work / 'host-cert.pub'
            known.write_text('@cert-authority ckman-test ' + ca.with_suffix('.pub').read_text() + jump_line)
        else:
            known.write_text('ckman-test ' + host.with_suffix('.pub').read_text() + jump_line)
            subprocess.run([tools / 'ssh-keygen', '-q', '-H', '-f', known], check=True, timeout=15,
                           capture_output=True)
        public = work / 'identity.pub'
        public.write_text(manage('export', '--identity', identity).stdout)
        cert = work / 'identity-cert.pub'
        subprocess.run([tools / 'ssh-keygen', '-q', '-s', ca, '-I', 'ckman', '-n', user,
                        '-V', '-1m:+1h', public], check=True, timeout=15)
        policy = ['--known-hosts', known, '--destination', f'{user}@ckman-test']
        manage('update', '--certificate', cert, *policy)
        exported = manage('export', '--identity', identity, '--certificate').stdout
        fields = cert.read_text().split()
        assert exported.split()[:2] == [algorithm, fields[1]]
        original = cache_copy.read_bytes()
        damaged = bytearray(base64.b64decode(fields[1]))
        damaged[-1] ^= 1
        invalid = work / 'invalid.pub'
        invalid.write_text(fields[0] + ' ' + base64.b64encode(damaged).decode() + '\n')
        assert manage('update', '--certificate', invalid, check=False).returncode != 0
        assert cache_copy.read_bytes() == original

        if forwarding:
            # Import must reject an otherwise valid certificate for another
            # subject as well as an expired certificate for our own key.
            wrong = generate_key(tools, work / 'other').with_suffix('.pub')
            expired = work / 'expired.pub'
            expired.write_text(public.read_text())
            for subject, validity, error in [(wrong, '-1m:+1h', 'must match'),
                                             (expired, '-2h:-1h', 'expired')]:
                subprocess.run([tools / 'ssh-keygen', '-q', '-s', ca, '-I', 'invalid', '-n', user,
                                '-V', validity, subject], check=True, timeout=15)
                rejected = manage('update', '--certificate', work / (subject.stem + '-cert.pub'), check=False)
                assert rejected.returncode != 0 and error in rejected.stderr, rejected.stderr
                assert cache_copy.read_bytes() == original
            subprocess.run([tools / 'ssh-keygen', '-q', '-s', ca, '-I', 'renewed', '-n', user,
                            '-V', '-1m:+2h', public], check=True, timeout=15)
            manage('update', '--certificate', cert)
            renewed = manage('export', '--identity', identity, '--certificate').stdout
            assert renewed != exported and renewed.split()[:2] == cert.read_text().split()[:2]

        def attempt(command, expected, *, success=False):
            prompt.write_text('')
            result = manage('run', '--', *command, check=False)
            prompts = prompt.read_text().splitlines()
            if len(prompts) != len(expected):
                raise RuntimeError(f'unexpected approval requests {prompts}: {result.stderr}')
            for (host, via), line in zip(expected, prompts):
                assert f'{user}@{host}' in line and 'PIV PIN' in line, line
                assert ('Via ' + via in line if via else 'Via ' not in line), line
                assert 'SHA256:' not in line and 'ML-DSA' not in line, line
            if success:
                if result.returncode or result.stdout.strip() != 'ckman-login-ok':
                    raise RuntimeError(result.stderr)
            elif result.returncode == 0:
                raise RuntimeError('forbidden login succeeded')

        direct = client(tools, 'ckman-test', host, known, cert, algorithm, ca=ca, host_cert=host_cert)
        attempt(direct, [('ckman-test', None)], success=True)
        explicit = direct.copy()
        explicit[explicit.index(cert)] = public
        # OpenSSH filters the matching plain agent identity using this list.
        explicit[explicit.index('PubkeyAcceptedAlgorithms=' + algorithm)] += ',' + public.read_text().split()[0]
        explicit[1:1] = ['-o', f'CertificateFile={cert}']
        attempt(explicit, [('ckman-test', None)], success=True)
        attempt([tools / 'ssh-add', '-T', public], [])
        manage('update', '--known-hosts', known, '--destination', 'wrong-user@ckman-test')
        attempt(direct, [])
        manage('update', '--known-hosts', known, '--destination', f'{user}@jump')
        attempt(direct, [])
        if forwarding:
            forwarded = client(tools, 'jump', jump, known, cert, algorithm, ca=ca, inner=direct)
            attempt(forwarded, [('jump', None)])
            manage('update', '--known-hosts', known, '--destination', f'{user}@jump',
                   '--destination', f'jump>{user}@ckman-test')
            attempt(forwarded, [('jump', None), ('ckman-test', 'jump')], success=True)
        print(f'PASS certificate login and destination checks with {algorithm}', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--openssh', type=Path, required=True, help='OpenSSH 10.7 build directory')
    parser.add_argument('--cache', type=Path, required=True)
    parser.add_argument('--algorithm', choices=['ssh-mldsa44-ed25519', 'ssh-mldsa87-p384',
                                                  'ssh-ed25519', 'ecdsa-sha2-nistp384'], required=True)
    parser.add_argument('--challenge', action='store_true', help='also perform ssh-add -T')
    args = parser.parse_args()
    login(os.environ.get('CKMAN_BIN', 'target/debug/ckman'), args.openssh, args.cache,
          args.algorithm, challenge=args.challenge)
