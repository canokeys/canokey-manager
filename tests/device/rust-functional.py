#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Destructive ckman 4.0.0 functional regression over a dedicated virtual PC/SC reader.

NFC/NDEF, HID/keyboard output, WebUSB and fault recovery are outside this suite.
Test keys are temporary. A failure retains state and an explicit failed report.
"""
import argparse
import base64
import csv
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import io
import json
import os
import shutil
from pathlib import Path
import subprocess
import tempfile
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, mldsa, mlkem, padding, rsa, utils, x25519, x448
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID
import pexpect
from smartcard.System import readers

DEFAULT_ADMIN_PIN = '123456'
DEFAULT_PGP_ADMIN_PIN = '12345678'
DEFAULT_MANAGEMENT_KEY = '010203040506070801020304050607080102030405060708'
APDU_CHUNK_BYTES = 128
SW_OK = 0x9000


def tlv(tag, value):
    size = len(value)
    length = bytes([size]) if size < 0x80 else bytes([0x81, size]) if size < 0x100 else b'\x82' + size.to_bytes(2, 'big')
    return tag.to_bytes((tag.bit_length() + 7) // 8, 'big') + length + value


class Card:
    def __init__(self, reader):
        matches = [item for item in readers() if str(item) == reader]
        assert len(matches) == 1, 'select exactly the named virtual reader'
        self.connection = matches[0].createConnection()

    def __enter__(self):
        self.connection.connect()
        return self

    def __exit__(self, *args):
        self.connection.disconnect()

    def command(self, ins, p1=0, p2=0, data=b'', cla=0, expected=SW_OK):
        chunks = [data[i:i + APDU_CHUNK_BYTES] for i in range(0, len(data), APDU_CHUNK_BYTES)] or [b'']
        for index, chunk in enumerate(chunks):
            chain = index != len(chunks) - 1
            apdu = bytes([cla | (0x10 if chain else 0), ins, p1, p2])
            apdu += bytes([len(chunk)]) + chunk if chunk else b''
            response, sw1, sw2 = self.connection.transmit(list(apdu))
            status = sw1 << 8 | sw2
            if chain:
                assert status == SW_OK, hex(status)
        result = bytes(response)
        while status >> 8 == 0x61:
            response, sw1, sw2 = self.connection.transmit([0, 0xC0, 0, 0, 0])
            result += bytes(response)
            status = sw1 << 8 | sw2
        assert status == expected, f'INS {ins:#04x}: {status:#06x}, expected {expected:#06x}'
        return result

    def select(self, aid):
        return self.command(0xA4, 4, data=bytes.fromhex(aid))


class Suite:
    def __init__(self, binary, reader, work):
        self.binary, self.reader, self.work = str(binary), reader, work
        self.cases = []
        # USB/IP currently pins a pre-release build (6ed34c2) with PIV 6.0.0.
        # It shares the 4.0.0 Admin version with the PIV 6.1.0 release.
        self.early_build = os.environ.get('CANOKEY_CORE_SHA') == '6ed34c231ae79f75d906dc1e859ef42a78ab06f5'

    def run(self, label, *args, failure=None, input=None):
        result = subprocess.run([self.binary, '--reader', self.reader, '--medium', 'usb', *map(str, args)],
                                input=input, capture_output=True, timeout=120)
        output = result.stdout.decode(errors='replace')
        error = result.stderr.decode(errors='replace')
        if failure is None:
            assert result.returncode == 0, f'{label}: {error}'
        else:
            assert result.returncode != 0 and failure.lower() in (output + error).lower(), f'{label}: expected {failure!r}, got {output + error}'
        self.cases.append(label)
        print(f'PASS {label}', flush=True)
        return output

    def prompt(self, label, args, answers):
        child = pexpect.spawn(self.binary, ['--reader', self.reader, '--medium', 'usb', *map(str, args)],
                              encoding='utf-8', timeout=60, echo=False)
        try:
            for prompt, answer in answers:
                child.expect_exact(prompt)
                child.sendline(answer)
            child.expect(pexpect.EOF)
            output = child.before
            child.close()
            for _, answer in answers:
                assert answer not in output, f'{label}: secret appeared in output'
            assert child.exitstatus == 0, f'{label}: {output}'
        finally:
            if child.isalive():
                child.terminate(force=True)
        self.cases.append(label)
        print(f'PASS {label}', flush=True)
        return output

    def reset(self, applet):
        self.run(f'{applet} reset', applet, 'reset', '--force', '--admin-pin', DEFAULT_ADMIN_PIN)

    def restart(self):
        if os.environ.get('CANOKEY_TEST_PRIVATE_IFD') == '1':
            with Card(self.reader) as card:
                card.command(0xEE, data=bytes.fromhex('1256abf0'))
        else:
            result = subprocess.run([os.environ['CANOKEY_DEVICE_RESTART']], timeout=120,
                                    capture_output=True, text=True)
            assert result.returncode == 0, f'virtual restart: {result.stdout}{result.stderr}'

    def oath(self):
        self.reset('oath')
        secret = b'12345678901234567890'
        encoded = base64.b32encode(secret).decode()
        for algorithm in ['sha1', 'sha256', 'sha512']:
            name = f'oracle-{algorithm}'
            self.run(f'OATH {algorithm} add', 'oath', 'accounts', 'add', name, encoded,
                     '--algorithm', algorithm, '--digits', '8')
            before = int(time.time()) // 30
            code = self.run(f'OATH {algorithm} independent code', 'oath', 'accounts', 'code', name, '--single').strip()
            after = int(time.time()) // 30
            expected = {self.otp(secret, counter, algorithm, 8) for counter in range(before, after + 1)}
            assert code in expected, (name, code, expected)
        # PUT's tag/value property 0x78/0x01 enables increasing challenges.
        # CALCULATE ALL used to persist a 30-second step into the 60-second
        # account before retrying it at its own (now smaller) time step.
        increasing = [('60/oracle-increasing', 60), ('120/unmatched-increasing', 120)]
        with Card(self.reader) as card:
            card.select('A0000005272101')
            for name, _ in increasing:
                card.command(1, data=tlv(0x71, name.encode()) + tlv(0x73, b'\x21\x06' + secret) + b'\x78\x01')
        before = int(time.time())
        output = self.run('OATH filtered mixed-period calculation', 'oath', 'accounts', 'code', 'oracle')
        after = int(time.time())
        rows = dict(line.split(None, 1) for line in output.strip().splitlines())
        assert '120/unmatched-increasing' not in rows
        assert rows['60/oracle-increasing'].strip() in {
            self.otp(secret, step, 'sha1', 6) for step in range(before // 60, after // 60 + 1)
        }
        # Challenge 1 remains usable only if filtering left this record alone.
        # Avoid repeating a wall-clock step on increasing credentials.
        with Card(self.reader) as card:
            card.select('A0000005272101')
            request = tlv(0x71, b'120/unmatched-increasing') + tlv(0x74, (1).to_bytes(8, 'big'))
            card.command(0xA2, p2=1, data=request)
            if not self.early_build:
                card.command(0xA2, p2=1, data=request, expected=0x6982)
        self.run('OATH 60s increasing cleanup', 'oath', 'accounts', 'delete', increasing[0][0], '--force')
        before = int(time.time()) // 120
        output = self.run('OATH all mixed-period calculation', 'oath', 'accounts', 'code')
        after = int(time.time()) // 120
        rows = dict(line.split(None, 1) for line in output.strip().splitlines())
        assert rows[increasing[1][0]].strip() in {
            self.otp(secret, step, 'sha1', 6) for step in range(before, after + 1)
        }
        self.run('OATH 120s increasing cleanup', 'oath', 'accounts', 'delete', increasing[1][0], '--force')
        self.run('OATH URI import', 'oath', 'accounts', 'uri',
                 f'otpauth://hotp/CI:counter?secret={encoded}&issuer=CI&counter=1&digits=6')
        assert 'CI:counter' in self.run('OATH account list', 'oath', 'accounts', 'list', '--oath-type', '--period')
        self.run('OATH force alone cannot replace HOTP', 'oath', 'accounts', 'uri',
                 f'otpauth://hotp/CI:counter?secret={encoded}&issuer=CI&counter=10&digits=6',
                 '--force', failure='--overwrite')
        for counter in range(1, 4):
            code = self.run(f'OATH HOTP counter {counter}', 'oath', 'accounts', 'code', 'CI:counter', '--single').strip()
            # The URI counter is the next RFC 4226 moving factor, not the
            # device's internal stored counter before its pre-increment.
            assert code == self.otp(secret, counter, 'sha1', 6), repr(code)
        if not self.early_build:
            self.run('OATH confirmed HOTP replacement', 'oath', 'accounts', 'uri',
                     f'otpauth://hotp/CI:counter?secret={encoded}&issuer=CI&counter=10&digits=6',
                     '--overwrite', input=b'yes\n')
            code = self.run('OATH replaced HOTP counter', 'oath', 'accounts', 'code', 'CI:counter', '--single')
            assert code.strip() == self.otp(secret, 10, 'sha1', 6)
        self.run('OATH rename', 'oath', 'accounts', 'rename', 'CI:counter', 'CI:renamed', '--force')
        assert 'CI:renamed' in self.run('OATH rename readback', 'oath', 'accounts', 'list')
        self.run('OATH short default', 'oath', 'accounts', 'set-default', 'CI:renamed', '--slot', 'short')
        self.run('OATH long default', 'oath', 'accounts', 'set-default', 'CI:renamed', '--slot', 'long', '--enter')
        self.run('OATH touch-protected add', 'oath', 'accounts', 'add', 'touch-oracle', encoded, '--touch')
        step = int(time.time()) // 30
        actual = self.run('OATH touch-protected calculation', 'oath', 'accounts', 'code', 'touch-oracle', '--single').strip()
        assert actual in {self.otp(secret, count, 'sha1', 6) for count in range(step, int(time.time()) // 30 + 1)}
        self.run('OATH password set', 'oath', 'access', 'change', '--new-password', 'first-test-password')
        self.run('OATH wrong password', 'oath', 'accounts', 'list', '--password', 'wrong-test-password', failure='password')
        self.run('OATH password change', 'oath', 'access', 'change', '--password', 'first-test-password', '--new-password', 'second-test-password')
        self.run('OATH old password revoked', 'oath', 'accounts', 'list', '--password', 'first-test-password', failure='password')
        self.run('OATH password clear', 'oath', 'access', 'change', '--password', 'second-test-password', '--clear')
        self.run('OATH delete', 'oath', 'accounts', 'delete', 'CI:renamed', '--force')
        assert 'CI:renamed' not in self.run('OATH delete readback', 'oath', 'accounts', 'list')
        self.reset('oath')

    @staticmethod
    def otp(secret, counter, algorithm, digits):
        digest = hmac.digest(secret, counter.to_bytes(8, 'big'), algorithm)
        offset = digest[-1] & 0x0F
        number = int.from_bytes(digest[offset:offset + 4], 'big') & 0x7FFFFFFF
        return str(number % (10 ** digits)).zfill(digits)

    def piv(self):
        self.reset('piv')
        management = ['--management-key', DEFAULT_MANAGEMENT_KEY]
        pin = ['--pin', DEFAULT_ADMIN_PIN]
        public_file = self.work / 'piv-public.pem'
        self.run('PIV key generate', 'piv', 'keys', 'generate', '9a', public_file, '-a', 'ecc-p256', *management)
        public = serialization.load_pem_public_key(public_file.read_bytes())
        self.run('PIV certificate generate', 'piv', 'certificates', 'generate', '9a',
                 '--subject', 'CN=Rust ckman test', *management, *pin)
        cert_file = self.work / 'piv-cert.pem'
        self.run('PIV certificate export', 'piv', 'certificates', 'export', '9a', cert_file)
        cert = x509.load_pem_x509_certificate(cert_file.read_bytes())
        public.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
        info = self.run('PIV certificate serial in decimal', 'piv', 'info')
        assert str(cert.serial_number) in [line.split(':', 1)[1].strip() for line in info.splitlines()
                                          if line.strip().startswith('Serial:')]
        exported = self.work / 'piv-export.pem'
        self.run('PIV public export verified', 'piv', 'keys', 'export', '9a', exported, '--verify', *pin)
        assert serialization.load_pem_public_key(exported.read_bytes()).public_numbers() == public.public_numbers()
        csr_file = self.work / 'piv.csr'
        self.run('PIV CSR request', 'piv', 'certificates', 'request', '9a', public_file, csr_file,
                 '--subject', 'CN=Rust ckman CSR', *pin)
        csr = x509.load_pem_x509_csr(csr_file.read_bytes())
        assert csr.is_signature_valid and csr.public_key().public_numbers() == public.public_numbers()
        self.run('PIV Unicode container name', 'piv', 'objects', 'name', '9a', 'Test \u4e2d\u6587', *management)
        assert 'Test \u4e2d\u6587' in self.run('PIV container name readback', 'piv', 'objects', 'name', '9a')
        self.run('PIV key move', 'piv', 'keys', 'move', '9a', '95', *management)
        self.run('PIV moved source absent', 'piv', 'keys', 'info', '9a', failure='no private key in PIV slot 9a')
        self.run('PIV certificate retained after move', 'piv', 'certificates', 'export', '9a', cert_file)
        self.run('PIV certificate delete declined', 'piv', 'certificates', 'delete', '9a',
                 *management, input=b'no\n', failure='Cancelled')
        self.run('PIV declined deletion retained certificate', 'piv', 'certificates', 'export', '9a', cert_file)
        assert x509.load_pem_x509_certificate(cert_file.read_bytes()).fingerprint(hashes.SHA256()) == cert.fingerprint(hashes.SHA256())
        self.run('PIV certificate delete', 'piv', 'certificates', 'delete', '9a', *management, input=b'yes\n')
        self.run('PIV deleted certificate absent', 'piv', 'certificates', 'export', '9a', cert_file, failure='not found')
        self.run('PIV moved key retained', 'piv', 'keys', 'info', '95')
        self.run('PIV moved key delete', 'piv', 'keys', 'delete', '95', *management)
        self.run('PIV deleted key absent', 'piv', 'keys', 'info', '95', failure='no private key in PIV slot 95')
        for algorithm, key in [('rsa2048', rsa.generate_private_key(public_exponent=65537, key_size=2048)),
                               ('ecc-p384', ec.generate_private_key(ec.SECP384R1())),
                               ('ed25519', ed25519.Ed25519PrivateKey.generate())]:
            private_file = self.work / f'{algorithm}.pem'
            private_file.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                      serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            self.run(f'PIV {algorithm} import', 'piv', 'keys', 'import', '9c', private_file, *management, input=b'yes\n')
            message = b'ckman PIV independent signature'
            message_file, signature_file = self.work / 'message', self.work / 'signature'
            message_file.write_bytes(message)
            self.run(f'PIV {algorithm} sign', 'piv', 'sign', '9c', message_file, signature_file, *pin)
            signature = signature_file.read_bytes()
            if algorithm.startswith('rsa'):
                key.public_key().verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
            elif algorithm.startswith('ecc'):
                key.public_key().verify(signature, message, ec.ECDSA(hashes.SHA256()))
            else:
                key.public_key().verify(signature, message)
        self.piv_4_algorithms(management, pin)
        format_key = ec.generate_private_key(ec.SECP256R1())
        rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        formats = [
            ('SEC1', format_key, format_key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()), []),
            ('PKCS1', rsa_key, rsa_key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()), []),
            ('encrypted PKCS8', format_key, format_key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(b'file-password')),
                ['--password', 'file-password']),
            ('PKCS12', format_key, pkcs12.serialize_key_and_certificates(b'test', format_key, None, None,
                serialization.BestAvailableEncryption(b'file-password')), ['--password', 'file-password']),
        ]
        for name, key, data, password in formats:
            source = self.work / 'format-key'
            source.write_bytes(data)
            self.run(f'PIV {name} import', 'piv', 'keys', 'import', '9c', source, *password, *management, input=b'yes\n')
            self.run(f'PIV {name} public export', 'piv', 'keys', 'export', '9c', exported)
            actual = serialization.load_pem_public_key(exported.read_bytes())
            assert actual.public_numbers() == key.public_key().public_numbers()
        self.run('PIV random', 'piv', 'random', '32', self.work / 'random')
        assert len((self.work / 'random').read_bytes()) == 32
        # Small binary stdout writes must report a closed receiving pipe,
        # including errors deferred until the stdout buffer is flushed.
        read_fd, write_fd = os.pipe()
        os.close(read_fd)
        try:
            result = subprocess.run(
                [self.binary, '--reader', self.reader, '--medium', 'usb', 'piv', 'random', '1', '-'],
                stdout=write_fd, stderr=subprocess.PIPE, timeout=30)
        finally:
            os.close(write_fd)
        assert result.returncode != 0, result.stderr
        assert b'ERROR:' in result.stderr and b'written to' not in result.stderr
        self.cases.append('PIV binary stdout closed pipe')
        print('PASS PIV binary stdout closed pipe', flush=True)
        # Provision a throwaway attestation signer using the firmware F9 slot.
        signer = ec.generate_private_key(ec.SECP256R1() if self.early_build else ec.SECP384R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Test PIV issuer')])
        # An INTEGER above 128 bits with DER sign padding.
        issuer_serial = (1 << 151) + 0xab
        root_key = ec.generate_private_key(ec.SECP256R1())
        root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Test PIV root')])
        root = (x509.CertificateBuilder().subject_name(root_name).issuer_name(root_name)
                .public_key(root_key.public_key()).serial_number(1)
                .not_valid_before(datetime.now(timezone.utc) - timedelta(days=1))
                .not_valid_after(datetime.now(timezone.utc) + timedelta(days=1))
                .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
                .sign(root_key, hashes.SHA256()))
        root_file = self.work / 'piv-root.pem'
        root_file.write_bytes(root.public_bytes(serialization.Encoding.PEM))
        issuer = (x509.CertificateBuilder().subject_name(name).issuer_name(root_name)
                  .public_key(signer.public_key()).serial_number(issuer_serial)
                  .not_valid_before(datetime.now(timezone.utc) - timedelta(days=1))
                  .not_valid_after(datetime.now(timezone.utc) + timedelta(days=1))
                  .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                  .sign(root_key, hashes.SHA256()))
        if self.early_build:
            # Only the pinned prototype accepts a 32-byte F9 scalar on 4.0.
            with Card(self.reader) as card:
                card.select('a000000308000010000100')
                metadata = card.command(0xF7, p2=0x9B)
                assert metadata[:2] == b'\x01\x01'
                algorithm = metadata[2]
                challenge = card.command(0x87, algorithm, 0x9B, tlv(0x7C, tlv(0x81, b'')))
                block = algorithms.AES(bytes.fromhex(DEFAULT_MANAGEMENT_KEY)) if algorithm == 0x0A else TripleDES(bytes.fromhex(DEFAULT_MANAGEMENT_KEY))
                assert len(challenge[4:]) == block.block_size // 8
                cipher = Cipher(block, modes.ECB()).encryptor()
                card.command(0x87, algorithm, 0x9B, tlv(0x7C, tlv(0x82, cipher.update(challenge[4:]) + cipher.finalize())))
                card.command(0xFE, 0x11, 0xF9, tlv(0x06, signer.private_numbers().private_value.to_bytes(32, 'big')))
                container = tlv(0x70, issuer.public_bytes(serialization.Encoding.DER)) + tlv(0x71, b'\0') + tlv(0xFE, b'')
                card.command(0xDB, 0x3F, 0xFF, tlv(0x5C, bytes.fromhex('5fff01')) + tlv(0x53, container))
        else:
            signer_file = self.work / 'f9.pem'
            signer_file.write_bytes(signer.private_bytes(serialization.Encoding.PEM,
                                    serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            self.run('PIV F9 import P-384', 'piv', 'keys', 'import', 'f9', signer_file, *management, input=b'yes\n')
            cert_file.write_bytes(issuer.public_bytes(serialization.Encoding.PEM))
            self.run('PIV F9 certificate import', 'piv', 'certificates', 'import', 'f9', cert_file, *management,
                     input=b'yes\n')
        info = self.run('PIV attestation certificate serial in decimal', 'piv', 'info')
        f9_info = info.split('Slot   f9 (Attestation):', 1)[1]
        assert [line.split(':', 1)[1].strip() for line in f9_info.splitlines()
                if line.strip().startswith('Serial:')] == [str(issuer_serial)]
        self.run('PIV attested key generate', 'piv', 'keys', 'generate', '9e', public_file, '-a', 'ecc-p256', *management)
        self.run('PIV attestation export', 'piv', 'keys', 'attest', '9e', cert_file)
        attested = x509.load_pem_x509_certificate(cert_file.read_bytes())
        signer.public_key().verify(attested.signature, attested.tbs_certificate_bytes, ec.ECDSA(attested.signature_hash_algorithm))
        assert attested.public_key().public_numbers() == serialization.load_pem_public_key(public_file.read_bytes()).public_numbers()
        self.run('PIV verify fresh attestation', 'piv', 'keys', 'verify-attest', '9e', '--ca', root_file)
        # Legacy policy claims a stored key, with no PUK-blocked claim. Keep
        # the live PUK available to verify validation precedes protection.
        with Card(self.reader) as card:
            card.select('a000000308000010000100')
            algorithm = card.command(0xF7, p2=0x9B)[2]
            challenge = card.command(0x87, algorithm, 0x9B, tlv(0x7C, tlv(0x81, b'')))
            block = algorithms.AES(bytes.fromhex(DEFAULT_MANAGEMENT_KEY)) if algorithm == 0x0A else TripleDES(bytes.fromhex(DEFAULT_MANAGEMENT_KEY))
            cipher = Cipher(block, modes.ECB()).encryptor()
            card.command(0x87, algorithm, 0x9B, tlv(0x7C, tlv(0x82, cipher.update(challenge[4:]) + cipher.finalize())))
            card.command(0x20, p2=0x80, data=DEFAULT_ADMIN_PIN.encode().ljust(8, b'\xff'))
            card.command(0xDB, 0x3F, 0xFF, tlv(0x5C, bytes.fromhex('5fc109')) +
                         tlv(0x53, tlv(0x88, tlv(0x89, bytes.fromhex(DEFAULT_MANAGEMENT_KEY)))))
            card.command(0xDB, 0x3F, 0xFF, tlv(0x5C, bytes.fromhex('5fff00')) +
                         tlv(0x53, tlv(0x80, tlv(0x81, b'\x02'))))
        self.run('PIV invalid key leaves PUK available', 'piv', 'access', 'change-management-key',
                 '--new-management-key', '11', '--protect', '--force', *pin, failure='management key must be 24 bytes')
        with Card(self.reader) as card:
            card.select('a000000308000010000100')
            assert card.command(0xF7, p2=0x81)[-1] == 3
        self.run('PIV legacy stored management key protection', 'piv', 'access', 'change-management-key',
                 '--new-management-key', '11' * 24, '--protect', '--force', *pin)
        self.prompt('PIV protected management key used',
                    ['piv', 'keys', 'generate', '9d', public_file, '-a', 'ecc-p256'],
                    [('Enter PIN (to unlock the stored management key): ', DEFAULT_ADMIN_PIN)])
        self.reset('piv')
        if not self.early_build:
            self.run('PIV reset retains F9 public key', 'piv', 'keys', 'export', 'f9', public_file)
            assert serialization.load_pem_public_key(public_file.read_bytes()).public_numbers() == signer.public_key().public_numbers()
            self.run('PIV reset retains F9 certificate', 'piv', 'certificates', 'export', 'f9', cert_file)
            assert x509.load_pem_x509_certificate(cert_file.read_bytes()) == issuer

    def piv_4_algorithms(self, management, pin):
        public_file = self.work / 'piv-4-public.pem'
        imported_file = self.work / 'piv-4-import.pem'
        exported_file = self.work / 'piv-4-export.pem'
        message_file, signature_file = self.work / 'piv-4-message', self.work / 'piv-4-signature'
        message = b'ckman 4.0 signature' * 40
        message_file.write_bytes(message)

        def import_key(slot, algorithm, key):
            imported_file.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                      serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            self.run(f'PIV {algorithm} import', 'piv', 'keys', 'import', slot, imported_file,
                     *management, input=b'yes\n')
            self.run(f'PIV {algorithm} imported public export', 'piv', 'keys', 'export', slot, exported_file)
            expected = key.public_key().public_bytes(serialization.Encoding.DER,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo)
            actual = serialization.load_pem_public_key(exported_file.read_bytes())
            assert actual.public_bytes(serialization.Encoding.DER,
                                       serialization.PublicFormat.SubjectPublicKeyInfo) == expected

        for algorithm, key_type in [('ed448', ed448.Ed448PrivateKey),
                                    ('ml-dsa44', mldsa.MLDSA44PrivateKey),
                                    ('ml-dsa87', mldsa.MLDSA87PrivateKey)]:
            self.run(f'PIV {algorithm} generate', 'piv', 'keys', 'generate', '9c', public_file,
                     '-a', algorithm, *management, input=b'yes\n')
            generated = serialization.load_pem_public_key(public_file.read_bytes())
            self.run(f'PIV {algorithm} generated sign', 'piv', 'sign', '9c', message_file, signature_file, *pin)
            generated.verify(signature_file.read_bytes(), message)
            key = key_type.generate()
            import_key('9c', algorithm, key)
            self.run(f'PIV {algorithm} imported sign', 'piv', 'sign', '9c', message_file, signature_file, *pin)
            key.public_key().verify(signature_file.read_bytes(), message)

        key = x448.X448PrivateKey.generate()
        import_key('9d', 'x448', key)
        peer = x448.X448PrivateKey.generate()
        peer_file, shared_file = self.work / 'piv-4-peer', self.work / 'piv-4-shared'
        peer_file.write_bytes(peer.public_key().public_bytes_raw())
        self.run('PIV X448 derive', 'piv', 'derive', '9d', peer_file, shared_file, *pin)
        assert shared_file.read_bytes() == peer.exchange(key.public_key())

        key = mlkem.MLKEM1024PrivateKey.generate()
        import_key('9d', 'ml-kem1024', key)
        shared, ciphertext = key.public_key().encapsulate()
        peer_file.write_bytes(ciphertext)
        self.run('PIV ML-KEM-1024 decapsulate', 'piv', 'decapsulate', '9d', peer_file, shared_file, *pin)
        assert shared_file.read_bytes() == shared
        self.run('PIV key management slot cleanup', 'piv', 'keys', 'delete', '9d', *management)

    def ssh(self, openssh):
        from ssh_agent import login, certificate_login

        # Only entered through main's disposable virtual-card gates. The
        # standalone login helper never provisions keys or supplies a PIN.
        self.reset('piv')
        for slot, algorithm in [('82', 'ed25519'), ('83', 'ml-dsa44'),
                                ('84', 'ecc-p384'), ('85', 'ml-dsa87')]:
            self.run(f'SSH provision {algorithm}', 'piv', 'keys', 'generate',
                     slot, self.work / f'{slot}.pem', '-a', algorithm,
                     '--pin-policy', 'once', '--touch-policy', 'never',
                     '--management-key', DEFAULT_MANAGEMENT_KEY)
        cache = self.work / 'agent.json'
        self.run('SSH enroll both pairs', 'agent', 'cache', '-o', cache,
                 '--identity', '82+83', '--identity', '85+84')
        helper = self.work / 'askpass'
        helper.write_text(f'#!/bin/sh\necho {DEFAULT_ADMIN_PIN}\n')
        helper.chmod(0o700)
        env = dict(os.environ, SSH_ASKPASS=str(helper), SSH_ASKPASS_REQUIRE='force')
        agent = [self.binary, 'agent', 'run', '--cache', cache, '--', openssh / 'ssh-add']
        # Make PC/SC unreachable for the child. Listing must only read the cache.
        offline = dict(env, PCSCLITE_CSOCK_NAME=str(self.work / 'absent-pcsc.sock'))
        lines = subprocess.check_output([*agent, '-L'], text=True, env=offline, timeout=15).splitlines()
        algorithms = ['ssh-mldsa44-ed25519', 'ssh-mldsa87-p384']
        assert [line.split()[0] for line in lines] == algorithms
        self.cases.append('SSH list both cached pairs without PC/SC')
        if os.environ.get('CANOKEY_USBIP') or shutil.which('systemd-socket-activate'):
            self.ssh_activation(openssh, cache, lines)
        for algorithm in algorithms:
            login(self.binary, openssh, cache, algorithm, env=env, challenge=True)
            self.cases.append(f'OpenSSH challenge and login {algorithm}')

        for identity, algorithm in zip(['82+83', '84+85'], algorithms):
            certificate_login(self.binary, openssh, cache, identity, algorithm + '-cert', env,
                              forwarding=identity == '82+83')
            self.cases.append(f'OpenSSH certificate and destination checks {algorithm}')
        single = self.work / 'single.json'
        self.run('SSH enroll Ed25519', 'agent', 'cache', '-o', single, '--identity', '82')
        for action in ['add', 'remove']:
            subprocess.run([self.binary, 'agent', action, '--cache', single, '--identity', '84+85'],
                           env=env, check=True, timeout=15)
            listing = subprocess.check_output([self.binary, 'agent', 'list', '--cache', single],
                                              env=offline, text=True, timeout=15)
            assert ('ssh-mldsa87-p384' in listing) == (action == 'add')
        self.cases.append('SSH add and remove pair without changing the card')
        certificate_login(self.binary, openssh, single, '82', 'ssh-ed25519-cert-v01@openssh.com', env)
        self.cases.append('OpenSSH Ed25519 certificate and destination checks')

        # Changing one component invalidates the entire enrolled pair. The
        # agent must detect the change before sending even a single VERIFY.
        self.run('SSH rotate Ed25519 component', 'piv', 'keys', 'generate', '82',
                 self.work / 'rotated.pem', '-a', 'ed25519', '--pin-policy', 'once',
                 '--touch-policy', 'never', '--management-key', DEFAULT_MANAGEMENT_KEY,
                 input=b'yes\n')
        old = self.work / 'old.pub'
        old.write_text(lines[0] + '\n')
        helper.write_text('#!/bin/sh\necho 111111\n')
        stale = subprocess.run([*agent, '-T', old], env=env, capture_output=True, text=True, timeout=15)
        assert stale.returncode != 0 and 'public keys or policies changed' in stale.stderr, stale.stderr
        info = self.run('SSH check PIN counter after key rotation', 'piv', 'info')
        assert any('PIN tries remaining' in line and '3/3' in line for line in info.splitlines())
        self.cases.append('SSH reject stale pair before VERIFY')
        subprocess.run([self.binary, 'agent', 'update', '--cache', cache, '--identity', '82+83'],
                       env=env, check=True, timeout=15)
        refreshed = subprocess.check_output([*agent, '-L'], text=True, env=offline, timeout=15).splitlines()
        assert refreshed[0].split()[1] != lines[0].split()[1] and refreshed[1:] == lines[1:]
        self.cases.append('SSH refresh only the rotated identity')
        self.reset('piv')

    def ssh_activation(self, openssh, cache, lines):
        # Check fd passing and worker lifetime without installing user units.
        sock = self.work / 'agent.sock'
        cmd = ['systemd-socket-activate', '-l', str(sock), self.binary, 'agent', 'serve',
               '--activated', '--cache', str(cache), '--idle-timeout', '1']
        with subprocess.Popen(cmd) as worker:
            try:
                deadline = time.monotonic() + 5
                while not sock.is_socket():
                    assert worker.poll() is None and time.monotonic() < deadline, 'activation failed'
                    time.sleep(0.05)
                listing = subprocess.check_output([openssh / 'ssh-add', '-L'], text=True, timeout=10,
                                                  env=dict(os.environ, SSH_AUTH_SOCK=str(sock)))
                assert listing.splitlines() == lines
                assert worker.wait(timeout=5) == 0, 'agent failed to exit while idle'
                assert sock.is_socket(), 'worker removed manager-owned socket'
                self.cases.append('SSH systemd activation and idle exit')
            finally:
                if worker.poll() is None:
                    worker.kill()

    def openpgp(self):
        self.reset('openpgp')
        admin = ['--admin-pin', DEFAULT_PGP_ADMIN_PIN]
        self.run('OpenPGP PIN change', 'openpgp', 'access', 'change-pin', '--pin', DEFAULT_ADMIN_PIN, '--new-pin', '654321')
        self.run('OpenPGP reset code set', 'openpgp', 'access', 'change-reset-code', '--reset-code', '87654321', *admin)
        self.run('OpenPGP PIN unblock by reset code', 'openpgp', 'access', 'unblock-pin', '--reset-code', '87654321', '--new-pin', DEFAULT_ADMIN_PIN)
        self.run('OpenPGP admin PIN change', 'openpgp', 'access', 'change-admin-pin', *admin, '--new-admin-pin', 'abcdefgh')
        self.run('OpenPGP admin PIN restore', 'openpgp', 'access', 'change-admin-pin', '--admin-pin', 'abcdefgh', '--new-admin-pin', DEFAULT_PGP_ADMIN_PIN)
        self.run('OpenPGP retry configuration', 'openpgp', 'access', 'set-retries', '4', '5', '6', '--force', *admin)
        self.run('OpenPGP retry restoration', 'openpgp', 'access', 'set-retries', '3', '3', '3', '--force', *admin)
        for policy in ['always', 'once']:
            self.run(f'OpenPGP signature policy {policy}', 'openpgp', 'access', 'set-signature-policy', policy, *admin)
        for role, algorithm, key in [('sig', 'ed448', ed448.Ed448PrivateKey.generate()),
                                     ('dec', 'x448', x448.X448PrivateKey.generate()),
                                     ('sig', 'ed25519', ed25519.Ed25519PrivateKey.generate()),
                                     ('dec', 'x25519', x25519.X25519PrivateKey.generate()),
                                     ('aut', 'ecc-p256', ec.generate_private_key(ec.SECP256R1()))]:
            private_file = self.work / f'pgp-{role}.pem'
            private_file.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                      serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            self.run(f'OpenPGP {role} import', 'openpgp', 'keys', 'import', role, private_file,
                     '--algorithm', algorithm, *admin)
            public_file = self.work / f'pgp-{role}-public.pem'
            self.run(f'OpenPGP {role} export', 'openpgp', 'keys', 'export', role, public_file)
            actual = serialization.load_pem_public_key(public_file.read_bytes()).public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            expected = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            assert actual == expected, f'{role} public key: {actual.hex()} != {expected.hex()}'
            with Card(self.reader) as card:
                card.select('d27600012401')
                card.command(0x20, p2=0x81 if role == 'sig' else 0x82, data=DEFAULT_ADMIN_PIN.encode())
                message = b'ckman OpenPGP independent operation'
                if role == 'sig':
                    key.public_key().verify(card.command(0x2A, 0x9E, 0x9A, message), message)
                elif role == 'aut':
                    digest = hashlib.sha256(message).digest()
                    signature = card.command(0x88, data=digest)
                    width = len(signature) // 2
                    signature = utils.encode_dss_signature(int.from_bytes(signature[:width], 'big'), int.from_bytes(signature[width:], 'big'))
                    key.public_key().verify(signature, message, ec.ECDSA(hashes.SHA256()))
                else:
                    peer = x448.X448PrivateKey.generate() if algorithm == 'x448' else x25519.X25519PrivateKey.generate()
                    point = peer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
                    assert card.command(0x2A, 0x80, 0x86, tlv(0xA6, tlv(0x7F49, tlv(0x86, point)))) == peer.exchange(key.public_key())
            self.cases.append(f'OpenPGP {role} independent private operation')
            certificate_file = self.work / 'pgp-certificate.der'
            # A valid padded certificate exercises multi-chunk certificate DOs.
            issuer = ec.generate_private_key(ec.SECP256R1())
            subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Rust OpenPGP test')])
            value = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                     .public_key(issuer.public_key()).serial_number(1)
                     .not_valid_before(datetime.now(timezone.utc) - timedelta(days=1))
                     .not_valid_after(datetime.now(timezone.utc) + timedelta(days=1))
                     .add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier('1.3.6.1.4.1.55555.1'),
                                                               bytes(range(256)) * 3), critical=False)
                     .sign(issuer, hashes.SHA256()).public_bytes(serialization.Encoding.DER))
            certificate_file.write_bytes(value)
            self.run(f'OpenPGP {role} certificate import', 'openpgp', 'certificates', 'import', role, certificate_file, *admin)
            exported = self.work / 'pgp-certificate-out.der'
            self.run(f'OpenPGP {role} certificate export', 'openpgp', 'certificates', 'export', role, exported, '--format', 'der')
            assert exported.read_bytes() == value
            self.run(f'OpenPGP {role} certificate delete', 'openpgp', 'certificates', 'delete', role, *admin)
            self.run(f'OpenPGP {role} key generate', 'openpgp', 'keys', 'generate', role,
                     '--algorithm', algorithm, *admin)
            self.run(f'OpenPGP {role} generated export', 'openpgp', 'keys', 'export', role, public_file)
            generated = serialization.load_pem_public_key(public_file.read_bytes())
            with Card(self.reader) as card:
                card.select('d27600012401')
                card.command(0x20, p2=0x81 if role == 'sig' else 0x82, data=DEFAULT_ADMIN_PIN.encode())
                if role == 'sig':
                    generated.verify(card.command(0x2A, 0x9E, 0x9A, message), message)
                elif role == 'aut':
                    signature = card.command(0x88, data=hashlib.sha256(message).digest())
                    generated.verify(utils.encode_dss_signature(int.from_bytes(signature[:32], 'big'),
                        int.from_bytes(signature[32:], 'big')), message, ec.ECDSA(hashes.SHA256()))
                else:
                    peer = x448.X448PrivateKey.generate() if algorithm == 'x448' else x25519.X25519PrivateKey.generate()
                    point = peer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
                    assert card.command(0x2A, 0x80, 0x86, tlv(0xA6, tlv(0x7F49, tlv(0x86, point)))) == peer.exchange(generated)
        for policy in ['once', 'always']:
            self.run(f'OpenPGP signature authorization {policy}', 'openpgp', 'access', 'set-signature-policy', policy, *admin)
            with Card(self.reader) as card:
                card.select('d27600012401')
                card.command(0x20, p2=0x81, data=DEFAULT_ADMIN_PIN.encode())
                card.command(0x2A, 0x9E, 0x9A, b'first')
                card.command(0x2A, 0x9E, 0x9A, b'second', expected=SW_OK if policy == 'once' else 0x6982)
        # Caching is card-wide and separate from the slot's UIF policy.
        for policy, cache_seconds in [('on', 0), ('on', 15), ('fixed', 0)]:
            self.run(f'OpenPGP touch cache {cache_seconds}', 'openpgp', 'access',
                     'set-touch-cache', str(cache_seconds), *admin)
            info = self.run('OpenPGP touch cache readback', 'openpgp', 'info')
            assert f'Touch cache time:         {cache_seconds} second(s)' in info, info
            self.run(f'OpenPGP touch policy {policy}', 'openpgp', 'keys', 'set-touch', 'sig', policy, '--force', *admin)
            with Card(self.reader) as card:
                card.select('d27600012401')
                card.command(0x20, p2=0x81, data=DEFAULT_ADMIN_PIN.encode())
                card.command(0x2A, 0x9E, 0x9A, b'touch-confirmed signature')
        self.run('OpenPGP fixed touch cannot be disabled', 'openpgp', 'keys', 'set-touch', 'sig', 'off',
                 '--force', *admin, failure='condition')
        self.reset('openpgp')

    def fido(self):
        from fido2.ctap2 import Ctap2, ClientPin, PinProtocolV2
        from fido2.pcsc import AID_FIDO, CtapPcscDevice

        class CanoKeyUsbCtapDevice(CtapPcscDevice):
            def connect(self):
                self.use_nfcctap_getresponse = False
                super().connect()

            def apdu_exchange(self, apdu, protocol=None):
                # python-fido2 defaults to the NFC AID. Firmware 4.0 selects
                # the private management AID over USB CCID.
                select = b'\x00\xa4\x04\x00\x08' + AID_FIDO
                if apdu.startswith(select):
                    apdu = apdu[:5] + b'\xf0CANOFID' + apdu[len(select):]
                return super().apdu_exchange(apdu, protocol)

        pin = '12345678'
        self.run('FIDO PIN set', 'fido', 'access', 'set-pin', '--new-pin', pin)
        self.run('FIDO PIN change', 'fido', 'access', 'change-pin', '--pin', pin, '--new-pin', '87654321')
        pin = '87654321'
        self.run('FIDO PIN verify', 'fido', 'access', 'verify-pin', '--pin', pin)
        self.run('FIDO decomposed Unicode PIN change', 'fido', 'access', 'change-pin',
                 '--pin', pin, '--new-pin', 'e\u0301abc')
        # An independent CTAP client uses the canonical spelling. A PIN set
        # with the unnormalized UTF-8 bytes cannot pass this check.
        with CanoKeyUsbCtapDevice(Card(self.reader).connection, self.reader) as device:
            client_pin = ClientPin(Ctap2(device), PinProtocolV2())
            client_pin.get_pin_token('éabc', ClientPin.PERMISSION.GET_ASSERTION, 'ckman-test.example')
        self.run('FIDO decomposed Unicode PIN verifies', 'fido', 'access', 'verify-pin', '--pin', 'e\u0301abc')
        self.run('FIDO Unicode PIN restored', 'fido', 'access', 'change-pin',
                 '--pin', 'e\u0301abc', '--new-pin', pin)
        self.run('FIDO PIN minimum length', 'fido', 'access', 'set-min-length', '8', '--pin', pin)
        self.run('FIDO force PIN change', 'fido', 'access', 'force-change', '--pin', pin)
        self.run('FIDO forced PIN blocks token', 'fido', 'credentials', 'list', '--pin', pin, failure="the new PIN does not meet the device's requirements")
        self.run('FIDO forced PIN change clears flag', 'fido', 'access', 'change-pin', '--pin', pin, '--new-pin', 'abcdefgh')
        pin = 'abcdefgh'
        self.run('FIDO always UV enable', 'fido', 'config', 'toggle-always-uv', '--pin', pin)
        self.run('FIDO always UV disable', 'fido', 'config', 'toggle-always-uv', '--pin', pin)
        with CanoKeyUsbCtapDevice(Card(self.reader).connection, self.reader) as device:
            ctap = Ctap2(device)
            client_pin = ClientPin(ctap, PinProtocolV2())
            rp = 'ckman-test.example'
            token = client_pin.get_pin_token(pin, ClientPin.PERMISSION.MAKE_CREDENTIAL, rp)
            digest = hashlib.sha256(b'ckman resident credential').digest()
            result = ctap.make_credential(digest, {'id': rp},
                {'id': b'ckman-user', 'name': 'before', 'displayName': 'Before'},
                [{'type': 'public-key', 'alg': -7}], options={'rk': True},
                pin_uv_param=client_pin.protocol.authenticate(token, digest), pin_uv_protocol=2)
            credential = result.auth_data.credential_data
        rows = list(csv.DictReader(io.StringIO(self.run('FIDO resident list CSV', 'fido', 'credentials', 'list', '--csv', '--pin', pin))))
        assert len(rows) == 1 and 'before' in str(rows), rows
        identifier = credential.credential_id.hex()
        self.run('FIDO resident update', 'fido', 'credentials', 'update-user', identifier,
                 '--username', 'after', '--display-name', 'After', '--force', '--pin', pin)
        assert 'after' in self.run('FIDO updated user readback', 'fido', 'credentials', 'list', '--csv', '--pin', pin)
        self.run('FIDO resident field clear', 'fido', 'credentials', 'update-user', identifier,
                 '--display-name', '', '--force', '--pin', pin)
        self.run('FIDO resident delete', 'fido', 'credentials', 'delete', identifier, '--force', '--pin', pin)
        assert rp not in self.run('FIDO deleted resident absent', 'fido', 'credentials', 'list', '--csv', '--pin', pin)
        # One 4076-byte CBOR byte string plus its array header and checksum.
        payload = b'\x81\x59\x0f\xec' + bytes(range(256)) * 15 + bytes(range(236))
        assert len(payload) + 16 == 4096
        blob = payload + hashlib.sha256(payload).digest()[:16]
        original, exported = self.work / 'blob', self.work / 'blob-out'
        original.write_bytes(blob)
        self.run('FIDO full largeBlob write', 'fido', 'blobs', 'write', original, '--pin', pin, '--force')
        self.run('FIDO full largeBlob read', 'fido', 'blobs', 'read', exported)
        assert exported.read_bytes() == blob
        empty = b'\x80'
        original.write_bytes(empty + hashlib.sha256(empty).digest()[:16])
        self.run('FIDO largeBlob clear', 'fido', 'blobs', 'write', original, '--pin', pin, '--force')
        self.restart()
        self.run('FIDO reset within power-on window', 'fido', 'reset', '--force')
        self.run('FIDO PIN set after reset', 'fido', 'access', 'set-pin', '--new-pin', pin)
        self.run('FIDO long touch reset enable', 'fido', 'config', 'enable-long-touch-for-reset',
                 '--pin', pin, '--force')
        duration = Path('/tmp/canokey-test-touch-ms')
        saved = duration.read_bytes() if duration.exists() else None
        try:
            duration.write_text('700\n')
            self.restart()
            self.run('FIDO long touch reset', 'fido', 'reset', '--force')
        finally:
            if saved is None:
                duration.unlink(missing_ok=True)
            else:
                duration.write_bytes(saved)
        self.run('FIDO reset restores short-touch setting', 'fido', 'access', 'set-pin', '--new-pin', pin)
        self.restart()
        self.run('FIDO final reset', 'fido', 'reset', '--force')

    def configuration(self):
        with Card(self.reader):
            self.run('Busy reader preserves PC/SC failure', 'info', failure='PC/SC error')
        self.run('Reader works after competing connection closes', 'info')
        self.prompt('Admin PIN prompt change', ['config', 'admin-pin', 'change'],
                    [('Admin PIN: ', DEFAULT_ADMIN_PIN), ('New Admin PIN: ', '654321'), ('Repeat the new Admin PIN: ', '654321')])
        self.prompt('Admin PIN prompt restore', ['config', 'admin-pin', 'change'],
                    [('Admin PIN: ', '654321'), ('New Admin PIN: ', DEFAULT_ADMIN_PIN), ('Repeat the new Admin PIN: ', DEFAULT_ADMIN_PIN)])
        self.run('Admin PIN status', 'config', 'admin-pin', 'status')
        before = self.run('Configuration snapshot', 'config', 'info')
        self.prompt('LED configuration off', ['config', 'led', 'off'], [('Admin PIN: ', DEFAULT_ADMIN_PIN)])
        self.prompt('LED configuration on', ['config', 'led', 'on'], [('Admin PIN: ', DEFAULT_ADMIN_PIN)])
        self.run('Configuration readback', 'config', 'info')
        assert 'Firmware' not in before or '4.0.0' in before
        for slot in ['short', 'long']:
            secret = bytes(range(20))
            self.run(f'PASS {slot} HMAC configure', 'config', 'pass', 'set', slot, 'hmac',
                     '--key', secret.hex(), '--admin-pin', DEFAULT_ADMIN_PIN)
            challenge = bytes(range(32))
            actual = self.run(f'PASS {slot} independent HMAC', 'oath', 'challenge-response',
                              slot, challenge.hex()).strip()
            assert actual.lower() == hmac.digest(secret, challenge, 'sha1').hex(), actual
            self.run(f'PASS {slot} clear', 'config', 'pass', 'set', slot, 'off',
                     '--admin-pin', DEFAULT_ADMIN_PIN)
        original = self.prompt('SM2 configuration read', ['config', 'sm2'], [('Admin PIN: ', DEFAULT_ADMIN_PIN)])
        self.prompt('SM2 configuration set', ['config', 'sm2', 'set', '--curve-id', '9', '--algorithm-id', '-54'],
                    [('Admin PIN: ', DEFAULT_ADMIN_PIN)])
        updated = self.prompt('SM2 configuration readback', ['config', 'sm2'], [('Admin PIN: ', DEFAULT_ADMIN_PIN)])
        assert '9' in updated and '-54' in updated
        defaults = ('9', '-54') if self.early_build else ('-65537', '-65537')
        assert tuple(line.split()[-1] for line in original.splitlines() if line.startswith('SM2 ')) == defaults
        if not self.early_build:
            self.prompt('SM2 defaults restore', ['config', 'sm2', 'set', '--curve-id', defaults[0],
                        '--algorithm-id', defaults[1]], [('Admin PIN: ', DEFAULT_ADMIN_PIN)])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--openssh', type=Path, help='also exercise both composite logins with a private 10.7 build')
    parser.add_argument('--suite', choices=['configuration', 'oath', 'piv', 'openpgp', 'fido', 'ssh', 'all'], default='all')
    args = parser.parse_args()
    if args.suite == 'ssh' and not args.openssh:
        parser.error('--suite ssh requires --openssh DIR')
    if not (os.environ.get('CANOKEY_USBIP') or os.environ.get('CANOKEY_TEST_PRIVATE_IFD') == '1') or os.environ.get('CKMAN_DESTRUCTIVE') != '1':
        parser.error('requires CANOKEY_USBIP or CANOKEY_TEST_PRIVATE_IFD=1, plus CKMAN_DESTRUCTIVE=1; use a dedicated virtual key')
    if os.environ.get('CANOKEY_FIRMWARE_VERSION') != '4.0.0':
        parser.error('this suite requires mapped Rust firmware 4.0.0')
    reader = os.environ['CANOKEY_PCSC_READER']
    binary = Path(os.environ.get('CKMAN_BIN', 'target/debug/ckman')).resolve()
    transport = 'private Rust PC/SC IFD' if os.environ.get('CANOKEY_TEST_PRIVATE_IFD') == '1' else 'USB/IP CCID PC/SC'
    report = {'firmware': '4.0.0', 'transport': transport, 'passed': False,
              'excluded': ['NFC/NDEF', 'HID/keyboard', 'WebUSB', 'fault recovery']}
    with tempfile.TemporaryDirectory(prefix='ckman-rust-functional-') as directory:
        suite = Suite(binary, reader, Path(directory))
        try:
            for name in ['configuration', 'oath', 'piv', 'openpgp', 'fido']:
                if args.suite in ['all', name]:
                    getattr(suite, name)()
            if args.openssh and args.suite in ['ssh', 'all']:
                suite.ssh(args.openssh)
            report['passed'] = True
        except Exception as error:
            report['error'] = str(error)
            raise
        finally:
            report['checks'] = len(suite.cases)
            report['cases'] = suite.cases
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'passed': report['passed'], 'checks': report['checks']}))


if __name__ == '__main__':
    main()
