"""Pinned SSH transport: exact argv, pin verification, bounded I/O (offline)."""
import base64
import hashlib
import os
from pathlib import Path
import tempfile
import unittest

from headscale_backup_support import OfflineCase, STREAM, manifest
from headscale_backup import contracts as c, transport

ADDRESS = "203.0.113.10"
PORT = 2222  # a non-default port exercises the bracketed known_hosts form


def key_line(algorithm="ssh-ed25519"):
    blob = (b"\x00\x00\x00\x0b" + algorithm.encode() + b"\x00\x00\x00\x20" + b"k" * 32)
    return "[%s]:%d %s %s\n" % (ADDRESS, PORT, algorithm, base64.b64encode(blob).decode()), \
        "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def listing_bytes():
    value = {"schema": "headscale-backup-wire", "version": 1, "operation": "list", "source_id": c.SOURCE,
             "stream_id": STREAM, "served_at": "2026-10-01T02:00:00Z",
             "generations": [c.manifest(manifest(stream_id=STREAM))]}
    return c.canonical(value)


class Transport(OfflineCase):
    def setUp(self):
        super().setUp()
        self.root = Path(tempfile.mkdtemp(prefix="hsb-fake-ssh-", dir=None))
        os.chmod(self.root, 0o700)
        self.addCleanup(self._cleanup)
        self.line, self.fingerprint = key_line()

    def _cleanup(self):
        for child in self.root.iterdir():
            child.unlink()
        self.root.rmdir()

    def script(self, name, body):
        path = self.root / name
        path.write_text("#!/usr/bin/python3\n" + body)
        path.chmod(0o700)
        return str(path)

    def ssh(self, executable, fingerprint=None):
        return transport.SSH(ADDRESS, fingerprint or self.fingerprint, "/etc/key", "/etc/pin", STREAM,
                             port=PORT, user="deploy", executable=executable)

    def test_pin_verification(self):
        self.assertEqual(transport.pin(self.line.encode(), ADDRESS, self.fingerprint, PORT), self.fingerprint)
        for bad_line in (self.line.replace("ssh-ed25519", "ssh-rsa", 1),
                         self.line.replace("[%s]:%d" % (ADDRESS, PORT), "[198.51.100.4]:22", 1),
                         self.line.replace("[%s]:%d" % (ADDRESS, PORT), ADDRESS, 1),
                         "garbage\n", ""):
            with self.subTest(line=bad_line.strip()):
                self.failure("host_key_rejected", transport.pin, bad_line.encode(), ADDRESS, self.fingerprint, PORT)
        self.failure("host_key_rejected", transport.pin, self.line.encode(), ADDRESS, "SHA256:" + "A" * 43, PORT)
        # The default port uses the bare-address known_hosts form.
        bare = self.line.replace("[%s]:%d" % (ADDRESS, PORT), ADDRESS, 1)
        self.assertEqual(transport.pin(bare.encode(), ADDRESS, self.fingerprint), self.fingerprint)
        self.failure("host_key_rejected", transport.pin, self.line.encode(), ADDRESS, self.fingerprint)

    def test_exact_ssh_arguments_and_no_fallbacks(self):
        ssh = self.ssh("/usr/bin/ssh")
        args = ssh.arguments("HSB1 LIST")
        self.assertEqual(args[:8], ["/usr/bin/ssh", "-F", "/dev/null", "-T", "-p", str(PORT), "-i", "/etc/key"])
        options = [args[index + 1] for index, value in enumerate(args) if value == "-o"]
        self.assertIn("BatchMode=yes", options)
        self.assertIn("StrictHostKeyChecking=yes", options)
        self.assertIn("UserKnownHostsFile=/etc/pin", options)
        self.assertIn("IdentityAgent=none", options)
        self.assertIn("ProxyCommand=none", options)
        self.assertIn("ControlMaster=no", options)
        self.assertIn("ConnectTimeout=10", options)
        self.assertIn("PasswordAuthentication=no", options)
        self.assertEqual(args[-2:], ["deploy@" + ADDRESS, "HSB1 LIST"])
        # No user SSH configuration, agent identity, or extra -i identity file.
        self.assertEqual([args[i + 1] for i, v in enumerate(args) if v == "-i"], ["/etc/key"])
        self.assertNotIn("IdentityFile", " ".join(options))

    def test_get_rejects_invalid_generation_before_spawn(self):
        ssh = self.ssh("/nonexistent/ssh")
        for bad in ("../etc/passwd", "hs1-1-b", "HSB1 LIST"):
            with self.subTest(bad=bad):
                with self.assertRaises(c.Failure):
                    with ssh.get(bad, c.Deadline(1)):
                        pass

    def test_list_success_and_validation(self):
        expected = listing_bytes()
        executable = self.script("ok", "import sys\nsys.stdout.buffer.write(open(%r,'rb').read())\n"
                                 % str(self.root / "payload"))
        (self.root / "payload").write_bytes(expected)
        value = self.ssh(executable).list(c.Deadline(5))
        c.listing(value, STREAM)

    def test_list_rejects_truncated_extra_malformed_and_nonzero(self):
        cases = {
            "truncated": ("import sys\nsys.stdout.buffer.write(open(%r,'rb').read()[:-1])\n", "protocol_invalid"),
            "no_newline": ("import sys\nsys.stdout.buffer.write(open(%r,'rb').read().rstrip())\n", "protocol_invalid"),
            "extra": ("import sys\nsys.stdout.buffer.write(open(%r,'rb').read()+b'extra')\n", "transport_failed"),
            "malformed": ("import sys\nsys.stdout.buffer.write(b'not json\\n')\n", "protocol_invalid"),            "nonzero": ("import sys\nsys.stdout.buffer.write(open(%r,'rb').read())\nsys.exit(2)\n", "transport_failed"),
        }
        (self.root / "payload").write_bytes(listing_bytes())
        for label, (body, expected) in cases.items():
            with self.subTest(case=label):
                script_body = body % str(self.root / "payload") if "%r" in body else body
                self.failure(expected, self.ssh(self.script(label, script_body)).list, c.Deadline(5))

    def test_stderr_is_bounded_and_not_leaked(self):
        body = "import sys\nsys.stderr.write('private-secret'*5000)\nsys.exit(1)\n"
        with self.assertRaises(c.Failure) as caught:
            self.ssh(self.script("noisy", body)).list(c.Deadline(5))
        self.assertEqual(caught.exception.code, "transport_failed")
        self.assertNotIn("private-secret", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
