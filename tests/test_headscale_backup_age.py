"""Real-age integration: ephemeral SYNTHETIC identity only, else SKIP.

A skipped run proves nothing about recoverability or deployment readiness and
must never be reported as cryptographic verification.
"""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from headscale_backup_support import OfflineCase
from headscale_backup import contracts as c, producer

AGE = shutil.which("age")
AGE_KEYGEN = shutil.which("age-keygen")
REASON = "age and/or age-keygen not installed; supply the reviewed binary to run this group"


def run(argv, *, stdin=None, environment=None):
    return subprocess.run(argv, input=stdin, capture_output=True,
                          env=dict(os.environ, **(environment or {})))


@unittest.skipUnless(AGE and AGE_KEYGEN, REASON)
class RealAge(OfflineCase):
    def setUp(self):
        super().setUp()
        self.vault = Path(tempfile.mkdtemp(prefix="hsb-age-", dir=None))
        os.chmod(self.vault, 0o700)
        self.addCleanup(self._wipe)

    def _wipe(self):
        for path in sorted(self.vault.rglob("*"), reverse=True):
            if path.is_file():
                path.unlink()
            else:
                path.rmdir()
        self.vault.rmdir()

    def identity(self):
        key = self.vault / "identity"
        generated = run([AGE_KEYGEN, "-o", str(key)])
        self.assertEqual(generated.returncode, 0, generated.stderr)
        os.chmod(key, 0o600)
        recipient = run([AGE_KEYGEN, "-y", str(key)]).stdout.decode().strip()
        return key, recipient

    def encrypt(self, recipient):
        # A real encrypt/decrypt round trip over synthetic bytes only.
        source = self.vault / "plain.bin"
        source.write_bytes(b"synthetic-plaintext-not-a-database")
        output = self.vault / "plain.age"
        fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        try:
            producer.Age(AGE).encrypt([source.read_bytes()], recipient, fd, c.Deadline(30))
        finally:
            os.close(fd)
        return output

    def test_ephemeral_round_trip_and_rejections(self):
        identity, recipient = self.identity()
        c.recipient(recipient)
        ciphertext = self.encrypt(recipient)
        decrypted = run([AGE, "--decrypt", "-i", str(identity), str(ciphertext)])
        self.assertEqual(decrypted.returncode, 0, decrypted.stderr)
        self.assertEqual(decrypted.stdout, b"synthetic-plaintext-not-a-database")

        # Wrong identity is rejected by authenticated decryption.
        other = self.vault / "other"
        run([AGE_KEYGEN, "-o", str(other)])
        os.chmod(other, 0o600)
        self.assertNotEqual(run([AGE, "--decrypt", "-i", str(other), str(ciphertext)]).returncode, 0)

        # Corrupted and truncated ciphertext fail authentication.
        raw = bytearray(ciphertext.read_bytes())
        raw[len(raw) // 2] ^= 0xFF
        (self.vault / "corrupt.age").write_bytes(bytes(raw))
        self.assertNotEqual(run([AGE, "--decrypt", "-i", str(identity), str(self.vault / "corrupt.age")]).returncode, 0)
        (self.vault / "short.age").write_bytes(ciphertext.read_bytes()[:-8])
        self.assertNotEqual(run([AGE, "--decrypt", "-i", str(identity), str(self.vault / "short.age")]).returncode, 0)


if __name__ == "__main__":
    unittest.main()
