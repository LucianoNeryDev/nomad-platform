"""Encryption seam: bounded child I/O, failure, hang, cleanup (offline)."""
import os
from pathlib import Path
import stat
import tempfile
import unittest

from headscale_backup_support import OfflineCase, RECIPIENT
from headscale_backup import contracts as c, producer, storage as s


class Scripts:
    """Bounded fake executables; NONCRYPTOGRAPHIC and never production selectable."""

    def __init__(self):
        self.root = Path(tempfile.mkdtemp(prefix="hsb-fake-age-", dir=None))
        os.chmod(self.root, 0o700)

    def script(self, name, body):
        path = self.root / name
        path.write_text("#!/usr/bin/python3\n" + body)
        path.chmod(0o700)
        return str(path)

    def cleanup(self):
        for child in self.root.iterdir():
            child.unlink()
        self.root.rmdir()


class Encryption(OfflineCase):
    def setUp(self):
        super().setUp()
        self.scripts = Scripts()
        self.addCleanup(self.scripts.cleanup)

    def run_encrypt(self, executable, chunks=(b"a" * 10, b"b" * 20), recipient=RECIPIENT, seconds=5, maximum=None):
        import secrets
        name = "cipher-%s.out" % secrets.token_hex(8)
        fd = self.world.source.staging.file(name, 0o600, os.O_RDWR | os.O_CREAT | os.O_EXCL)
        try:
            adapter = producer.Age(executable)
            if maximum is None:
                adapter.encrypt(chunks, recipient, fd, c.Deadline(seconds))
            else:
                from headscale_backup.process import Child
                with Child([executable, "--encrypt", "--recipient", recipient], c.Deadline(seconds),
                           "encryption_failed", input_pipe=True) as child:
                    child.encrypt(chunks, fd, maximum)
            os.lseek(fd, 0, os.SEEK_SET)
            return os.read(fd, 10 ** 8)
        finally:
            os.close(fd)

    def test_native_recipient_and_argv_are_exact(self):
        record = self.scripts.root / "argv"
        executable = self.scripts.script("record", (
            "import os, sys\n"
            "open(%r, 'w').write('\\n'.join(sys.argv[1:]))\n"
            "import shutil; shutil.copyfileobj(sys.stdin.buffer, sys.stdout.buffer)\n") % str(record))
        self.run_encrypt(executable)
        self.assertEqual(record.read_text().split("\n"), ["--encrypt", "--recipient", RECIPIENT])

    def test_environment_is_sanitized(self):
        record = self.scripts.root / "env"
        executable = self.scripts.script("env", (
            "import os, sys\n"
            "open(%r, 'w').write(repr(sorted(os.environ)))\n"
            "import shutil; shutil.copyfileobj(sys.stdin.buffer, sys.stdout.buffer)\n") % str(record))
        os.environ["BASH_ENV"] = "/nonexistent/hostile"
        os.environ["PYTHONPATH"] = "/nonexistent/hostile"
        self.addCleanup(os.environ.pop, "BASH_ENV", None)
        self.addCleanup(os.environ.pop, "PYTHONPATH", None)
        self.run_encrypt(executable)
        environment = record.read_text()
        for hostile in ("BASH_ENV", "PYTHONPATH", "LD_PRELOAD", "ENV'"):
            self.assertNotIn(hostile, environment)

    def test_child_failure_and_stderr_are_redacted(self):
        record = self.scripts.root / "argv"
        executable = self.scripts.script("fail", (
            "import sys\n"
            "sys.stderr.write('private-secret-stderr' * 1000)\n"
            "sys.exit(3)\n"))
        with self.assertRaises(c.Failure) as caught:
            self.run_encrypt(executable)
        self.assertEqual(caught.exception.code, "encryption_failed")
        self.assertNotIn("private-secret", str(caught.exception))

    def test_oversized_child_stderr_is_bounded(self):
        executable = self.scripts.script("noisy", (
            "import sys\n"
            "sys.stderr.write('x' * 100000)\n"
            "sys.exit(0)\n"))
        self.failure("encryption_failed", self.run_encrypt, executable)

    def test_hang_is_bounded_and_child_is_reaped(self):
        executable = self.scripts.script("hang", "import time\ntime.sleep(30)\n")
        with self.assertRaises(c.Failure) as caught:
            self.run_encrypt(executable, seconds=0.4)
        self.assertIn(caught.exception.code, ("deadline_exceeded", "encryption_failed"))

    def test_output_limit_and_empty_output(self):
        executable = self.scripts.script("big", (
            "import sys\n"
            "sys.stdout.buffer.write(b'z' * 5000)\n"
            "sys.stdin.buffer.read()\n"))
        self.failure("limit_exceeded", self.run_encrypt, executable, maximum=100)
        empty = self.scripts.script("empty", "import sys\nsys.stdin.buffer.read()\n")
        self.failure("encryption_failed", self.run_encrypt, empty)

    def test_broken_pipe_when_child_exits_early(self):
        executable = self.scripts.script("closed", "import sys\nsys.exit(0)\n")
        self.failure("encryption_failed", self.run_encrypt, executable, chunks=(b"x" * 2000000,))

    def test_recipient_and_executable_validation_before_spawn(self):
        self.failure("protocol_invalid", producer.Age("/nonexistent/age").encrypt,
                     (b"x",), "not-a-recipient", self.world.source.staging.fd, c.Deadline(1))
        # A missing executable fails closed without spawning a shell.
        self.failure("encryption_failed", self.run_encrypt, "/nonexistent/age")


if __name__ == "__main__":
    unittest.main()
