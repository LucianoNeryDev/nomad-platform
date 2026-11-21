"""Redaction: no secrets, hostile text, exceptions or plaintext in outputs."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from headscale_backup_support import OfflineCase, manifest
from headscale_backup import contracts as c

ROOT = Path(__file__).resolve().parents[1]


class Redaction(OfflineCase):
    def test_failure_carries_only_identifiers(self):
        for code in ("snapshot_invalid", "noise_changed", "host_key_rejected", "anchors_unproven"):
            error = c.Failure(code)
            self.assertEqual(str(error), code)
            self.assertEqual(error.code, code)
        self.assertEqual(c.Failure("private-secret-token").code, "protocol_invalid")

    def test_documents_reject_secret_fields_without_echoing_them(self):
        with self.assertRaises(c.Failure) as caught:
            c.manifest(manifest(token="private-secret-token"))
        self.assertNotIn("private-secret", str(caught.exception))

    def run_cli(self, arguments, environment=None):
        script = (
            "import sys; sys.path.insert(0, %r)\n"
            "from headscale_backup import cli\n"
            "raise SystemExit(cli.main(%r))\n" % (str(ROOT / "scripts"), list(arguments)))
        return subprocess.run([sys.executable, "-I", "-c", script], capture_output=True,
                              env=dict(os.environ, **(environment or {})), timeout=30)

    def test_cli_fails_closed_without_echoing_arguments(self):
        result = self.run_cli(["bogus", "--token=private-secret-token"])
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b'{"code":"protocol_invalid"}\n')
        self.assertEqual(result.stderr, b"")
        self.assertNotIn(b"private-secret", result.stdout + result.stderr)

    def test_reader_mode_error_is_a_wire_error_document_on_stderr_only(self):
        # The payload channel (stdout) must stay empty: a reader failure may
        # follow a partially written header or ciphertext body.
        result = self.run_cli(["reader"])
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")
        document = c.decode(result.stderr, 512)
        self.assertEqual(set(document), {"schema", "version", "operation", "code"})
        self.assertEqual(document["schema"], "headscale-backup-wire")
        self.assertEqual(document["version"], 1)
        self.assertEqual(document["operation"], "error")
        self.assertIn(document["code"], c.ERRORS)
        self.assertEqual(result.stderr, c.canonical(document))
        self.assertLessEqual(len(result.stderr), 512)

    def test_cli_never_sources_hostile_environment(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "executed"
            hostile = Path(directory) / "hostile"
            hostile.write_text("import os\nopen(%r,'w').write('x')\n" % str(marker))
            result = self.run_cli(["bogus"], {"BASH_ENV": str(hostile), "PYTHONPATH": str(hostile),
                                              "ENV": str(hostile)})
            self.assertEqual(result.returncode, 2)
            self.assertFalse(marker.exists())

    def test_production_age_is_a_fixed_binary_and_rejects_non_native_recipients(self):
        from headscale_backup import producer
        with self.assertRaises(c.Failure):
            producer.Age().encrypt((b"x",), "ssh-ed25519 AAA", self.world.source.staging.fd, c.Deadline(1))
        self.assertEqual(producer.Age().executable, "/usr/bin/age")


if __name__ == "__main__":
    unittest.main()
