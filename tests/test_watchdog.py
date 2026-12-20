"""Alerting behaviour of roles/watchdog/files/fleet-watchdog.

The script runs against a temporary config and state directory, with
NTFY_BASE pointing at a local HTTP server that records what it receives.
FILE checks stand in for any failing check: they need no systemd or network.
"""

import http.server
import os
import pathlib
import shutil
import subprocess
import tempfile
import threading
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
WATCHDOG = ROOT / "roles" / "watchdog" / "files" / "fleet-watchdog"


class _Recorder(http.server.BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802 (http.server naming)
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode()
        self.server.received.append((self.path, body))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args):
        pass


@unittest.skipUnless(shutil.which("bash") and shutil.which("curl"), "needs bash and curl")
class WatchdogAlertTest(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.backup = self.tmp / "backup.age"
        (self.tmp / "topic").write_text("test-topic")
        self.server = http.server.HTTPServer(("127.0.0.1", 0), _Recorder)
        self.server.received = []
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.ntfy_up = f"http://127.0.0.1:{self.server.server_port}"
        self.write_conf(self.ntfy_up)

    def write_conf(self, ntfy_base):
        (self.tmp / "watchdog.conf").write_text(
            f"DISK_PCT 101\nNTFY_BASE {ntfy_base}\nFILE backup {self.backup} 1\n"
        )

    def ntfy_down(self):
        # A port nothing listens on: the POST fails to connect.
        probe = http.server.HTTPServer(("127.0.0.1", 0), _Recorder)
        port = probe.server_port
        probe.server_close()
        self.write_conf(f"http://127.0.0.1:{port}")

    def run_watchdog(self):
        env = dict(
            os.environ,
            FLEET_WATCHDOG_CONF=str(self.tmp / "watchdog.conf"),
            FLEET_WATCHDOG_TOPIC_FILE=str(self.tmp / "topic"),
            FLEET_WATCHDOG_STATE=str(self.tmp / "state"),
            PATH=os.environ.get("PATH", "") + ":/usr/bin:/bin",
        )
        # logger may be missing or unprivileged; the script tolerates that.
        return subprocess.run(
            ["bash", str(WATCHDOG)], env=env, capture_output=True, text=True, timeout=60
        )

    def messages(self):
        return [body for _, body in self.server.received]

    def test_first_failure_every_sixth_and_recovery_alert(self):
        for _ in range(6):
            self.assertEqual(self.run_watchdog().returncode, 1)
        self.assertEqual(
            self.messages(), ["FAIL file-backup (x1)", "FAIL file-backup (x6)"]
        )
        self.assertEqual(self.server.received[0][0], "/test-topic")

        self.backup.write_text("ciphertext")
        self.assertEqual(self.run_watchdog().returncode, 0)
        self.assertEqual(self.messages()[-1], "recovered: file-backup")

        # Healthy again: nothing more is sent.
        self.assertEqual(self.run_watchdog().returncode, 0)
        self.assertEqual(len(self.messages()), 3)

    def test_alert_survives_an_ntfy_outage(self):
        self.ntfy_down()
        self.assertEqual(self.run_watchdog().returncode, 1)
        self.assertEqual(self.messages(), [])

        # ntfy is back on the next run, before the sixth failure would have
        # triggered a reminder: the first alert must still arrive.
        self.write_conf(self.ntfy_up)
        self.assertEqual(self.run_watchdog().returncode, 1)
        self.assertEqual(self.messages(), ["FAIL file-backup (x1)"])

        self.assertEqual(self.run_watchdog().returncode, 1)
        self.assertEqual(len(self.messages()), 1)

    def test_last_config_line_without_newline_is_read(self):
        conf = self.tmp / "watchdog.conf"
        conf.write_text(conf.read_text().rstrip("\n"))
        self.assertEqual(self.run_watchdog().returncode, 1)
        self.assertEqual(self.messages(), ["FAIL file-backup (x1)"])

    def test_recovery_survives_an_ntfy_outage(self):
        self.run_watchdog()
        self.backup.write_text("ciphertext")
        self.ntfy_down()
        self.assertEqual(self.run_watchdog().returncode, 0)

        self.write_conf(self.ntfy_up)
        self.assertEqual(self.run_watchdog().returncode, 0)
        self.assertEqual(
            self.messages(), ["FAIL file-backup (x1)", "recovered: file-backup"]
        )


if __name__ == "__main__":
    unittest.main()
