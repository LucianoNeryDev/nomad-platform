"""Forced-reader protocol, filesystem safety and slot limits (offline)."""
import fcntl
import io
import os
import unittest

from headscale_backup_support import OfflineCase, write_generation
from headscale_backup import contracts as c, reader


class Reader(OfflineCase):
    def serve(self, command, timeout=60):
        output = io.BytesIO()
        reader.serve(self.world.reader, command, output, c.Deadline(timeout))
        return output.getvalue()

    def test_exact_list_and_get(self):
        name = self.world.produce()
        value = c.decode(self.serve("HSB1 LIST"), 1048576)
        c.listing(value, self.world.source.stream)
        self.assertEqual([g["generation_id"] for g in value["generations"]], [name])
        raw = self.serve("HSB1 GET " + name)
        header, body = raw.split(b"\n", 1)
        self.assertEqual(c.get_header(c.decode(header + b"\n", 8192))["generation_id"], name)
        self.assertEqual(len(body), self.world.manifest(name)["ciphertext_bytes"])

    def test_invalid_commands_are_rejected(self):
        for command in ("HSB1 list", "HSB1 LIST ", " HSB1 LIST", "HSB1  LIST", "HSB1 GET", "HSB1 GET x y",
                        "HSB1 GET hs1-1-b", "HSB1 GET ../../../etc/passwd", 'HSB1 GET "x"', "HSB1 GET a\tb",
                        "HSB1 GET a\nb", "HSB1 GET a\x00b", "HSB1 GET ünicode", "hs1 LIST", "", "HSB1 DELETE x",
                        "SCP", "HSB1 " + "L" * 200):
            with self.subTest(command=command):
                self.failure("protocol_invalid", self.serve, command)

    def test_state_is_not_advanced_by_serving(self):
        self.world.produce()
        before = (self.world.path / "source-state/producer.json").read_bytes()
        self.serve("HSB1 LIST")
        self.assertEqual((self.world.path / "source-state/producer.json").read_bytes(), before)

    def test_symlink_hardlink_and_special_files_rejected(self):
        def tamper(mutate):
            world = self.world
            return world

        name = self.world.produce()
        path = self.world.path / "generations" / name / "payload.age"
        original = path.read_bytes()

        os.remove(path)
        os.symlink("/etc/passwd", path)
        self.failure("unsafe_file", self.serve, "HSB1 GET " + name)
        os.remove(path)
        path.write_bytes(original)
        path.chmod(0o640)

        os.link(path, path.with_suffix(".link"))
        self.failure("unsafe_file", self.serve, "HSB1 GET " + name)
        os.remove(path.with_suffix(".link"))

        path2 = self.world.path / "generations" / name / "payload.age"
        os.remove(path2)
        os.mkfifo(path2)
        self.failure("unsafe_file", self.serve, "HSB1 GET " + name)

    def test_owner_and_mode_anomalies_rejected(self):
        name = self.world.produce()
        path = self.world.path / "generations" / name / "payload.age"
        path.chmod(0o644)
        self.failure("unsafe_file", self.serve, "HSB1 GET " + name)

    def test_incomplete_generation_rejected(self):
        name = "hs1-%020d-%s" % (5, "a" * 32)
        self.world.source.generations.mkdir(name, 0o750)
        with self.world.source.generations.child(name, 0o750) as generation:
            generation.write("manifest.json", b"{}", 0o640)
        self.failure("unsafe_file", self.serve, "HSB1 GET " + name)

    def test_entry_scan_cap_fails_closed(self):
        for sequence in range(1, 130):
            write_generation(self.world.source.generations, sequence, "2026-10-01T%02d:%02d:00Z" % divmod(sequence, 60))
        # The 129th entry exceeds the bounded scan and fails closed.
        self.failure("limit_exceeded", self.serve, "HSB1 LIST")

    def test_slot_exhaustion_returns_busy(self):
        held = []
        try:
            for i in range(4):
                fd = self.world.reader.slots.file("slot-%d.lock" % i, 0o640)
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                held.append(fd)
            self.failure("busy", self.serve, "HSB1 LIST")
        finally:
            for fd in held:
                os.close(fd)

    def test_output_deadline_and_failed_write(self):
        class Slow:
            def __init__(self):
                self.clock = [0.0]

            def write(self, value):
                self.clock[0] += 1
                return len(value)

        name = self.world.produce()
        output = Slow()
        deadline = c.Deadline(1, lambda: output.clock[0])
        self.failure("deadline_exceeded", reader.serve, self.world.reader, "HSB1 GET " + name, output, deadline)

        class Broken:
            def write(self, value):
                return 0

        self.failure("transport_failed", reader.serve, self.world.reader, "HSB1 LIST", Broken(), c.Deadline(5))


if __name__ == "__main__":
    unittest.main()
