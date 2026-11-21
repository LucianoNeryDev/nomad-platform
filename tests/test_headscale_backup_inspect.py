"""Plaintext-only archive inspection: exact USTAR, hashes, SQLite (offline)."""
import io
import os
import sqlite3
import tarfile
import unittest

from headscale_backup_support import OfflineCase, db_bytes, manifest, payload_metadata, ustar
from headscale_backup import contracts as c, inspect as inspector

NOISE = b"synthetic-noise-not-a-real-key"


class Inspector(OfflineCase):
    def setUp(self):
        super().setUp()
        self.value = c.manifest(manifest(stream_id=self.world.source.stream))
        self.raw = db_bytes(3)
        self.metadata = payload_metadata(self.value, self.raw, NOISE)

    def inspect(self, archive, expected=None, kind="synthetic"):
        return inspector.inspect(io.BytesIO(archive), expected or self.value, self.world.source.scratch,
                                 evidence_kind=kind)

    def test_exact_ustar_passes_and_reports_zero_restore(self):
        report = self.inspect(ustar(self.metadata, self.raw, NOISE))
        self.assertEqual(report["node_count"], 3)
        self.assertEqual(report["evidence_kind"], "synthetic")
        self.assertFalse(report["decryption_verified"])
        self.assertFalse(report["restore_executed"])
        self.assertEqual(report["sqlite_integrity"], "pass")

    def test_zero_nodes_is_valid(self):
        raw = db_bytes(0)
        report = self.inspect(ustar(payload_metadata(self.value, raw, NOISE), raw, NOISE))
        self.assertEqual(report["node_count"], 0)

    def test_metadata_must_match_expected_manifest(self):
        wrong = c.manifest(manifest(stream_id=self.world.source.stream, capture_started_at="2026-10-01T03:00:00Z",
                                     capture_completed_at="2026-10-01T03:00:01Z", produced_at="2026-10-01T03:00:02Z"))
        self.failure("snapshot_invalid", self.inspect, ustar(self.metadata, self.raw, NOISE), wrong)

    def test_member_names_links_and_prefixes_rejected(self):
        cases = {
            "absolute": ustar(self.metadata, self.raw, NOISE, names=["/etc/passwd", "db.sqlite", "noise_private.key"]),
            "prefix": ustar(self.metadata, self.raw, NOISE, names=["a/metadata.json", "db.sqlite", "noise_private.key"]),
            "duplicate": ustar(self.metadata, self.raw, NOISE,
                               members=[("metadata.json", c.canonical(self.metadata)),
                                        ("metadata.json", c.canonical(self.metadata)),
                                        ("db.sqlite", self.raw)]),
        }
        for label, archive in cases.items():
            with self.subTest(case=label):
                self.failure("snapshot_invalid", self.inspect, archive)
        # Explicit link and directory member headers.
        for kind in (tarfile.SYMTYPE, tarfile.DIRTYPE):
            with self.subTest(type=kind):
                info = tarfile.TarInfo("metadata.json")
                info.type, info.linkname, info.size = kind, "/etc/passwd", 0
                self.failure("snapshot_invalid", self.inspect,
                             info.tobuf(format=tarfile.USTAR_FORMAT) + bytes(1024))

    def test_pax_and_gnu_extensions_rejected(self):
        # GNU magic differs from POSIX ustar; PAX adds an extended header member.
        gnu = tarfile.TarInfo("metadata.json")
        gnu.size, gnu.mode = len(c.canonical(self.metadata)), 0o600
        self.failure("snapshot_invalid", self.inspect,
                     gnu.tobuf(format=tarfile.GNU_FORMAT) + bytes(1024))
        pax = tarfile.TarInfo("PaxHeaders.0/metadata.json")
        pax.type, pax.size, pax.pax_headers = tarfile.XHDTYPE, 24, {"comment": "synthetic"}
        raw = pax.tobuf(format=tarfile.PAX_FORMAT) + (b"24 comment=synthetic\n" + b"\x00" * 2)[:24]
        raw += bytes(-24 % 512) + bytes(1024)
        self.failure("snapshot_invalid", self.inspect, raw)

    def test_oversized_member_and_malformed_termination_rejected(self):
        info = tarfile.TarInfo("metadata.json")
        info.size, info.mode = 200 * 1024 * 1024, 0o600
        raw = info.tobuf(format=tarfile.USTAR_FORMAT) + b"short" + bytes(1024)
        self.failure("snapshot_invalid", self.inspect, raw)
        good = ustar(self.metadata, self.raw, NOISE)
        self.failure("snapshot_invalid", self.inspect, good + b"\x01")
        self.failure("snapshot_invalid", self.inspect, good[:-1024])

    def test_hash_and_metadata_mismatch_rejected(self):
        broken = payload_metadata(self.value, self.raw, NOISE)
        broken["database"]["sha256"] = "0" * 64
        self.failure("digest_invalid", self.inspect, ustar(broken, self.raw, NOISE))
        small = payload_metadata(self.value, self.raw + b"tail", NOISE)
        small["database"]["bytes"] = len(self.raw)  # metadata disagrees with member size
        self.failure("digest_invalid", self.inspect, ustar(small, self.raw + b"tail", NOISE))

    def test_sqlite_corruption_and_missing_nodes_table_rejected(self):
        corrupt = b"this is not a sqlite database at all"
        self.failure("snapshot_invalid", self.inspect, ustar(payload_metadata(self.value, corrupt, NOISE), corrupt, NOISE))
        connection = sqlite3.connect(":memory:")
        connection.execute("CREATE TABLE other(id INTEGER)")
        connection.commit()
        no_nodes = connection.serialize()
        connection.close()
        self.failure("snapshot_invalid", self.inspect, ustar(payload_metadata(self.value, no_nodes, NOISE), no_nodes, NOISE))

    def test_workspace_is_cleaned_after_inspection(self):
        self.inspect(ustar(self.metadata, self.raw, NOISE))
        self.assertEqual(sorted(os.listdir(self.world.path / "scratch")), [])


if __name__ == "__main__":
    unittest.main()
