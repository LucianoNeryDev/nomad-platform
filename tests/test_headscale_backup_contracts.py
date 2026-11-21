"""Strict document, identifier, limit and redaction contracts."""
import datetime as dt
import json
import unittest

from headscale_backup_support import OfflineCase, manifest, minimal_state, raw_object, STREAM
from headscale_backup import contracts as c


class Documents(OfflineCase):
    def test_canonical_round_trip_is_sorted_compact_single_lf(self):
        raw = c.canonical({"b": 1, "a": [2, {"z": "é"}]})
        self.assertEqual(raw, b'{"a":[2,{"z":"\\u00e9"}],"b":1}\n')
        self.assertNotIn(b" ", raw)

    def test_duplicate_keys_rejected(self):
        self.failure("protocol_invalid", c.decode, raw_object([["a", 1], ["a", 2]]), 64)

    def test_unknown_and_missing_manifest_keys_rejected(self):
        value = manifest()
        extra = dict(value, unexpected=1)
        self.failure("protocol_invalid", c.manifest, extra)
        missing = dict(value)
        missing.pop("ciphertext_sha256")
        self.failure("protocol_invalid", c.manifest, missing)

    def test_boolean_is_not_a_valid_integer(self):
        self.failure("protocol_invalid", c.manifest, manifest(sequence=True, generation_id="hs1-%020d-%s" % (1, "b" * 32)))
        self.failure("protocol_invalid", c.manifest, manifest(ciphertext_bytes=True))

    def test_float_and_nonfinite_rejected(self):
        self.failure("protocol_invalid", c.manifest, manifest(ciphertext_bytes=4096.0))
        self.failure("protocol_invalid", c.decode, b'{"a": NaN}', 64)
        self.failure("protocol_invalid", c.decode, b'{"a": Infinity}', 64)

    def test_unsupported_version_and_schema_rejected(self):
        self.failure("protocol_invalid", c.manifest, manifest(version=2))
        self.failure("protocol_invalid", c.manifest, manifest(version="1"))
        self.failure("protocol_invalid", c.manifest, manifest(schema="other"))

    def test_timestamp_format_offsets_fractions_and_leap_seconds(self):
        for bad in ("2026-10-01T02:00:00+00:00", "2026-10-01T02:00:00.5Z", "2026-10-01T02:00:60Z",
                    "2026-02-30T02:00:00Z", "2026-10-01 02:00:00Z"):
            with self.subTest(value=bad):
                self.failure("clock_invalid", c.timestamp, bad)

    def test_generation_id_must_encode_the_sequence(self):
        self.failure("protocol_invalid", c.manifest, manifest(generation_id="hs1-%020d-%s" % (2, "b" * 32), sequence=1))
        self.failure("protocol_invalid", c.manifest, manifest(generation_id="hs1-1-%s" % ("b" * 32)))
        self.failure("protocol_invalid", c.manifest, manifest(generation_id="hs1-%020d-%s" % (1, "B" * 32)))

    def test_chronology_and_interval_bound(self):
        self.failure("clock_invalid", c.manifest, manifest(capture_completed_at="2026-10-01T01:59:59Z"))
        self.failure("clock_invalid", c.manifest, manifest(produced_at="2026-10-01T02:06:01Z"))
        self.failure("protocol_invalid", c.manifest, manifest(stream_id="A" * 32))

    def test_manifest_size_limit_enforced(self):
        self.failure("protocol_invalid", c.manifest, manifest(recipient_sha256="c" * 64, produced_at="2026-10-01T02:00:02Z", extra=None))
        big = raw_object([["a", "x" * 5000]])
        self.failure("limit_exceeded", c.decode, big, 100)

    def test_state_latest_consistency(self):
        self.failure("state_invalid", c.state, {"schema": "headscale-backup-collector-state", "version": 1,
                     "source_id": c.SOURCE, "stream_id": STREAM, "high_water_sequence": 3, "latest": None,
                     "last_wall_time": "2026-10-01T02:00:00Z"})
        self.failure("state_invalid", c.state, minimal_state(high_water_sequence=5, latest={
            "generation_id": "hs1-%020d-%s" % (1, "b" * 32), "sequence": 1, "capture_started_at": "2026-10-01T02:00:00Z",
            "accepted_at": "2026-10-01T02:00:01Z", "manifest_sha256": "a" * 64, "ciphertext_sha256": "b" * 64,
            "receipt_sha256": "c" * 64}))

    def test_receipt_requires_exact_canonical_manifest_digest(self):
        value = manifest()
        fields = {k: value[k] for k in c.MANIFEST_FIELDS if k not in ("schema", "archive_format", "encryption_format")}
        good = {**fields, "schema": "headscale-backup-collection", "manifest_sha256": c.digest(c.canonical(value)),
                "accepted_at": "2026-10-01T02:00:05Z", "capture_age_seconds_at_accept": 5,
                "transport": "ssh-pinned-host-key", "source_host_key_sha256": "SHA256:" + "A" * 43,
                "verification": "transport-and-digest", "decryption_verified": False}
        c.receipt(good, value)
        self.failure("receipt_invalid", c.receipt, dict(good, manifest_sha256="0" * 64), value)
        self.failure("receipt_invalid", c.receipt, dict(good, capture_age_seconds_at_accept=4), value)
        self.failure("protocol_invalid", c.receipt, dict(good, transport="scp"), value)

    def test_recipient_and_pin_shapes(self):
        for bad in ("age1", "AGE1" + "q" * 58, "age1" + "Q" * 58, "age1" + "q" * 57, "ssh-ed25519 AAA"):
            with self.subTest(value=bad):
                with self.assertRaises(c.Failure):
                    c.recipient(bad)
        for bad in ("SHA256:", "MD5:abc", "SHA256:short"):
            with self.subTest(value=bad):
                with self.assertRaises(c.Failure):
                    c.PIN(bad)

    def test_identifiers_and_redacted_messages(self):
        self.assertEqual(c.Failure("clock_invalid").code, "clock_invalid")
        self.assertEqual(c.Failure("private-secret-injection").code, "protocol_invalid")
        self.assertEqual(str(c.Failure("noise_changed")), "noise_changed")
        self.assertEqual(c.Failure("busy", 75).exit_code, 75)

    def test_anchors_registry_validation(self):
        base = {"schema": "headscale-backup-anchors", "version": 1, "source_id": c.SOURCE, "stream_id": STREAM}
        c.anchors({**base, "anchors": [], "incident_holds": []})
        held = {**base, "anchors": [], "incident_holds": [
            {"generation_id": "hs1-%020d-%s" % (1, "b" * 32), "ciphertext_sha256": "d" * 64, "approval_id": "HOLD-1"}]}
        c.anchors(held)
        broken = {**base, "anchors": [{"generation_id": "hs1-%020d-%s" % (1, "b" * 32), "ciphertext_sha256": "d" * 64,
                  "inspection_report_sha256": "e" * 64, "inspected_at": "2026-10-01T02:00:01Z",
                  "decryption_evidence": "age-authenticated-full-stream", "inspection_evidence": "sqlite-and-noise-payload",
                  "recovery_copy_verified": False, "approved_at": "2026-10-01T02:00:02Z", "approval_id": "A"}],
                  "incident_holds": []}
        self.failure("protocol_invalid", c.anchors, broken)

    def test_payload_length_bound_is_enforced(self):
        value = {"schema": "headscale-backup-payload", "version": 1, "source_id": c.SOURCE, "stream_id": STREAM,
                 "generation_id": "hs1-%020d-%s" % (1, "b" * 32), "sequence": 1,
                 "capture_started_at": "2026-10-01T02:00:00Z", "capture_completed_at": "2026-10-01T02:00:01Z",
                 "headscale_version": "0.29.3", "sqlite_library_version": "3.40.1",
                 "snapshot_method": "sqlite-online-backup", "noise_consistency": "unchanged-before-after",
                 "database": {"bytes": 1, "sha256": "0" * 64}, "noise_key": {"bytes": 1, "sha256": "0" * 64}}
        self.assertLessEqual(len(c.canonical(value)), 8192)
        c.payload(value)
        # Field-level rejection still precedes the length bound.
        self.failure("protocol_invalid", c.payload, dict(value, sqlite_library_version="3" + "." * 2 + "4.1"))
        # The serialized-length guard is enforced, mirroring manifest()'s 4096
        # byte bound. Every field is individually bounded, so oversize is
        # provoked through the serializer to exercise the guard itself.
        from unittest.mock import patch
        with patch.object(c, "canonical", lambda value: b"x" * 8193):
            self.failure("limit_exceeded", c.payload, value)

    def test_deadline_budget_never_resets(self):
        now = [100.0]
        deadline = c.Deadline(10, lambda: now[0])
        self.assertEqual(deadline.remaining(), 10)
        now[0] = 105.0
        child = deadline.child(100)
        self.assertLessEqual(child.remaining(), 5)
        now[0] = 111.0
        self.failure("deadline_exceeded", deadline.remaining)


if __name__ == "__main__":
    unittest.main()
