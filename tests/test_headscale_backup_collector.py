"""Collector acceptance, idempotence, replay, crash recovery (offline)."""
import os
import unittest

from headscale_backup_support import OfflineCase, manifest
from headscale_backup import collector, contracts as c, policy, storage as s


class Crash(RuntimeError):
    pass


class Collector(OfflineCase):
    def stored(self, name):
        return self.world.path / "history" / name

    def test_valid_commit_advances_state_and_freshness(self):
        name = self.world.accept()
        self.assertTrue((self.stored(name) / "receipt.json").exists())
        state = collector.load_state(self.world.collector)
        self.assertEqual(state["high_water_sequence"], 1)
        self.assertEqual(state["latest"]["generation_id"], name)
        self.assertEqual(policy.evaluate(self.world.collector, self.world.clock())["status"], "fresh")

    def test_duplicate_is_a_noop_and_receipt_is_immutable(self):
        name = self.world.accept()
        before = (self.stored(name) / "receipt.json").read_bytes()
        state_before = (self.world.path / "collector-state/collection.json").read_bytes()
        result = collector.collect(self.world.collector)
        self.assertEqual(result["accepted"], [])
        self.assertEqual((self.stored(name) / "receipt.json").read_bytes(), before)
        self.assertEqual((self.world.path / "collector-state/collection.json").read_bytes(), state_before)

    def test_conflicting_manifest_for_existing_id_fails(self):
        name = self.world.accept()
        original = self.world.transport.list_change
        self.world.transport.list_change = lambda value: _perturb(value, name)
        self.failure("generation_conflict", collector.collect, self.world.collector)

    def test_replay_below_high_water_fails_without_state_change(self):
        self.world.accept()
        state_before = (self.world.path / "collector-state/collection.json").read_bytes()
        fake = manifest(sequence=1, generation_id="hs1-%020d-%s" % (1, "e" * 32),
                        stream_id=self.world.source.stream, recipient_sha256=c.digest(self.world.source.recipient.encode()),
                        capture_started_at="2026-10-01T02:00:00Z", capture_completed_at="2026-10-01T02:00:01Z",
                        produced_at="2026-10-01T02:00:02Z")
        self.world.transport.list_change = lambda value: dict(value, generations=[fake])
        self.failure("replay_rejected", collector.collect, self.world.collector)
        self.assertEqual((self.world.path / "collector-state/collection.json").read_bytes(), state_before)

    def test_future_served_time_fails(self):
        self.world.produce()
        self.world.transport.list_change = lambda listing: dict(listing, served_at="2027-01-01T00:00:00Z")
        self.failure("clock_invalid", collector.collect, self.world.collector)

    def test_decreasing_capture_after_latest_fails(self):
        first = self.world.accept()
        self.world.produce()
        listing = self.world.transport.list_change
        def older(value):
            value = listing(value)
            mutated = dict(value["generations"][-1],
                           capture_started_at=self.world.manifest(first)["capture_started_at"],
                           capture_completed_at=self.world.manifest(first)["capture_started_at"],
                           produced_at=self.world.manifest(first)["capture_started_at"],
                           sequence=self.world.manifest(first)["sequence"] + 1,
                           generation_id="hs1-%020d-%s" % (self.world.manifest(first)["sequence"] + 1, "f" * 32))
            return dict(value, generations=[mutated])
        self.world.transport.list_change = older
        self.failure("replay_rejected", collector.collect, self.world.collector)

    def test_payload_digest_and_size_mismatch_rejected(self):
        self.world.produce()
        self.world.transport.wire_change = lambda raw: raw[:-1] + bytes([raw[-1] ^ 0xFF])
        self.failure("digest_invalid", collector.collect, self.world.collector)
        self.world.transport.wire_change = lambda raw: raw
        self.world.transport.wire_change = lambda raw: raw[:-3]
        self.failure("transport_failed", collector.collect, self.world.collector)
        self.world.transport.wire_change = lambda raw: raw + b"extra"
        self.failure("transport_failed", collector.collect, self.world.collector)

    def test_transport_process_failure_rejected(self):
        self.world.produce()
        self.world.transport.successful = False
        self.failure("transport_failed", collector.collect, self.world.collector)

    def test_newest_four_catchup_and_skipped_earlier(self):
        for _ in range(6):
            self.world.produce()
        result = collector.collect(self.world.collector)
        self.assertEqual(len(result["accepted"]), 4)
        self.assertEqual(result["skipped_earlier"], 2)
        state = collector.load_state(self.world.collector)
        self.assertEqual(state["high_water_sequence"], 6)
        self.assertEqual(sorted(os.listdir(self.world.path / "history")),
                         [self.world.manifest(n)["generation_id"] for n in sorted(os.listdir(self.world.path / "generations"))][2:])

    def test_intermediate_failure_preserves_committed_history(self):
        first = self.world.accept()
        self.world.produce()
        self.world.transport.wire_change = lambda raw: raw[:-1] + bytes([raw[-1] ^ 0x01])
        self.failure("digest_invalid", collector.collect, self.world.collector)
        self.assertTrue((self.stored(first) / "receipt.json").exists())
        self.assertEqual(collector.load_state(self.world.collector)["high_water_sequence"], 1)
        self.assertEqual(os.listdir(self.world.path / "collector-staging"), [])

    def test_crash_recovery_points_leave_no_partial_state(self):
        self.world.produce()
        for label in ("payload_fsync", "manifest_fsync", "receipt_fsync", "directory_fsync"):
            with self.subTest(label=label):
                self.world.collector.fault = _crash_at(label)
                with self.assertRaises(Crash):
                    collector.collect(self.world.collector)
                self.assertEqual(os.listdir(self.world.path / "collector-staging"), [])
                self.assertEqual(os.listdir(self.world.path / "history"), [])
                self.assertEqual(collector.load_state(self.world.collector)["high_water_sequence"], 0)
        # Crash after history publication but before state: recovered on restart.
        self.world.collector.fault = _crash_at("publish")
        with self.assertRaises(Crash):
            collector.collect(self.world.collector)
        self.world.collector.fault = lambda _: None
        self.assertEqual(len(os.listdir(self.world.path / "history")), 1)
        collector.collect(self.world.collector)
        self.assertEqual(collector.load_state(self.world.collector)["high_water_sequence"], 1)

    def test_initialized_state_loss_is_fatal(self):
        self.world.accept()
        (self.world.path / "collector-state/collection.json").unlink()
        self.failure("state_invalid", collector.collect, self.world.collector)

    def test_freshness_uses_capture_time_not_mtime(self):
        name = self.world.accept()
        path = self.stored(name) / "payload.age"
        old = 0
        os.utime(path, (old, old))
        self.assertEqual(policy.evaluate(self.world.collector, self.world.clock())["status"], "fresh")
        # Re-copying an unchanged old generation must not advance freshness.
        age_before = policy.evaluate(self.world.collector, self.world.clock())["capture_age_seconds"]
        collector.collect(self.world.collector)
        self.assertEqual(policy.evaluate(self.world.collector, self.world.clock())["capture_age_seconds"], age_before)


def _crash_at(label):
    def hook(value):
        if value == label:
            raise Crash(label)
    return hook


def _perturb(listing, name):
    value = dict(listing)
    value["generations"] = [dict(g) for g in listing["generations"]]
    for item in value["generations"]:
        if item["generation_id"] == name:
            item["ciphertext_sha256"] = "0" * 64
    return value


if __name__ == "__main__":
    unittest.main()
