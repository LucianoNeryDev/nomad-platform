"""Producer capture, validation, publication, recovery and cleanup (offline)."""
import io
import os
import unittest

from headscale_backup_support import OfflineCase, World, write_generation
from headscale_backup import contracts as c, inspect as inspector, producer, storage as s


class Crash(RuntimeError):
    pass


def crash_at(label):
    def hook(value):
        if value == label:
            raise Crash(label)
    return hook


def reader(raw):
    return io.BytesIO(raw)


class Producer(OfflineCase):
    def test_wal_snapshot_integrity_and_content(self):
        self.world.db.execute("INSERT INTO nodes VALUES (2,'second')")
        self.world.db.commit()
        name = self.world.produce()
        result = inspector.inspect(reader(self.world.plaintext(name)), self.world.manifest(name),
                                   self.world.source.scratch, evidence_kind="synthetic")
        self.assertEqual(result["node_count"], 2)
        self.assertEqual(result["sqlite_integrity"], "pass")
        self.assertFalse(result["restore_executed"])

    def test_concurrent_write_during_capture_still_consistent(self):
        def hook(label):
            if label == "reservation":
                self.world.db.execute("INSERT INTO nodes VALUES (7,'concurrent')")
                self.world.db.commit()
        self.world.source.fault = hook
        name = self.world.produce()
        result = inspector.inspect(reader(self.world.plaintext(name)), self.world.manifest(name),
                                   self.world.source.scratch, evidence_kind="synthetic")
        self.assertGreaterEqual(result["node_count"], 1)

    def test_invalid_source_database_fails_closed(self):
        path = self.world.path / "live/db.sqlite"
        self.world.db.close()
        for suffix in ("-wal", "-shm"):
            leftover = self.world.path / ("live/db.sqlite" + suffix)
            if leftover.exists():
                os.remove(leftover)
        raw = bytearray(path.read_bytes())
        raw[:16] = b"X" * 16
        path.chmod(0o600)
        path.write_bytes(bytes(raw))
        self.failure("snapshot_invalid", producer.produce, self.world.source)
        self.assertEqual(self.world.source.generations.entries(4), [])

    def test_empty_and_oversized_noise_key_rejected(self):
        for payload in (b"", b"x" * 4097):
            with self.subTest(size=len(payload)):
                world = World()
                self.addCleanup(world.close)
                world.source.live.unlink("noise_private.key")
                world.source.live.write("noise_private.key", payload)
                self.failure("noise_changed", producer.produce, world.source)

    def test_noise_change_between_reads_is_detected(self):
        def rotate(label):
            if label == "snapshot":
                self.world.source.live.unlink("noise_private.key")
                self.world.source.live.write("noise_private.key", b"rotated")
        self.world.source.fault = rotate
        self.failure("noise_changed", producer.produce, self.world.source)
        self.assertEqual(self.world.source.generations.entries(4), [])

    def test_live_database_replacement_is_detected(self):
        def replace(label):
            if label == "snapshot":
                path = self.world.path / "live/db.sqlite"
                os.replace(path, path.with_suffix(".moved"))
                os.chmod(path.with_suffix(".moved"), 0o600)
                path.write_bytes(b"replacement")
                os.chmod(path, 0o600)
        self.world.source.fault = replace
        self.failure("snapshot_invalid", producer.produce, self.world.source)
        self.assertEqual(self.world.source.generations.entries(4), [])

    def test_large_clock_rollback_fails_closed(self):
        self.world.produce()
        self.world.clock.add(-301)
        self.failure("clock_invalid", producer.produce, self.world.source)

    def test_small_clock_step_preserves_the_persisted_floor(self):
        first = self.world.produce()
        floor = c.decode((self.world.path / "source-state/producer.json").read_bytes(), 4096)["last_wall_time"]
        # A backward step within 300s must not regress the stored wall time.
        self.world.clock.add(-60)
        with self.assertRaises(c.Failure) as caught:
            producer.produce(self.world.source)
        self.assertEqual(caught.exception.code, "clock_invalid")
        after = c.decode((self.world.path / "source-state/producer.json").read_bytes(), 4096)
        self.assertEqual(after["last_wall_time"], floor)
        self.assertEqual(after["last_capture_started_at"], self.world.manifest(first)["capture_started_at"])
        self.assertEqual(sorted(os.listdir(self.world.path / "generations")), [first])

    def test_small_backward_step_after_forward_progress_keeps_floor(self):
        self.world.produce()
        self.world.clock.add(120)
        self.world.produce()
        floor = c.decode((self.world.path / "source-state/producer.json").read_bytes(), 4096)["last_wall_time"]
        self.world.clock.add(-120)
        # max(now, floor) is the floor, which no longer exceeds the last
        # published capture start, so capture fails closed without a sequence
        # reservation and without regressing persisted state.
        self.failure("clock_invalid", producer.produce, self.world.source)
        after = c.decode((self.world.path / "source-state/producer.json").read_bytes(), 4096)
        self.assertEqual(after["last_wall_time"], floor)

    def test_reserved_unpublished_sequence_is_a_harmless_gap(self):
        self.world.produce()
        state_path = self.world.path / "source-state/producer.json"
        value = c.decode(state_path.read_bytes(), 4096)
        value.update(reserved_sequence=9)
        state_path.chmod(0o600)
        state_path.write_bytes(c.canonical(value))
        name = self.world.produce()
        self.assertEqual(self.world.manifest(name)["sequence"], 10)

    def test_existing_name_conflict_is_fatal(self):
        destination, source = self.world.source.generations, self.world.source.staging
        source.mkdir("partial-conflict")
        s.rename(source, "partial-conflict", destination, "partial-conflict")
        source.mkdir("partial-conflict")
        self.failure("generation_conflict", s.rename, source, "partial-conflict", destination, "partial-conflict")

    def test_staging_recovery_removes_only_recognized_incomplete(self):
        name = "partial-hs1-%020d-%s" % (1, "%032x" % 1)
        self.world.source.staging.mkdir(name, 0o2700)
        with self.world.source.staging.child(name, 0o2700) as partial:
            partial.write("manifest.json", b"{}", 0o600)
            partial.write("payload.age", b"x", 0o600)
        produced = self.world.produce()
        self.assertEqual(self.world.source.staging.entries(4), [])
        self.assertEqual(self.world.manifest(produced)["sequence"], 1)

    def test_foreign_staging_entry_blocks_capture(self):
        self.world.source.staging.mkdir("unrecognized")
        self.failure("unsafe_file", producer.produce, self.world.source)

    def test_capacity_quota_blocks_before_capture(self):
        last = None
        for sequence in range(1, 129):
            started = "2026-10-01T%02d:%02d:00Z" % divmod(sequence, 60)
            write_generation(self.world.source.generations, sequence, started)
            last = started
        state = {"schema": "headscale-backup-producer-state", "version": 1, "source_id": c.SOURCE,
                 "stream_id": self.world.source.stream, "reserved_sequence": 128, "published_sequence": 128,
                 "last_capture_started_at": last, "last_wall_time": last}
        self.world.source.state.unlink("producer.json")
        self.world.source.state.write("producer.json", c.canonical(state))
        self.failure("capacity_exceeded", producer.produce, self.world.source)

    def test_capacity_quota_and_free_space_are_checked(self):
        self.failure("capacity_exceeded", s.capacity, self.world.source.staging, 1024, 0, 0)
        self.failure("capacity_exceeded", s.capacity, self.world.source.staging, 10**15, 0, 10**16)

    def test_crash_points_never_publish_or_leak_staging(self):
        baseline = self.world.produce()
        for label in ("reservation", "snapshot", "ciphertext_fsync", "manifest_fsync"):
            with self.subTest(label=label):
                self.world.source.fault = crash_at(label)
                self.world.clock.add(1)
                with self.assertRaises(Crash):
                    producer.produce(self.world.source)
                self.assertEqual(self.world.source.staging.entries(4), [])
                self.assertEqual(sorted(os.listdir(self.world.path / "generations")), [baseline])
        # Publication is atomic: a crash after rename leaves a complete
        # generation, but state reconciliation happens on the next run.
        self.world.source.fault = crash_at("publish")
        self.world.clock.add(1)
        with self.assertRaises(Crash):
            producer.produce(self.world.source)
        self.world.source.fault = lambda _: None
        self.assertEqual(len(os.listdir(self.world.path / "generations")), 2)
        self.world.produce()
        self.assertEqual(len(os.listdir(self.world.path / "generations")), 3)

    def test_workspace_and_staging_are_empty_after_publication(self):
        self.world.produce()
        self.assertEqual(self.world.source.staging.entries(4), [])
        self.assertEqual(sorted(os.listdir(self.world.path / "scratch")), [])

    def test_source_state_is_canonical_and_monotonic(self):
        first = self.world.produce()
        second = self.world.produce()
        state = c.decode((self.world.path / "source-state/producer.json").read_bytes(), 4096)
        producer.producer_state(state, self.world.source.stream)
        self.assertEqual(state["published_sequence"], 2)
        self.assertEqual(state["last_capture_started_at"], self.world.manifest(second)["capture_started_at"])
        self.assertGreater(self.world.manifest(second)["capture_started_at"],
                           self.world.manifest(first)["capture_started_at"])


if __name__ == "__main__":
    unittest.main()
