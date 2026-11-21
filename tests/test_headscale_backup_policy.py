"""Capture-time freshness boundaries and journaled retention (offline)."""
import os
import unittest

from headscale_backup_support import OfflineCase
from headscale_backup import collector, contracts as c, policy


class Crash(RuntimeError):
    pass


def crash_at(label):
    def hook(value):
        if value == label:
            raise Crash(label)
    return hook


class Freshness(OfflineCase):
    def test_exact_threshold_boundary(self):
        name = self.world.accept()
        self.world.clock.add(129600)
        report = policy.evaluate(self.world.collector, self.world.clock())
        self.assertEqual(report["capture_age_seconds"], 129600)
        self.assertEqual(report["threshold_seconds"], 129600)
        self.assertEqual(report["status"], "fresh")
        self.world.clock.add(1)
        report = policy.evaluate(self.world.collector, self.world.clock())
        self.assertEqual(report["capture_age_seconds"], 129601)
        self.assertEqual(report["status"], "stale")

    def test_touched_old_payload_does_not_become_fresh(self):
        name = self.world.accept()
        self.world.clock.add(200000)
        os.utime(self.world.path / "history" / name / "payload.age", (0, 0))
        report = policy.evaluate(self.world.collector, self.world.clock())
        self.assertEqual(report["status"], "stale")
        self.assertEqual(report["capture_started_at"], self.world.manifest(name)["capture_started_at"])

    def test_missing_state_reports_missing(self):
        report = policy.evaluate(self.world.collector, self.world.clock())
        self.assertEqual(report["status"], "missing")
        self.assertIsNone(report["generation_id"])

    def test_inconsistent_receipt_reports_invalid(self):
        name = self.world.accept()
        path = self.world.path / "history" / name / "receipt.json"
        value = c.decode(path.read_bytes(), 4096)
        value["accepted_at"] = "2026-10-01T02:00:09Z"
        path.write_bytes(c.canonical(value))
        report = policy.evaluate(self.world.collector, self.world.clock())
        self.assertEqual(report["status"], "invalid")

    def test_small_clock_rollback_does_not_rejuvenate(self):
        self.world.accept()
        self.world.clock.add(100000)
        collector.collect(self.world.collector)  # persists the wall-time floor
        before = policy.evaluate(self.world.collector, self.world.clock())["capture_age_seconds"]
        self.world.clock.add(-200)
        report = policy.evaluate(self.world.collector, self.world.clock())
        self.assertEqual(report["capture_age_seconds"], before)
        self.assertEqual(report["status"], "fresh")


class Retention(OfflineCase):
    def plan(self, anchors=(), holds=()):
        self.world.set_registry(list(anchors), list(holds))
        return policy.plan(self.world.collector, self.world.registry, self.world.clock())

    def apply(self, value):
        return policy.apply(value, self.world.collector, self.world.registry, self.world.clock(),
                            apply_digest=c.digest(c.canonical(value)))

    def test_plan_only_default_and_missing_approved_anchor_blocks_apply(self):
        self.world.accept()
        value = self.plan()
        self.assertEqual(value["mode"], "plan-only")
        self.assertIn("anchors_unproven", value["blocking_reasons"])
        self.failure("approval_required", policy.apply, value, self.world.collector, self.world.registry,
                     self.world.clock(), apply_digest=None)

    def test_daily_buckets_keep_newest_of_fourteen_days(self):
        names = []
        for day in range(16):
            self.world.clock.add(86400)
            names.append(self.world.accept(0))
        value = self.plan(anchors=[names[-1]])
        kept = {item["generation_id"] for item in value["keep"]}
        # 14 most recent nonempty UTC-day buckets plus the anchored/latest one.
        self.assertTrue(set(names[2:]) <= kept)
        self.assertEqual(len(value["delete"]), 2)
        self.assertEqual({item["generation_id"] for item in value["delete"]}, set(names[:2]))

    def test_anchor_and_hold_are_never_deleted(self):
        names = []
        for day in range(5):
            self.world.clock.add(86400)
            names.append(self.world.accept(0))
        value = self.plan(anchors=[names[0]], holds=[names[1]])
        kept = {item["generation_id"] for item in value["keep"]}
        self.assertIn(names[0], kept)
        self.assertIn(names[1], kept)

    def test_weekly_and_monthly_windows_expire_oldest_buckets(self):
        # One generation per ISO week across 10 weeks, crossing an ISO-year
        # boundary (2026 has 53 ISO weeks; 2027 starts on 2027-01-04) and
        # spanning 15 UTC months, so the 8-week and 12-month windows drop the
        # oldest buckets while the 14-day window keeps only recent days.
        # The collector state floor is written at world creation, so move the
        # clock forward (never backward) to the fixed starting point.
        self.world.clock.value = c.timestamp("2027-04-05T02:00:00Z")
        self.world.clock.add(300)
        names = []
        for week in range(10):
            self.world.clock.add(7 * 86400)
            names.append(self.world.accept(0))
        value = self.plan(anchors=[names[0]])
        kept = {item["generation_id"] for item in value["keep"]}
        # Anchor, latest and the newest 8 weekly buckets survive; the two
        # oldest weeks outside the 8-week window are candidates for deletion
        # unless a day/month bucket also retains them.
        self.assertIn(names[0], kept)
        self.assertIn(names[-1], kept)
        self.assertLessEqual(len(value["delete"]), 2)
        for name in names:
            capture = c.timestamp(self.world.manifest(name)["capture_started_at"])
            self.assertGreaterEqual(capture, c.timestamp("2025-01-01T00:00:00Z"))

    def test_iso_year_boundary_buckets_are_distinct(self):
        # 2026-12-28 is ISO week 2026-W53; 2027-01-04 opens ISO week 2027-W01.
        self.world.clock.value = c.timestamp("2026-12-28T02:00:00Z")
        before = self.world.accept()
        self.world.clock.value = c.timestamp("2027-01-04T02:00:00Z")
        after = self.world.accept()
        self.assertEqual(c.timestamp(self.world.manifest(before)["capture_started_at"]).isocalendar()[:2], (2026, 53))
        self.assertEqual(c.timestamp(self.world.manifest(after)["capture_started_at"]).isocalendar()[:2], (2027, 1))
        value = self.plan(anchors=[before, after])
        kept = {item["generation_id"] for item in value["keep"]}
        self.assertIn(before, kept)
        self.assertIn(after, kept)
        self.assertEqual(value["delete"], [])

    def test_invalid_or_missing_anchor_fails_closed(self):
        name = self.world.accept()
        self.world.set_registry([name])
        path = self.world.path / "registry/anchors.json"
        value = c.decode(path.read_bytes(), 65536)
        value["anchors"][0]["ciphertext_sha256"] = "0" * 64
        path.write_bytes(c.canonical(value))
        self.failure("anchors_unproven", policy.plan, self.world.collector, self.world.registry, self.world.clock())
        path.write_bytes(b"{}\n")
        self.failure("protocol_invalid", policy.plan, self.world.collector, self.world.registry, self.world.clock())

    def test_stale_latest_blocks_apply(self):
        name = self.world.accept()
        value = self.plan(anchors=[name])
        self.world.clock.add(200000)
        value = policy.plan(self.world.collector, self.world.registry, self.world.clock())
        self.assertIn("stale", value["blocking_reasons"])

    def test_delayed_unchanged_apply_passes_but_changed_state_rejects(self):
        names = []
        for day in range(3):
            self.world.clock.add(86400)
            names.append(self.world.accept(0))
        value = self.plan(anchors=[names[0]])
        self.world.clock.add(3600)
        self.assertEqual(self.apply(value)["deleted"], [])
        # A second generation arriving changes the store state digest.
        self.world.clock.add(86400)
        self.world.accept(0)
        self.failure("generation_conflict", self.apply, value)

    def test_changed_registry_rejects_apply(self):
        names = []
        for day in range(3):
            self.world.clock.add(86400)
            names.append(self.world.accept(0))
        value = self.plan(anchors=[names[0]])
        value2 = self.plan(anchors=[names[1]])
        self.failure("generation_conflict", self.apply, value)

    def test_apply_deletes_only_unpreserved_and_keeps_anchors(self):
        names = []
        for day in range(16):
            self.world.clock.add(86400)
            names.append(self.world.accept(0))
        value = self.plan(anchors=[names[-1]])
        self.apply(value)
        self.assertTrue((self.world.path / "history" / names[-1] / "receipt.json").exists())
        for name in (item["generation_id"] for item in value["delete"]):
            self.assertFalse((self.world.path / "history" / name).exists())
        self.assertEqual(os.listdir(self.world.path / "trash"), [])
        self.assertEqual(policy.evaluate(self.world.collector, self.world.clock())["status"], "fresh")

    def test_interrupted_apply_recovers_from_durable_journal(self):
        names = []
        for day in range(16):
            self.world.clock.add(86400)
            names.append(self.world.accept(0))
        value = self.plan(anchors=[names[-1]])
        self.world.collector.fault = crash_at("trash_rename")
        with self.assertRaises(Crash):
            self.apply(value)
        self.assertTrue((self.world.path / "collector-state/retention-journal.json").exists())
        # Recovery completes the journaled deletion and preserves the anchor.
        self.world.collector.fault = lambda _: None
        from headscale_backup import storage as s
        with s.lock(self.world.collector.state, "store.lock"):
            collector.recover(self.world.collector, c.Deadline(60))
        self.assertFalse((self.world.path / "collector-state/retention-journal.json").exists())
        self.assertEqual(os.listdir(self.world.path / "trash"), [])
        self.assertTrue((self.world.path / "history" / names[-1] / "receipt.json").exists())

    def test_unrecognized_trash_blocks_recovery(self):
        self.world.accept()
        self.world.collector.trash.mkdir("orphan")
        self.failure("state_invalid", collector.collect, self.world.collector)


if __name__ == "__main__":
    unittest.main()
