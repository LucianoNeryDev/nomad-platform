"""End-to-end synthetic pipeline smoke (offline; never production paths)."""
import io
import os
import unittest

from headscale_backup_support import OfflineCase, RECIPIENT
from headscale_backup import collector, contracts as c, inspect as inspector, policy, reader


class Pipeline(OfflineCase):
    def test_full_synthetic_pipeline(self):
        # produce -> reader list/get -> collect -> freshness -> retention plan -> inspect
        produced = self.world.produce()
        listing_out = io.BytesIO()
        reader.serve(self.world.reader, "HSB1 LIST", listing_out, c.Deadline(15))
        listing = c.listing(c.decode(listing_out.getvalue(), 1048576), self.world.source.stream)
        self.assertEqual(listing["generations"][0]["generation_id"], produced)

        served = io.BytesIO()
        reader.serve(self.world.reader, "HSB1 GET " + produced, served, c.Deadline(180))
        header, body = served.getvalue().split(b"\n", 1)
        manifest_value = c.get_header(c.decode(header + b"\n", 8192))
        self.assertEqual(len(body), manifest_value["ciphertext_bytes"])

        accepted = collector.collect(self.world.collector)
        self.assertEqual(accepted["accepted"], [produced])
        self.assertEqual(accepted["freshness"]["status"], "fresh")

        self.world.set_registry([produced])
        retention = policy.plan(self.world.collector, self.world.registry, self.world.clock())
        self.assertEqual(retention["mode"], "plan-only")
        self.assertNotIn("anchors_unproven", retention["blocking_reasons"])

        # The synthetic payload is NOT authenticated ciphertext; inspection
        # proves structure only and must never claim decryption or restore.
        report = inspector.inspect(io.BytesIO(self.world.plaintext(produced)), self.world.manifest(produced),
                                   self.world.source.scratch, evidence_kind="synthetic")
        self.assertEqual(report["archive_structure"], "pass")
        self.assertEqual(report["sqlite_integrity"], "pass")
        self.assertFalse(report["decryption_verified"])
        self.assertFalse(report["restore_executed"])

    def test_reader_errors_go_to_stderr_channel_not_ciphertext(self):
        produced = self.world.produce()
        # A syntactically valid but nonexistent generation fails closed without
        # ever emitting a partial response on the ciphertext channel.
        other = produced[:25] + ("0" if produced[25] != "0" else "1") + produced[26:]
        output = io.BytesIO()
        with self.assertRaises(c.Failure) as caught:
            reader.serve(self.world.reader, "HSB1 GET " + other, output, c.Deadline(5))
        self.assertEqual(caught.exception.code, "unsafe_file")
        self.assertEqual(output.getvalue(), b"")


if __name__ == "__main__":
    unittest.main()
