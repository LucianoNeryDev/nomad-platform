"""Offline activation identities; simulated ownership is NOT installed-host proof."""
import contextlib
import os
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from headscale_backup_support import OfflineCase, PIN, RECIPIENT, STREAM
from headscale_backup import cli, contracts as c, policy, storage as s

HS_UID, HS_GID, READ_GID = 42420, 42421, 42422


class Activation(OfflineCase):
    def setUp(self):
        super().setUp()
        self.config_root = self.world.path / "activation-config"
        self.config_root.mkdir(mode=0o750)
        self.owners = {}
        self.opened = []
        self.real_fstat = os.fstat
        for seam in (patch.object(cli, "CONFIG_ROOT", str(self.config_root)),
                     patch.object(s, "trusted_parent", self.local_parent),
                     patch.object(s.os, "fstat", self.simulated_ownership),
                     patch.object(cli.grp, "getgrnam", self.group)):
            seam.start()
            self.addCleanup(seam.stop)

    def group(self, name):
        self.assertIn(name, ("hsbackup", "hsbackup-read"))
        return SimpleNamespace(gr_gid=HS_GID if name == "hsbackup" else READ_GID)

    def local_parent(self, path):
        # Only ancestry is injected: real trusted_file/Dir/checked still enforce
        # nofollow, regular singly-linked files, exact mode and simulated owner.
        self.assertEqual(os.path.dirname(path), str(self.config_root))
        self.opened.append(path)
        return os.open(str(self.config_root), os.O_RDONLY | os.O_DIRECTORY | s.FLAGS), os.path.basename(path)

    def simulated_ownership(self, fd):
        info = self.real_fstat(fd)
        owner = self.owners.get((info.st_dev, info.st_ino))
        if owner is None:
            return info
        fields = list(info)
        fields[4:6] = owner
        return os.stat_result(fields)

    def artifact(self, side, *, uid=0, gid=None, mode=None, legacy=False, **fields):
        value = {"schema": "headscale-backup-activation", "version": 1,
                 "source_id": c.SOURCE, "stream_id": STREAM, "role": side,
                 "installed_runtime_verified": True, "notifier_ready": True,
                 "approval_id": "NONCRYPTOGRAPHIC-TEST-ONLY"}
        value.update(fields)
        path = self.config_root / ("activation.json" if legacy else "activation-" + side + ".json")
        if path.exists():
            path.chmod(0o600)  # Allow the unprivileged fixture owner to replace a readonly case.
        path.write_bytes(c.canonical(value))
        path.chmod(mode if mode is not None else (0o600 if side == "source" else 0o640))
        info = path.stat()
        self.owners[(info.st_dev, info.st_ino)] = (uid, gid if gid is not None else (0 if side == "source" else HS_GID))
        return path

    @contextlib.contextmanager
    def identity(self, side):
        uid, gid = (0, 0) if side == "source" else (HS_UID, HS_GID)
        with patch.object(cli.os, "geteuid", return_value=uid), \
             patch.object(cli.os, "getegid", return_value=gid), \
             patch.object(cli.os, "getgroups", return_value=[gid]):
            yield

    def test_source_root_only_activation_is_accepted(self):
        path = self.artifact("source")
        with self.identity("source"):
            cli.activation(STREAM, "source")
        self.assertEqual(self.opened, [str(path)])

    def test_collector_group_readable_activation_is_accepted(self):
        path = self.artifact("collector")
        with self.identity("collector"):
            cli.activation(STREAM, "collector")
        self.assertEqual(self.opened, [str(path)])

    def test_collector_rejects_source_root_only_identity_rules(self):
        self.artifact("collector", gid=0, mode=0o600)
        with self.identity("collector"):
            self.failure("unsafe_file", cli.activation, STREAM, "collector")

    def test_source_rejects_collector_identity_rules(self):
        self.artifact("source", gid=HS_GID, mode=0o640)
        with self.identity("source"):
            self.failure("unsafe_file", cli.activation, STREAM, "source")

    def test_collector_rejects_inexact_modes(self):
        with self.identity("collector"):
            for mode in (0o600, 0o644, 0o660, 0o440, 0o4640):
                with self.subTest(mode=oct(mode)):
                    self.artifact("collector", mode=mode)
                    self.failure("unsafe_file", cli.activation, STREAM, "collector")

    def test_source_rejects_inexact_modes_or_ownership(self):
        with self.identity("source"):
            for uid, gid, mode in ((0, 0, 0o644), (0, 0, 0o660), (0, READ_GID, 0o600), (HS_UID, 0, 0o600)):
                with self.subTest(uid=uid, gid=gid, mode=oct(mode)):
                    self.artifact("source", uid=uid, gid=gid, mode=mode)
                    self.failure("unsafe_file", cli.activation, STREAM, "source")

    def test_collector_rejects_wrong_group_or_nonroot_owner(self):
        with self.identity("collector"):
            for uid, gid in ((0, 0), (0, READ_GID), (HS_UID, HS_GID), (1, HS_GID)):
                with self.subTest(uid=uid, gid=gid):
                    self.artifact("collector", uid=uid, gid=gid)
                    self.failure("unsafe_file", cli.activation, STREAM, "collector")

    def test_role_mismatch_requires_approval_on_both_sides(self):
        for side, other in (("source", "collector"), ("collector", "source")):
            with self.subTest(side=side), self.identity(side):
                self.artifact(side, role=other)
                self.failure("approval_required", cli.activation, STREAM, side)

    def test_unknown_requesting_role_never_opens_a_file(self):
        for role in ("reader", "retention", "../activation", ""):
            with self.subTest(role=role):
                self.failure("approval_required", cli.activation, STREAM, role)
        self.assertEqual(self.opened, [])

    def test_extra_activation_field_is_rejected(self):
        for side in ("source", "collector"):
            with self.subTest(side=side), self.identity(side):
                self.artifact(side, unexpected=True)
                self.failure("protocol_invalid", cli.activation, STREAM, side)

    def test_readiness_fields_remain_literal_true(self):
        for field in ("installed_runtime_verified", "notifier_ready"):
            for value in (False, 1, "true"):
                with self.subTest(field=field, value=value), self.identity("collector"):
                    self.artifact("collector", **{field: value})
                    self.failure("protocol_invalid", cli.activation, STREAM, "collector")

    def test_stream_mismatch_requires_approval(self):
        self.artifact("collector", stream_id="b" * 32)
        with self.identity("collector"):
            self.failure("approval_required", cli.activation, STREAM, "collector")

    def test_source_id_remains_required_and_exact(self):
        path = self.artifact("collector", source_id="another-source")
        with self.identity("collector"):
            self.failure("protocol_invalid", cli.activation, STREAM, "collector")
            value = c.decode(path.read_bytes(), 8192)
            del value["source_id"]
            path.write_bytes(c.canonical(value))
            self.failure("protocol_invalid", cli.activation, STREAM, "collector")

    def test_legacy_artifact_cannot_activate_either_side_and_is_not_consulted(self):
        for side in ("source", "collector"):
            with self.subTest(side=side), self.identity(side):
                legacy = self.artifact(side, legacy=True, gid=0, mode=0o600)
                self.opened.clear()
                with self.assertRaises(FileNotFoundError):
                    cli.activation(STREAM, side)
                self.assertEqual(self.opened, [str(self.config_root / ("activation-" + side + ".json"))])
                self.assertNotIn(str(legacy), self.opened)

    def test_legacy_artifact_does_not_override_valid_per_side_approval(self):
        for side in ("source", "collector"):
            with self.subTest(side=side), self.identity(side):
                self.artifact(side, legacy=True, notifier_ready=False)
                path = self.artifact(side)
                self.opened.clear()
                cli.activation(STREAM, side)
                self.assertEqual(self.opened, [str(path)])

    def test_other_side_artifact_is_not_a_fallback(self):
        for side, other in (("source", "collector"), ("collector", "source")):
            with self.subTest(side=side), self.identity(side):
                other_path = self.artifact(other)
                self.opened.clear()
                with self.assertRaises(FileNotFoundError):
                    cli.activation(STREAM, side)
                self.assertEqual(self.opened, [str(self.config_root / ("activation-" + side + ".json"))])
                other_path.unlink()

    def test_activation_rejects_symlinks_and_hardlinks(self):
        path = self.artifact("collector")
        alias = self.config_root / "alias.json"
        path.rename(alias)
        path.symlink_to(alias.name)
        with self.identity("collector"):
            with self.assertRaises(OSError):
                cli.activation(STREAM, "collector")
            path.unlink()
            os.link(alias, path)
            self.failure("unsafe_file", cli.activation, STREAM, "collector")

    @contextlib.contextmanager
    def runtime(self, side):
        # Inject installed directories/configs using the existing NONCRYPTOGRAPHIC
        # library contexts. Activation itself still uses real config/trusted_file.
        original_config = cli.config
        def config(path, schema, fields, gid=0, mode=0o600):
            if schema == "headscale-backup-activation":
                return original_config(path, schema, fields, gid, mode)
            self.assertIn(schema, ("headscale-backup-source-config", "headscale-backup-reader-config",
                                   "headscale-backup-collector-config"))
            return {"stream_id": STREAM, "recipient": RECIPIENT, "recipient_sha256": c.digest(RECIPIENT.encode()),
                    "source_address": "192.0.2.1", "source_port": 22, "source_user": "deploy",
                    "source_host_key_sha256": PIN}
        source_children = {"generations": self.world.source.generations, "reader-slots": self.world.reader.slots}
        stores = {name: getattr(self.world.collector, name) for name in ("history", "staging", "state", "trash")}
        def root(children):
            return SimpleNamespace(child=lambda name, *args, **kwargs: contextlib.nullcontext(children[name]))
        roots = {cli.SOURCE_ROOT: root(source_children), cli.COLLECTOR_ROOT: root(stores),
                 cli.CONFIG_ROOT: self.world.registry_dir}
        with self.identity(side), patch.object(cli, "code_trust"), \
             patch.object(c, "utcnow", self.world.clock), \
             patch.object(cli, "config", side_effect=config), \
             patch.object(s.Dir, "open", side_effect=lambda path, *args, **kwargs: contextlib.nullcontext(roots[path])), \
             patch.object(cli.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=HS_UID, pw_gid=HS_GID)):
            yield

    def test_source_dispatch_reads_source_approval_before_producing(self):
        path = self.artifact("source")
        with self.runtime("source"), patch.object(s, "trusted_executable", side_effect=c.Failure("runtime_unsupported")) as executable:
            self.failure("runtime_unsupported", cli._dispatch, ["producer"])
        executable.assert_called_once_with("/usr/bin/age")
        self.assertEqual(self.opened, [str(path)])

    def test_collector_dispatch_reads_collector_approval_before_transport(self):
        path = self.artifact("collector")
        with self.runtime("collector"), patch.object(s, "trusted_executable", side_effect=c.Failure("runtime_unsupported")) as executable:
            self.failure("runtime_unsupported", cli._dispatch, ["collector"])
        executable.assert_called_once_with("/usr/bin/ssh")
        self.assertEqual(self.opened, [str(path)])

    def test_cli_retention_plan_and_apply_require_activation(self):
        for arguments in (["retention"], ["retention", "--apply", "c" * 64]):
            with self.subTest(arguments=arguments), self.runtime("collector"), \
                 patch.object(policy, "plan") as plan, patch.object(policy, "apply") as apply:
                with self.assertRaises(FileNotFoundError):
                    cli._dispatch(arguments)
                plan.assert_not_called()
                apply.assert_not_called()

    def test_cli_retention_plans_with_collector_approval(self):
        path = self.artifact("collector")
        with self.runtime("collector"):
            report, code = cli._dispatch(["retention"])
        self.assertEqual((report["mode"], code), ("plan-only", 0))
        saved = c.decode(self.world.collector.state.read("retention-plan.json", 2 * 1024 * 1024), 2 * 1024 * 1024)
        self.assertEqual(saved, report)
        self.assertEqual(self.opened, [str(path)])

    def test_library_retention_plan_needs_no_activation(self):
        report = policy.plan(self.world.collector, self.world.registry, self.world.clock())
        self.assertEqual(report["mode"], "plan-only")
        self.assertEqual(self.opened, [])

    def test_freshness_returns_before_activation(self):
        with self.runtime("collector"), patch.object(cli, "activation", side_effect=AssertionError("freshness must not activate")) as activation:
            report, code = cli._dispatch(["freshness"])
        self.assertEqual((report["status"], code), ("missing", 1))
        activation.assert_not_called()

    def test_reader_returns_before_activation(self):
        with self.runtime("source"), patch.dict(os.environ, {"SSH_ORIGINAL_COMMAND": "HSB1 LIST"}), \
             patch.object(cli, "activation", side_effect=AssertionError("reader must not activate")) as activation, \
             patch.object(cli.reader, "serve") as serve:
            self.assertEqual(cli._dispatch(["reader"]), (None, 0))
        serve.assert_called_once()
        activation.assert_not_called()


if __name__ == "__main__":
    unittest.main()
