"""NONCRYPTOGRAPHIC synthetic contexts; never installed or config-selectable."""
import contextlib
import datetime as dt
import io
import os
from pathlib import Path
import socket
import sqlite3
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from headscale_backup import collector, contracts as c, policy, producer, reader, storage as s

STREAM = "a" * 32
PIN = "SHA256:" + "A" * 43
PREFIX = b"NONCRYPTOGRAPHIC-TEST-FIXTURE\n"


def test_recipient():
    # Synthetic PUBLIC recipient encoding only, not an identity or crypto proof.
    data = [0] * 52
    chk = 1
    expanded = [ord(v) >> 5 for v in "age"] + [0] + [ord(v) & 31 for v in "age"]
    for value in expanded + data + [0] * 6:
        top = chk >> 25
        chk = ((chk & 0x1ffffff) << 5) ^ value
        for i, g in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)):
            if (top >> i) & 1:
                chk ^= g
    chk ^= 1
    alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    return "age1" + "".join(alphabet[v] for v in data + [(chk >> (5 * (5 - i))) & 31 for i in range(6)])


RECIPIENT = test_recipient()


class Clock:
    def __init__(self, value="2026-10-01T02:00:00Z"):
        self.value = c.timestamp(value)

    def __call__(self):
        return self.value

    def add(self, seconds):
        self.value += dt.timedelta(seconds=seconds)


class Noncryptographic:
    def encrypt(self, plaintext, recipient, sink, deadline):
        assert recipient == RECIPIENT
        s.write_all(sink, PREFIX, deadline)
        for part in plaintext:
            s.write_all(sink, part, deadline)


class Wire(io.BytesIO):
    def __init__(self, raw, successful=True):
        super().__init__(raw)
        self.successful = successful

    def finish(self):
        c.require(not self.read(1) and self.successful, "transport_failed")


class FakeTransport:
    def __init__(self, source):
        self.source = source
        self.list_change = lambda value: value
        self.wire_change = lambda raw: raw
        self.successful = True
        self.requests = []

    def list(self, deadline):
        output = io.BytesIO()
        reader.serve(self.source, "HSB1 LIST", output, deadline)
        self.requests.append("list")
        return self.list_change(c.decode(output.getvalue(), 1048576))

    @contextlib.contextmanager
    def get(self, generation, deadline):
        self.requests.append(generation)
        output = io.BytesIO()
        reader.serve(self.source, "HSB1 GET " + generation, output, deadline)
        with Wire(self.wire_change(output.getvalue()), self.successful) as wire:
            yield wire


class World:
    def __init__(self):
        self.stack = contextlib.ExitStack()
        # Ownership/mode checks assume the conventional 022 creation mask;
        # pin it so results do not depend on the caller's shell.
        self.stack.callback(os.umask, os.umask(0o022))
        self.path = Path(self.stack.enter_context(tempfile.TemporaryDirectory(prefix="hsb-test-")))
        self.clock = Clock()
        self.uid, self.gid = os.getuid(), os.getgid()
        def directory(name, mode=0o700):
            path = self.path / name
            path.mkdir(mode=mode)
            os.chmod(path, mode)
            return self.stack.enter_context(s.Dir.open(str(path), self.uid, self.gid, mode))
        self.source = producer.Context(directory("generations", 0o750), directory("source-staging", 0o2700),
                                       directory("source-state"), directory("locks"), directory("scratch"),
                                       directory("live"), STREAM, RECIPIENT, Noncryptographic(), lambda: None, self.clock)
        producer.initialize(self.source.state, "source", STREAM, self.clock())
        self.source.locks.write("producer.lock", b"")
        slots = directory("slots", 0o750)
        for i in range(4):
            slots.write(f"slot-{i}.lock", b"", 0o640)
        self.reader = reader.Context(self.source.generations, slots, STREAM, self.clock)
        self.transport = FakeTransport(self.reader)
        self.collector = collector.Context(directory("history"), directory("collector-staging"), directory("collector-state"),
                                           directory("trash"), STREAM, PIN, c.digest(RECIPIENT.encode()),
                                           self.transport, self.clock)
        producer.initialize(self.collector.state, "collector", STREAM, self.clock())
        self.collector.state.write("store.lock", b"")
        self.registry_dir = directory("registry")
        self.registry = policy.Registry(self.registry_dir)
        self.collector.registry = self.registry
        self.set_registry()
        self.db = sqlite3.connect(self.path / "live/db.sqlite")
        self.stack.callback(self.db.close)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("CREATE TABLE nodes(id INTEGER PRIMARY KEY, name TEXT)")
        self.db.execute("INSERT INTO nodes VALUES (1,'synthetic-node')")
        self.db.commit()
        os.chmod(self.path / "live/db.sqlite", 0o600)
        self.source.live.write("noise_private.key", b"synthetic-noise-not-a-real-key")

    def close(self):
        self.stack.close()

    def produce(self, advance=1):
        self.clock.add(advance)
        return producer.produce(self.source)["generation_id"]

    def accept(self, advance=1):
        name = self.produce(advance)
        collector.collect(self.collector)
        return name

    def manifest(self, name):
        return c.decode((self.path / "generations" / name / "manifest.json").read_bytes(), 4096)

    def plaintext(self, name):
        raw = (self.path / "generations" / name / "payload.age").read_bytes()
        assert raw.startswith(PREFIX)
        return raw[len(PREFIX):]

    def set_registry(self, anchor_names=(), hold_names=()):
        def base(name):
            return {"generation_id": name, "ciphertext_sha256": self.manifest(name)["ciphertext_sha256"], "approval_id": "SYNTHETIC-ONLY"}
        anchors = [{**base(n), "inspection_report_sha256": "b" * 64, "inspected_at": c.stamp(self.clock()),
                    "decryption_evidence": "age-authenticated-full-stream", "inspection_evidence": "sqlite-and-noise-payload",
                    "recovery_copy_verified": True, "approved_at": c.stamp(self.clock())} for n in anchor_names]
        value = {"schema": "headscale-backup-anchors", "version": 1, "source_id": c.SOURCE, "stream_id": STREAM,
                 "anchors": anchors, "incident_holds": [base(n) for n in hold_names]}
        # A synthetic registry is NOT operator approval or recovery evidence.
        path = self.path / "registry/anchors.json"
        path.write_bytes(c.canonical(value))
        path.chmod(0o640)


class OfflineCase(unittest.TestCase):
    def setUp(self):
        self.network = patch.object(socket, "create_connection", side_effect=AssertionError("offline network forbidden"))
        self.network.start()
        self.addCleanup(self.network.stop)
        self.sockets = patch.object(socket, "socket", side_effect=AssertionError("offline socket forbidden"))
        self.sockets.start()
        self.addCleanup(self.sockets.stop)
        self.world = World()
        self.addCleanup(self.world.close)

    def failure(self, code, function, *args, **kwargs):
        with self.assertRaises(c.Failure) as caught:
            function(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        self.assertNotIn("synthetic-noise", str(caught.exception))


def manifest(**overrides):
    """Shape-only builder; callers validate with c.manifest explicitly."""
    base = {"schema": "headscale-backup-manifest", "version": 1, "source_id": c.SOURCE, "stream_id": STREAM,
            "generation_id": "hs1-%020d-%s" % (1, "b" * 32), "sequence": 1,
            "capture_started_at": "2026-10-01T02:00:00Z", "capture_completed_at": "2026-10-01T02:00:01Z",
            "produced_at": "2026-10-01T02:00:02Z", "archive_format": "headscale-tar-v1",
            "encryption_format": "age-v1", "recipient_sha256": "c" * 64,
            "ciphertext_bytes": 4096, "ciphertext_sha256": "d" * 64}
    base.update(overrides)
    if "sequence" in overrides and "generation_id" not in overrides:
        base["generation_id"] = "hs1-%020d-%s" % (base["sequence"], "b" * 32)
    return base


def valid_manifest(**overrides):
    return c.manifest(manifest(**overrides))


def minimal_state(**overrides):
    base = {"schema": "headscale-backup-collector-state", "version": 1, "source_id": c.SOURCE, "stream_id": STREAM,
            "high_water_sequence": 0, "latest": None, "last_wall_time": "2026-10-01T02:00:00Z"}
    base.update(overrides)
    return base


def raw_object(pairs):
    import json as jsonlib
    return jsonlib.dumps(pairs).encode()


def payload_metadata(manifest_value, db_bytes, noise, *, headscale_version="0.29.3", sqlite_version="3.40.1"):
    return {"schema": "headscale-backup-payload", "version": 1, "source_id": c.SOURCE,
            "stream_id": manifest_value["stream_id"], "generation_id": manifest_value["generation_id"],
            "sequence": manifest_value["sequence"], "capture_started_at": manifest_value["capture_started_at"],
            "capture_completed_at": manifest_value["capture_completed_at"], "headscale_version": headscale_version,
            "sqlite_library_version": sqlite_version, "snapshot_method": "sqlite-online-backup",
            "noise_consistency": "unchanged-before-after",
            "database": {"bytes": len(db_bytes), "sha256": c.digest(db_bytes)},
            "noise_key": {"bytes": len(noise), "sha256": c.digest(noise)}}


def ustar(metadata, db_bytes, noise, *, fmt=tarfile.USTAR_FORMAT, trailer=True, pad=True,
          members=None, names=None):
    """Shape-only USTAR builder for rejection tests; NOT a restore/extract API."""
    parts = members if members is not None else [
        (names[0] if names else "metadata.json", c.canonical(metadata)),
        (names[1] if names else "db.sqlite", db_bytes),
        (names[2] if names else "noise_private.key", noise)]
    raw = bytearray()
    for name, data in parts:
        info = tarfile.TarInfo(name)
        info.size, info.mode = len(data), 0o600
        raw += info.tobuf(format=fmt)
        raw += data
        if pad:
            raw += bytes(-len(data) % 512)
    if trailer:
        raw += bytes(1024)
    return bytes(raw)


def db_bytes(rows=1):
    connection = sqlite3.connect(":memory:")
    try:
        connection.execute("CREATE TABLE nodes(id INTEGER PRIMARY KEY, name TEXT)")
        for index in range(rows):
            connection.execute("INSERT INTO nodes VALUES (?,?)", (index, "node-%d" % index))
        connection.commit()
        return connection.serialize()
    finally:
        connection.close()



def write_generation(directory, sequence, started, *, ciphertext=b"NONCRYPTOGRAPHIC-payload", dir_mode=0o750,
                     file_mode=0o640, stream=STREAM, manifest_overrides=None):
    """Publish a shape-valid source generation; bytes are NOT age ciphertext."""
    name = "hs1-%020d-%s" % (sequence, "%032x" % sequence)
    value = {"schema": "headscale-backup-manifest", "version": 1, "source_id": c.SOURCE, "stream_id": stream,
             "generation_id": name, "sequence": sequence, "capture_started_at": started,
             "capture_completed_at": started, "produced_at": started, "archive_format": "headscale-tar-v1",
             "encryption_format": "age-v1", "recipient_sha256": "c" * 64, "ciphertext_bytes": len(ciphertext),
             "ciphertext_sha256": c.digest(ciphertext)}
    value.update(manifest_overrides or {})
    directory.mkdir(name, dir_mode)
    with directory.child(name, dir_mode) as generation:
        generation.write("manifest.json", c.canonical(c.manifest(value)), file_mode)
        generation.write("payload.age", ciphertext, file_mode)
    return name


