"""Bounded online capture and public-recipient encryption, never decryption."""
from dataclasses import dataclass
import os
import secrets
import sqlite3

from . import archive, contracts as c, storage as s
from .process import Child


class Age:
    def __init__(self, executable="/usr/bin/age"):
        self.executable = executable

    def encrypt(self, plaintext, recipient, sink, deadline):
        c.recipient(recipient)
        with Child([self.executable, "--encrypt", "--recipient", recipient], deadline, "encryption_failed", input_pipe=True) as child:
            return child.encrypt(plaintext, sink, c.MAX_CIPHER)


@dataclass
class Context:
    generations: s.Dir
    staging: s.Dir
    state: s.Dir
    locks: s.Dir
    scratch: s.Dir
    live: s.Dir
    stream: str
    recipient: str
    encryption: object
    runtime_check: object
    now: object = c.utcnow
    fault: object = lambda _: None
    deadline: object = None
    live_file_mode: int = 0o600
    published_dir_mode: int = 0o750
    published_file_mode: int = 0o640
    stage_mode: int = 0o2700


def producer_state(value, stream):
    c.object_fields(value, {**c.BASE, "schema": c.literal("headscale-backup-producer-state"),
                           "reserved_sequence": c.integer(), "published_sequence": c.integer(),
                           "last_capture_started_at": lambda v: None if v is None else c.timestamp(v),
                           "last_wall_time": c.timestamp})
    c.require(value["stream_id"] == stream and value["published_sequence"] <= value["reserved_sequence"], "state_invalid")
    c.require((value["published_sequence"] == 0) == (value["last_capture_started_at"] is None), "state_invalid")
    return value


def marker(directory, role, stream):
    value = c.decode(directory.read("initialized.json", 1024), 1024)
    c.object_fields(value, {**c.BASE, "schema": c.literal("headscale-backup-initialization"), "role": c.literal(role)})
    c.require(value["stream_id"] == stream, "state_invalid")


def initialize(directory, role, stream, now):
    """Library/provisioning initialization, not a remote or runtime reset API."""
    c.STREAM(stream)
    c.require(not directory.entries(1), "state_invalid")
    base = {"source_id": c.SOURCE, "stream_id": stream, "version": 1, "last_wall_time": c.stamp(now)}
    if role == "source":
        value = {**base, "schema": "headscale-backup-producer-state", "reserved_sequence": 0,
                 "published_sequence": 0, "last_capture_started_at": None}
        name = "producer.json"
    else:
        c.require(role == "collector")
        value = {**base, "schema": "headscale-backup-collector-state", "high_water_sequence": 0, "latest": None}
        name = "collection.json"
    directory.write(name, c.canonical(value))
    directory.sync()
    directory.write("initialized.json", c.canonical({"schema": "headscale-backup-initialization", "version": 1,
                                                    "source_id": c.SOURCE, "stream_id": stream, "role": role}))
    directory.sync()


def floor(state, now):
    """Wall time, never below the persisted floor; >300s rollback fails closed."""
    wall = c.timestamp(c.stamp(now))
    previous = c.timestamp(state["last_wall_time"])
    c.require((previous - wall).total_seconds() <= 300, "clock_invalid")
    return max(wall, previous)


def noise(live, mode):
    fd = live.file("noise_private.key", mode)
    try:
        before = os.fstat(fd)
        c.require(0 < before.st_size <= 4096, "noise_changed")
        data = os.read(fd, 4097)
        after = os.fstat(fd)
        identity = lambda st: (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        c.require(len(data) == before.st_size and identity(before) == identity(after), "noise_changed")
        return data, identity(after)
    finally:
        os.close(fd)


def snapshot(live, workspace, mode, deadline):
    source_fd = live.file("db.sqlite", mode)
    target_fd = workspace.file("db.sqlite", 0o600, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    os.close(target_fd)
    source = destination = None
    try:
        identity = os.fstat(source_fd)
        c.require(0 < identity.st_size <= c.MAX_DB, "limit_exceeded")
        # Hold source directory and file descriptors; SQLite must see WAL beside
        # its source. mode=ro ONLY. No immutable=1 or writable fallback.
        source = sqlite3.connect(f"file:/proc/self/fd/{live.fd}/db.sqlite?mode=ro", uri=True, timeout=0.1)
        destination = sqlite3.connect(f"/proc/self/fd/{workspace.fd}/db.sqlite", timeout=0.1)
        def progress(status, remaining, total):
            deadline.remaining()
            c.require(total * source.execute("PRAGMA page_size").fetchone()[0] <= c.MAX_DB, "limit_exceeded")
        source.backup(destination, pages=256, progress=progress, sleep=0.01)
        destination.close()
        destination = None
        actual = os.stat("db.sqlite", dir_fd=live.fd, follow_symlinks=False)
        c.require((actual.st_dev, actual.st_ino) == (identity.st_dev, identity.st_ino), "snapshot_invalid")
        return identity.st_dev, identity.st_ino
    except sqlite3.Error:
        raise c.Failure("snapshot_invalid", 1) from None
    finally:
        if source:
            source.close()
        if destination:
            destination.close()
        os.close(source_fd)


def produce(ctx):
    deadline = ctx.deadline or c.Deadline(300)
    c.STREAM(ctx.stream)
    c.recipient(ctx.recipient)
    ctx.runtime_check()
    with s.lock(ctx.locks, "producer.lock"):
        marker(ctx.state, "source", ctx.stream)
        s.clean_transactions(ctx.state, {"initialized.json", "producer.json"})
        state = producer_state(c.decode(ctx.state.read("producer.json", 4096), 4096), ctx.stream)
        s.recover_staging(ctx.staging, (ctx.stage_mode, ctx.published_dir_mode), (0o600, ctx.published_file_mode),
                          ("manifest.json", "payload.age"), 128, deadline)
        names = ctx.generations.entries(128, deadline)
        total, last = 0, None
        for name in names:
            with s.Generation(ctx.generations, name, ctx.published_dir_mode, ctx.published_file_mode, deadline) as generation:
                value = generation.manifest
                c.require(value["stream_id"] == ctx.stream and value["sequence"] <= state["reserved_sequence"], "state_invalid")
                if last:
                    c.require(value["sequence"] > last["sequence"] and value["capture_started_at"] > last["capture_started_at"], "state_invalid")
                last = value
                total += value["ciphertext_bytes"]
        if last and last["sequence"] > state["published_sequence"]:
            state.update(published_sequence=last["sequence"], last_capture_started_at=last["capture_started_at"])
            ctx.state.atomic("producer.json", c.canonical(state))
        c.require(last is None or last["sequence"] == state["published_sequence"], "state_invalid")
        c.require(last is None or last["capture_started_at"] == state["last_capture_started_at"], "state_invalid")
        # Reserve worst-case space BEFORE plaintext. Recognized ciphertext
        # staging was safely removed above; anomalous staging blocks instead.
        # Staging bytes count toward the quota so a stale partial cannot hide
        # usage; nothing is deleted opportunistically to make room.
        c.require(len(names) < 128, "capacity_exceeded")
        staged = s.directory_bytes(ctx.staging, deadline)
        s.capacity(ctx.staging, c.MAX_CIPHER, total + staged, 4 * 1024**3)
        # Same rule as the collector: a rollback beyond 300s fails closed, and
        # a smaller backward step preserves the persisted floor instead of
        # regressing it. Capture starts are never synthesized to work around a
        # clock step; the strictly-increasing published-start rule below still
        # fails closed if a step backwards cannot produce an advancing capture.
        # floor() already guarantees no regression past the persisted wall
        # time (>300s rollback fails closed inside it). The published-capture
        # rule is the strictly increasing capture start, so a repeat capture in
        # the same second still fails closed.
        wall = c.stamp(floor(state, ctx.now()))
        c.require(wall >= state["last_wall_time"] and
                  (state["last_capture_started_at"] is None or wall > state["last_capture_started_at"]), "clock_invalid")
        sequence = state["reserved_sequence"] + 1
        c.integer(1)(sequence)
        state.update(reserved_sequence=sequence, last_wall_time=wall)
        ctx.state.atomic("producer.json", c.canonical(state))
        ctx.fault("reservation")
        generation_id = f"hs1-{sequence:020d}-{secrets.token_hex(16)}"
        partial = "partial-" + generation_id
        workspace_name = "capture-" + secrets.token_hex(16)
        ctx.scratch.mkdir(workspace_name)
        published, staging_created, stage_dir_mode, stage_file_mode = False, False, ctx.stage_mode, 0o600
        try:
            ctx.staging.mkdir(partial, ctx.stage_mode)
            staging_created = True
            with ctx.scratch.child(workspace_name, 0o700) as workspace, ctx.staging.child(partial, ctx.stage_mode) as staging:
                key, before = noise(ctx.live, ctx.live_file_mode)
                started = c.stamp(ctx.now())
                c.require(started >= wall and (state["last_capture_started_at"] is None or started > state["last_capture_started_at"]), "clock_invalid")
                db_identity = snapshot(ctx.live, workspace, ctx.live_file_mode, deadline.child(120))
                ctx.fault("snapshot")
                check = sqlite3.connect(f"file:/proc/self/fd/{workspace.fd}/db.sqlite?mode=ro", uri=True, timeout=0.1)
                try:
                    archive.integrity(check, deadline.child(30))
                finally:
                    check.close()
                after_key, after = noise(ctx.live, ctx.live_file_mode)
                c.require(key == after_key and before == after, "noise_changed")
                actual = os.stat("db.sqlite", dir_fd=ctx.live.fd, follow_symlinks=False)
                c.require(db_identity == (actual.st_dev, actual.st_ino), "snapshot_invalid")
                completed = c.stamp(ctx.now())
                database_fd = workspace.file("db.sqlite")
                cipher_fd = None
                try:
                    cipher_fd = staging.file("payload.age", 0o600, os.O_RDWR | os.O_CREAT | os.O_EXCL)
                    size, sha = s.hash_file(database_fd, c.MAX_DB, deadline)
                    metadata = {"schema": "headscale-backup-payload", "version": 1, "source_id": c.SOURCE,
                                "stream_id": ctx.stream, "generation_id": generation_id, "sequence": sequence,
                                "capture_started_at": started, "capture_completed_at": completed,
                                "headscale_version": "0.29.3", "sqlite_library_version": sqlite3.sqlite_version,
                                "snapshot_method": "sqlite-online-backup", "noise_consistency": "unchanged-before-after",
                                "database": {"bytes": size, "sha256": sha},
                                "noise_key": {"bytes": len(key), "sha256": c.digest(key)}}
                    ctx.encryption.encrypt(archive.chunks(metadata, database_fd, key, deadline), ctx.recipient,
                                           cipher_fd, deadline.child(120))
                    cipher_size, cipher_sha = s.hash_file(cipher_fd, c.MAX_CIPHER, deadline)
                    os.fsync(cipher_fd)
                    ctx.fault("ciphertext_fsync")
                    value = c.manifest({"schema": "headscale-backup-manifest", "version": 1, "source_id": c.SOURCE,
                                        "stream_id": ctx.stream, "generation_id": generation_id, "sequence": sequence,
                                        "capture_started_at": started, "capture_completed_at": completed,
                                        "produced_at": c.stamp(ctx.now()), "archive_format": "headscale-tar-v1",
                                        "encryption_format": "age-v1", "recipient_sha256": c.digest(ctx.recipient.encode("ascii")),
                                        "ciphertext_bytes": cipher_size, "ciphertext_sha256": cipher_sha})
                    staging.write("manifest.json", c.canonical(value))
                    ctx.fault("manifest_fsync")
                    # File modes transition only after all output is complete.
                    os.fchmod(cipher_fd, ctx.published_file_mode)
                    manifest_fd = staging.file("manifest.json")
                    try:
                        os.fchmod(manifest_fd, ctx.published_file_mode)
                        os.fsync(manifest_fd)
                    finally:
                        os.close(manifest_fd)
                    stage_file_mode = ctx.published_file_mode
                    os.fsync(cipher_fd)
                    os.fchmod(staging.fd, ctx.published_dir_mode)
                    stage_dir_mode = ctx.published_dir_mode
                    staging.sync()
                    s.rename(ctx.staging, partial, ctx.generations, generation_id)
                    published = True
                    ctx.fault("publish")
                    state.update(published_sequence=sequence, last_capture_started_at=started,
                                 last_wall_time=value["produced_at"])
                    ctx.state.atomic("producer.json", c.canonical(state))
                    ctx.fault("state")
                finally:
                    os.close(database_fd)
                    if cipher_fd is not None:
                        os.close(cipher_fd)
            return {"generation_id": generation_id, "source_capacity_warning": len(names) + 1 >= 103 or total + cipher_size >= int(4 * 1024**3 * .8)}
        finally:
            s.remove_generation(ctx.scratch, workspace_name, 0o700, 0o600,
                                ("db.sqlite", "db.sqlite-journal", "db.sqlite-wal", "db.sqlite-shm"), incomplete=True)
            if staging_created and not published:
                s.remove_generation(ctx.staging, partial, (0o2700, 0o750), (0o600, 0o640),
                                    ("manifest.json", "payload.age"), incomplete=True)
