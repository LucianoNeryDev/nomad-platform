"""Immutable transport-and-digest receipts with durable replay high-water state."""
from dataclasses import dataclass
import hashlib
import os

from . import contracts as c, storage as s
from .process import read_line
from .producer import marker


@dataclass
class Context:
    history: s.Dir
    staging: s.Dir
    state: s.Dir
    trash: s.Dir
    stream: str
    fingerprint: str
    recipient_sha256: str
    transport: object = None
    now: object = c.utcnow
    fault: object = lambda _: None
    deadline: object = None
    registry: object = None


def load_state(ctx):
    try:
        marker(ctx.state, "collector", ctx.stream)
        raw = ctx.state.read("collection.json", 8192)
    except OSError:
        raise c.Failure("state_invalid") from None
    value = c.state(c.decode(raw, 8192))
    c.require(raw == c.canonical(value) and value["stream_id"] == ctx.stream, "state_invalid")
    return value


def floor(state, now):
    wall = c.timestamp(c.stamp(now))
    previous = c.timestamp(state["last_wall_time"])
    c.require((previous - wall).total_seconds() <= 300, "clock_invalid")
    return max(wall, previous)


def verify_generation(ctx, generation):
    m, r = generation.manifest, generation.receipt
    c.require(m["stream_id"] == ctx.stream and m["recipient_sha256"] == ctx.recipient_sha256
              and r["source_host_key_sha256"] == ctx.fingerprint, "receipt_invalid")


def local_history(ctx, deadline, *, full_hash=True):
    result, previous = {}, None
    for name in ctx.history.entries(4096, deadline):
        with s.Generation(ctx.history, name, 0o700, 0o600, deadline,
                          collected=True, full_hash=full_hash) as generation:
            verify_generation(ctx, generation)
            m = generation.manifest
            if previous:
                c.require(m["sequence"] > previous["sequence"] and
                          m["capture_started_at"] > previous["capture_started_at"], "state_invalid")
            result[name] = {"manifest": m, "receipt": generation.receipt, "summary": generation.summary(),
                            "manifest_sha256": c.digest(generation.raw), "receipt_sha256": c.digest(generation.receipt_raw)}
            previous = m
    return result


def validate_latest(state, history):
    latest = state["latest"]
    if latest:
        c.require(latest["generation_id"] in history and
                  latest == history[latest["generation_id"]]["summary"], "state_invalid")
    else:
        c.require(state["high_water_sequence"] == 0, "state_invalid")


def advance(ctx, state, item, now):
    m = item["manifest"]
    c.require(m["sequence"] > state["high_water_sequence"] and
              (state["latest"] is None or m["capture_started_at"] > state["latest"]["capture_started_at"]), "replay_rejected")
    state.update(high_water_sequence=m["sequence"], latest=item["summary"],
                 last_wall_time=c.stamp(max(floor(state, now), c.timestamp(item["receipt"]["accepted_at"]))))
    ctx.state.atomic("collection.json", c.canonical(state))


def recover(ctx, deadline):
    s.clean_transactions(ctx.state, {"initialized.json", "collection.json", "store.lock", "retention-journal.json", "retention-plan.json"})
    state = load_state(ctx)
    floor(state, ctx.now())
    # Retention has its own journal validation/recovery. Never ignore trash or
    # mutate history until interrupted approved deletion is resolved.
    from .policy import recover_trash
    recover_trash(ctx, state, deadline)
    s.recover_staging(ctx.staging, 0o700, 0o600, ("manifest.json", "payload.age", "receipt.json"), 4096, deadline)
    history = local_history(ctx, deadline)
    validate_latest(state, history)
    for item in history.values():
        if item["manifest"]["sequence"] > state["high_water_sequence"]:
            accepted = c.timestamp(item["receipt"]["accepted_at"])
            c.require(accepted <= floor(state, ctx.now()), "clock_invalid")
            advance(ctx, state, item, ctx.now())
    return state, history


def remote_time(manifest, accepted, state):
    start = c.timestamp(manifest["capture_started_at"])
    c.require(start <= accepted, "clock_invalid")
    for key in ("capture_completed_at", "produced_at"):
        c.require((c.timestamp(manifest[key]) - accepted).total_seconds() <= 300, "clock_invalid")
    c.require(manifest["sequence"] > state["high_water_sequence"] and
              (state["latest"] is None or manifest["capture_started_at"] > state["latest"]["capture_started_at"]), "replay_rejected")


def collect(ctx):
    deadline = ctx.deadline or c.Deadline(600)
    c.STREAM(ctx.stream)
    c.PIN(ctx.fingerprint)
    c.HASH(ctx.recipient_sha256)
    with s.lock(ctx.state, "store.lock"):
        state, history = recover(ctx, deadline)
        wall = floor(state, ctx.now())
        response = c.listing(ctx.transport.list(deadline), ctx.stream)
        c.require((c.timestamp(response["served_at"]) - wall).total_seconds() <= 300, "clock_invalid")
        advancing = []
        for value in response["generations"]:
            name = value["generation_id"]
            c.require(value["recipient_sha256"] == ctx.recipient_sha256)
            if name in history:
                c.require(value == history[name]["manifest"], "generation_conflict")
            else:
                c.require(value["sequence"] > state["high_water_sequence"], "replay_rejected")
                advancing.append(value)
        selected = advancing[-4:]
        total = sum(v["manifest"]["ciphertext_bytes"] for v in history.values())
        c.require(len(history) + len(selected) <= 4096, "capacity_exceeded")
        s.capacity(ctx.staging, sum(v["ciphertext_bytes"] for v in selected), total, 8 * 1024**3)
        accepted_ids = []
        for value in selected:
            remote_time(value, floor(state, ctx.now()), state)
            name, partial, published = value["generation_id"], "partial-" + value["generation_id"], False
            ctx.staging.mkdir(partial)
            try:
                with ctx.staging.child(partial, 0o700) as staging, ctx.transport.get(name, deadline) as process:
                    header = c.get_header(c.decode(read_line(process, 8192, deadline), 8192))
                    c.require(c.canonical(header) == c.canonical(value), "generation_conflict")
                    fd = staging.file("payload.age", 0o600, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
                    h, remaining = hashlib.sha256(), value["ciphertext_bytes"]
                    try:
                        while remaining:
                            deadline.remaining()
                            part = process.read(min(65536, remaining))
                            c.require(type(part) is bytes and 0 < len(part) <= remaining, "transport_failed")
                            s.write_all(fd, part, deadline)
                            h.update(part)
                            remaining -= len(part)
                        process.finish()  # requires exact EOF AND successful exit
                        c.require(h.hexdigest() == value["ciphertext_sha256"], "digest_invalid")
                        os.fsync(fd)
                        ctx.fault("payload_fsync")
                    finally:
                        os.close(fd)
                    accepted = c.timestamp(c.stamp(ctx.now()))
                    floor(state, accepted)
                    remote_time(value, accepted, state)
                    fields = {k: value[k] for k in c.MANIFEST_FIELDS if k not in ("schema", "archive_format", "encryption_format")}
                    receipt = c.receipt({**fields, "schema": "headscale-backup-collection",
                                         "manifest_sha256": c.digest(c.canonical(value)), "accepted_at": c.stamp(accepted),
                                         "capture_age_seconds_at_accept": int((accepted - c.timestamp(value["capture_started_at"])).total_seconds()),
                                         "transport": "ssh-pinned-host-key", "source_host_key_sha256": ctx.fingerprint,
                                         "verification": "transport-and-digest", "decryption_verified": False}, value)
                    staging.write("manifest.json", c.canonical(value))
                    ctx.fault("manifest_fsync")
                    staging.write("receipt.json", c.canonical(receipt))
                    ctx.fault("receipt_fsync")
                    staging.sync()
                    ctx.fault("directory_fsync")
                    s.rename(ctx.staging, partial, ctx.history, name)
                    published = True
                    ctx.fault("publish")
                with s.Generation(ctx.history, name, 0o700, 0o600, deadline, collected=True) as generation:
                    item = {"manifest": generation.manifest, "receipt": generation.receipt, "summary": generation.summary()}
                    advance(ctx, state, item, accepted)
                    history[name] = item
                ctx.fault("state")
                accepted_ids.append(name)
            finally:
                if not published:
                    s.remove_generation(ctx.staging, partial, 0o700, 0o600,
                                        ("manifest.json", "payload.age", "receipt.json"), incomplete=True)
        wall = floor(state, ctx.now())
        if c.stamp(wall) != state["last_wall_time"]:
            state["last_wall_time"] = c.stamp(wall)
            ctx.state.atomic("collection.json", c.canonical(state))
        from .policy import evaluate
        return {"accepted": accepted_ids, "skipped_earlier": len(advancing) - len(selected),
                "freshness": evaluate(ctx, ctx.now(), deadline=deadline)}
