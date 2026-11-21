"""Capture-time freshness and explicitly approved, journaled local retention."""
from dataclasses import dataclass
import os

from . import contracts as c, storage as s
from .collector import floor, load_state, local_history, validate_latest, verify_generation


@dataclass
class Registry:
    directory: s.Dir
    name: str = "anchors.json"
    mode: int = 0o640

    def read(self):
        raw = self.directory.read(self.name, 65536, self.mode)
        return raw, c.anchors(c.decode(raw, 65536))


def evaluate(ctx, now, *, deadline=None):
    deadline = deadline or c.Deadline(15)
    report = {"schema": "headscale-backup-freshness", "version": 1, "evaluated_at": c.stamp(now),
              "source_id": c.SOURCE, "stream_id": ctx.stream, "generation_id": None,
              "capture_started_at": None, "accepted_at": None, "capture_age_seconds": None,
              "threshold_seconds": c.THRESHOLD, "status": "invalid", "reason": "state_invalid",
              "verification": "transport-and-digest", "decryption_verified": False}
    try:
        state = load_state(ctx)
        wall = floor(state, now)
        latest = state["latest"]
        if latest is None:
            report.update(status="missing", reason="missing")
            return report
        with s.Generation(ctx.history, latest["generation_id"], 0o700, 0o600, deadline,
                          collected=True, full_hash=False) as generation:
            verify_generation(ctx, generation)
            c.require(generation.summary() == latest, "state_invalid")
            age = int((wall - c.timestamp(latest["capture_started_at"])).total_seconds())
            c.require(age >= 0, "clock_invalid")
            report.update(generation_id=latest["generation_id"], capture_started_at=latest["capture_started_at"],
                          accepted_at=latest["accepted_at"], capture_age_seconds=age,
                          status="fresh" if age <= c.THRESHOLD else "stale",
                          reason="fresh" if age <= c.THRESHOLD else "stale")
    except c.Failure as error:
        report.update(reason=error.code)
    except OSError:
        report.update(reason="unsafe_file")
    return report


def entry(value):
    return {"generation_id": value["manifest"]["generation_id"], "manifest_sha256": value["manifest_sha256"],
            "ciphertext_sha256": value["manifest"]["ciphertext_sha256"], "receipt_sha256": value["receipt_sha256"]}


ENTRY_FIELDS = {"generation_id": c.GENERATION, "manifest_sha256": c.HASH, "ciphertext_sha256": c.HASH, "receipt_sha256": c.HASH}


def validate_plan(value):
    c.object_fields(value, {**c.BASE, "schema": c.literal("headscale-backup-retention-plan"),
                           "created_at": c.timestamp, "mode": c.literal("plan-only"),
                           "keep": c.array(lambda v: c.object_fields(v, ENTRY_FIELDS), 4096),
                           "delete": c.array(lambda v: c.object_fields(v, ENTRY_FIELDS), 4096),
                           "registry_sha256": c.HASH, "store_state_sha256": c.HASH,
                           "blocking_reasons": c.array(lambda v: c.require(v in c.ERRORS), 16)})
    ids = []
    for group in ("keep", "delete"):
        current = [v["generation_id"] for v in value[group]]
        c.require(current == sorted(set(current)))
        ids.extend(current)
    c.require(len(ids) == len(set(ids)) and len(ids) <= 4096)
    return value


def _plan(ctx, registry, now, deadline, *, created_at=None):
    state = load_state(ctx)
    history = local_history(ctx, deadline)
    validate_latest(state, history)
    c.require(not ctx.trash.entries(4096, deadline) and
              "retention-journal.json" not in ctx.state.entries(32), "state_invalid")
    raw, preservation = registry.read()
    c.require(preservation["stream_id"] == ctx.stream, "anchors_unproven")
    preserved = set()
    for item in preservation["anchors"] + preservation["incident_holds"]:
        name = item["generation_id"]
        c.require(name in history and history[name]["manifest"]["ciphertext_sha256"] == item["ciphertext_sha256"], "anchors_unproven")
        preserved.add(name)
    keep = set(preserved)
    if state["latest"]:
        keep.add(state["latest"]["generation_id"])
    values = list(history.values())
    for count, bucket in ((14, lambda date: date.date()),
                          (8, lambda date: date.isocalendar()[:2]),
                          (12, lambda date: (date.year, date.month))):
        buckets = {}
        for item in values:
            m = item["manifest"]
            key = bucket(c.timestamp(m["capture_started_at"]))
            if key not in buckets or m["sequence"] > buckets[key]["manifest"]["sequence"]:
                buckets[key] = item
        for key in sorted(buckets, reverse=True)[:count]:
            keep.add(buckets[key]["manifest"]["generation_id"])
    reasons = []
    if not preservation["anchors"]:
        reasons.append("anchors_unproven")
    health = evaluate(ctx, now, deadline=deadline)
    if health["status"] != "fresh":
        reasons.append(health["reason"])
    total = sum(v["manifest"]["ciphertext_bytes"] for v in values)
    if total > 8 * 1024**3:
        reasons.append("capacity_exceeded")
    return validate_plan({"schema": "headscale-backup-retention-plan", "version": 1, "source_id": c.SOURCE,
                          "stream_id": ctx.stream, "created_at": c.stamp(now) if created_at is None else created_at,
                          "mode": "plan-only", "keep": [entry(history[n]) for n in sorted(keep)],
                          "delete": [entry(history[n]) for n in sorted(set(history) - keep)],
                          "registry_sha256": c.digest(raw), "store_state_sha256": c.digest(c.canonical(state)),
                          "blocking_reasons": sorted(set(reasons))})


def plan(ctx, registry, now, *, deadline=None):
    deadline = deadline or c.Deadline(60)
    with s.lock(ctx.state, "store.lock"):
        # Planning never repairs, deletes, journals or updates freshness.
        return _plan(ctx, registry, now, deadline)


def _verify_entry(parent, expected, deadline, incomplete=False):
    name = expected["generation_id"]
    with parent.child(name, 0o700) as directory:
        mapping = {"manifest.json": ("manifest_sha256", 4096), "payload.age": ("ciphertext_sha256", c.MAX_CIPHER),
                   "receipt.json": ("receipt_sha256", 4096)}
        names = directory.entries(4, deadline)
        c.require(set(names) <= set(mapping) if incomplete else set(names) == set(mapping), "unsafe_file")
        for file in names:
            fd = directory.file(file)
            try:
                _, sha = s.hash_file(fd, mapping[file][1], deadline)
                c.require(sha == expected[mapping[file][0]], "digest_invalid")
            finally:
                os.close(fd)


def _delete_journal(ctx, journal, deadline):
    approved = journal["plan"]
    state = load_state(ctx)
    c.require(c.digest(c.canonical(state)) == approved["store_state_sha256"], "state_invalid")
    c.require(ctx.registry is not None, "anchors_unproven")
    raw, registry = ctx.registry.read()
    c.require(c.digest(raw) == approved["registry_sha256"] and registry["stream_id"] == ctx.stream, "anchors_unproven")
    keep = {v["generation_id"]: v for v in approved["keep"]}
    deletions = {v["generation_id"]: v for v in approved["delete"]}
    c.require(registry["anchors"] and not approved["blocking_reasons"], "anchors_unproven")
    c.require(state["latest"] is not None and state["latest"]["generation_id"] in keep, "state_invalid")
    for item in registry["anchors"] + registry["incident_holds"]:
        c.require(item["generation_id"] in keep and
                  keep[item["generation_id"]]["ciphertext_sha256"] == item["ciphertext_sha256"], "anchors_unproven")
    history_names = set(ctx.history.entries(4096, deadline))
    trash_names = set(ctx.trash.entries(4096, deadline))
    c.require(set(keep) <= history_names and history_names <= set(keep) | set(deletions)
              and trash_names <= set(deletions) and not history_names & trash_names, "state_invalid")
    # Full revalidation of ALL preserved content, including anchors, before
    # every destructive phase and after interruption. Not just size/mtime.
    for item in keep.values():
        _verify_entry(ctx.history, item, deadline)
    for name, item in deletions.items():
        if name in history_names:
            _verify_entry(ctx.history, item, deadline)
            s.rename(ctx.history, name, ctx.trash, name)
            ctx.fault("trash_rename")
            trash_names.add(name)
        if name in trash_names:
            _verify_entry(ctx.trash, item, deadline, incomplete=True)
            s.remove_generation(ctx.trash, name, 0o700, 0o600,
                                ("manifest.json", "payload.age", "receipt.json"), incomplete=True)
            ctx.fault("trash_unlink")
    ctx.state.unlink("retention-journal.json")
    ctx.fault("journal_clear")


def recover_trash(ctx, state, deadline):
    names = ctx.state.entries(32)
    if "retention-journal.json" not in names:
        c.require(not ctx.trash.entries(4096, deadline), "state_invalid")
        return
    raw = ctx.state.read("retention-journal.json", 2 * 1024 * 1024)
    journal = c.decode(raw, 2 * 1024 * 1024)
    c.object_fields(journal, {**c.BASE, "schema": c.literal("headscale-backup-retention-journal"),
                             "plan": validate_plan, "plan_sha256": c.HASH})
    c.require(journal["stream_id"] == ctx.stream and journal["plan"]["stream_id"] == ctx.stream
              and c.digest(c.canonical(journal["plan"])) == journal["plan_sha256"]
              and raw == c.canonical(journal), "state_invalid")
    _delete_journal(ctx, journal, deadline)


def apply(approved_plan, ctx, registry, now, *, apply_digest=None, deadline=None):
    deadline = deadline or c.Deadline(60)
    validate_plan(approved_plan)
    c.require(apply_digest is not None and apply_digest == c.digest(c.canonical(approved_plan)), "approval_required")
    with s.lock(ctx.state, "store.lock"):
        # Reuse validated original planning timestamp. Freshness is evaluated
        # at actual apply time; delayed unchanged plans can still match.
        c.require(c.timestamp(approved_plan["created_at"]) <= now, "clock_invalid")
        current = _plan(ctx, registry, now, deadline, created_at=approved_plan["created_at"])
        c.require(c.canonical(current) == c.canonical(approved_plan), "generation_conflict")
        c.require(not current["blocking_reasons"], "anchors_unproven")
        journal = {"schema": "headscale-backup-retention-journal", "version": 1, "source_id": c.SOURCE,
                   "stream_id": ctx.stream, "plan": current, "plan_sha256": apply_digest}
        ctx.state.write("retention-journal.json", c.canonical(journal))
        ctx.state.sync()  # Journal durable BEFORE rename or unlink.
        ctx.fault("journal")
        ctx.registry = registry
        _delete_journal(ctx, journal, deadline)
        return {"deleted": [v["generation_id"] for v in current["delete"]]}
