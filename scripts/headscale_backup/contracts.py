"""Strict, bounded version-1 documents. Exceptions contain identifiers only."""
import datetime as dt
import hashlib
import json
import re
import time

SOURCE = "headscale-primary"
MAX_SEQUENCE = 9223372036854775807
MAX_CIPHER = 268435456
MAX_DB = 134217728
MAX_ARCHIVE = 135266304
THRESHOLD = 129600
ERRORS = frozenset("clock_invalid unsafe_file limit_exceeded snapshot_invalid noise_changed encryption_failed transport_failed host_key_rejected protocol_invalid generation_conflict replay_rejected receipt_invalid anchors_unproven busy runtime_unsupported state_invalid digest_invalid deadline_exceeded capacity_exceeded missing stale fresh approval_required interrupted".split())


class Failure(Exception):
    def __init__(self, code, exit_code=2):
        self.code = code if code in ERRORS else "protocol_invalid"
        self.exit_code = exit_code
        super().__init__(self.code)


def require(condition, code="protocol_invalid"):
    if not condition:
        raise Failure(code)


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                       allow_nan=False) + "\n").encode("ascii")


def digest(value):
    return hashlib.sha256(value).hexdigest()


def _pairs(items):
    result = {}
    for key, value in items:
        require(key not in result)
        result[key] = value
    return result


def decode(raw, limit):
    require(type(raw) is bytes and 0 < len(raw) <= limit, "limit_exceeded")
    try:
        require(not raw.startswith(b"\xef\xbb\xbf"))
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs,
                           parse_constant=lambda _: (_ for _ in ()).throw(Failure("protocol_invalid")))
        require(type(value) is dict)
        return value
    except (ValueError, UnicodeError, RecursionError):
        raise Failure("protocol_invalid") from None


def integer(low=0, high=MAX_SEQUENCE):
    return lambda v: require(type(v) is int and low <= v <= high)


def literal(expected):
    return lambda v: require(type(v) is type(expected) and v == expected)


def pattern(expression):
    return lambda v: require(type(v) is str and re.fullmatch(expression, v, flags=re.ASCII) is not None)


HASH = pattern(r"[0-9a-f]{64}")
STREAM = pattern(r"[0-9a-f]{32}")
GENERATION = pattern(r"hs1-[0-9]{20}-[0-9a-f]{32}")
PIN = pattern(r"SHA256:[A-Za-z0-9+/]{43}")
APPROVAL = pattern(r"[A-Za-z0-9._-]{1,64}")
PORT = integer(1, 65535)
USER = pattern(r"[a-z_][a-z0-9_-]{0,31}")


def timestamp(v):
    require(type(v) is str and re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", v, flags=re.ASCII) is not None, "clock_invalid")
    try:
        return dt.datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    except ValueError:
        raise Failure("clock_invalid") from None


def stamp(value):
    require(isinstance(value, dt.datetime) and value.tzinfo is not None, "clock_invalid")
    return value.astimezone(dt.timezone.utc).replace(microsecond=0).isoformat(timespec="seconds").replace("+00:00", "Z")


def object_fields(value, fields):
    require(type(value) is dict and set(value) == set(fields))
    for key, validator in fields.items():
        validator(value[key])
    return value


def array(validator, maximum):
    def check(v):
        require(type(v) is list and len(v) <= maximum, "limit_exceeded")
        for item in v:
            validator(item)
    return check


BASE = {"version": literal(1), "source_id": literal(SOURCE), "stream_id": STREAM}
IDENTITY = {**BASE, "generation_id": GENERATION, "sequence": integer(1)}
TIMES = {"capture_started_at": timestamp, "capture_completed_at": timestamp}
MANIFEST_FIELDS = {**IDENTITY, **TIMES, "schema": literal("headscale-backup-manifest"),
                   "produced_at": timestamp, "archive_format": literal("headscale-tar-v1"),
                   "encryption_format": literal("age-v1"), "recipient_sha256": HASH,
                   "ciphertext_bytes": integer(1, MAX_CIPHER), "ciphertext_sha256": HASH}


def identity(value):
    require(int(value["generation_id"][4:24]) == value["sequence"])


def chronology(value):
    start, end = (timestamp(value[k]) for k in TIMES)
    produced = timestamp(value.get("produced_at", value["capture_completed_at"]))
    require(start <= end <= produced and (produced - start).total_seconds() <= 300, "clock_invalid")


def manifest(value):
    object_fields(value, MANIFEST_FIELDS)
    identity(value)
    chronology(value)
    require(len(canonical(value)) <= 4096, "limit_exceeded")
    return value


def payload(value):
    object_fields(value, {**IDENTITY, **TIMES, "schema": literal("headscale-backup-payload"),
                         "headscale_version": literal("0.29.3"),
                         "sqlite_library_version": pattern(r"[0-9]+(?:\.[0-9]+){1,3}"),
                         "snapshot_method": literal("sqlite-online-backup"),
                         "noise_consistency": literal("unchanged-before-after"),
                         "database": lambda v: object_fields(v, {"bytes": integer(1, MAX_DB), "sha256": HASH}),
                         "noise_key": lambda v: object_fields(v, {"bytes": integer(1, 4096), "sha256": HASH})})
    require(len(value["sqlite_library_version"]) <= 32)
    identity(value)
    chronology(value)
    require(len(canonical(value)) <= 8192, "limit_exceeded")
    return value


def receipt(value, expected=None):
    fields = {k: v for k, v in MANIFEST_FIELDS.items() if k not in ("schema", "archive_format", "encryption_format")}
    object_fields(value, {**fields, "schema": literal("headscale-backup-collection"),
                         "manifest_sha256": HASH, "accepted_at": timestamp,
                         "capture_age_seconds_at_accept": integer(),
                         "transport": literal("ssh-pinned-host-key"), "source_host_key_sha256": PIN,
                         "verification": literal("transport-and-digest"), "decryption_verified": literal(False)})
    identity(value)
    chronology(value)
    age = int((timestamp(value["accepted_at"]) - timestamp(value["capture_started_at"])).total_seconds())
    require(age >= 0 and age == value["capture_age_seconds_at_accept"], "receipt_invalid")
    if expected is not None:
        require(all(value[k] == expected[k] for k in fields) and
                value["manifest_sha256"] == digest(canonical(expected)), "receipt_invalid")
    return value


LATEST_FIELDS = {"generation_id": GENERATION, "sequence": integer(1), "capture_started_at": timestamp,
                 "accepted_at": timestamp, "manifest_sha256": HASH, "ciphertext_sha256": HASH, "receipt_sha256": HASH}


def state(value):
    object_fields(value, {**BASE, "schema": literal("headscale-backup-collector-state"),
                         "high_water_sequence": integer(), "last_wall_time": timestamp,
                         "latest": lambda v: None if v is None else object_fields(v, LATEST_FIELDS)})
    if value["latest"] is None:
        require(value["high_water_sequence"] == 0, "state_invalid")
    else:
        identity(value["latest"])
        require(value["latest"]["sequence"] == value["high_water_sequence"], "state_invalid")
    return value


def listing(value, stream):
    object_fields(value, {**BASE, "schema": literal("headscale-backup-wire"), "operation": literal("list"),
                         "served_at": timestamp, "generations": array(manifest, 128)})
    require(value["stream_id"] == stream)
    previous = None
    for item in value["generations"]:
        require(item["stream_id"] == stream)
        if previous:
            require(item["sequence"] > previous["sequence"] and
                    item["capture_started_at"] > previous["capture_started_at"], "clock_invalid")
        previous = item
    return value


def get_header(value):
    object_fields(value, {"schema": literal("headscale-backup-wire"), "version": literal(1),
                         "operation": literal("get"), "manifest": manifest})
    return value["manifest"]


def anchors(value):
    common = {"generation_id": GENERATION, "ciphertext_sha256": HASH, "approval_id": APPROVAL}
    anchor = {**common, "inspection_report_sha256": HASH, "inspected_at": timestamp,
              "decryption_evidence": literal("age-authenticated-full-stream"),
              "inspection_evidence": literal("sqlite-and-noise-payload"),
              "recovery_copy_verified": literal(True), "approved_at": timestamp}
    object_fields(value, {**BASE, "schema": literal("headscale-backup-anchors"),
                         "anchors": array(lambda v: object_fields(v, anchor), 128),
                         "incident_holds": array(lambda v: object_fields(v, common), 128)})
    for key in ("anchors", "incident_holds"):
        require(len({v["generation_id"] for v in value[key]}) == len(value[key]))
    for item in value["anchors"]:
        require(timestamp(item["inspected_at"]) <= timestamp(item["approved_at"]))
    return value


def recipient(value):
    """Native age X25519 Bech32 recipient including checksum and 32-byte payload."""
    pattern(r"age1[023456789acdefghjklmnpqrstuvwxyz]{58}")(value)
    alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    numbers = [alphabet.index(c) for c in value[4:]]
    chk = 1
    for v in [ord(c) >> 5 for c in "age"] + [0] + [ord(c) & 31 for c in "age"] + numbers:
        top = chk >> 25
        chk = ((chk & 0x1ffffff) << 5) ^ v
        for i, g in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)):
            if (top >> i) & 1:
                chk ^= g
    require(chk == 1 and numbers[-7] & 15 == 0)
    return value


class Deadline:
    def __init__(self, seconds, monotonic=time.monotonic, end=None):
        self.clock = monotonic
        self.end = monotonic() + seconds if end is None else end

    def remaining(self):
        result = self.end - self.clock()
        require(result > 0, "deadline_exceeded")
        return result

    def child(self, seconds):
        return Deadline(seconds, self.clock, min(self.end, self.clock() + seconds))


def utcnow():
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
