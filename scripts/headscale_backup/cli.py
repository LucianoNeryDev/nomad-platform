"""Fixed production entrypoints. Library test injection is NOT a CLI option."""
import contextlib
import ctypes
import grp
import os
import pwd
import signal
import sys

from . import collector, contracts as c, inspect as inspector, policy, producer, reader, storage as s, transport
from .process import Child

SOURCE_ROOT = "/var/lib/headscale-backup-source"
COLLECTOR_ROOT = "/var/lib/headscale-backup-collector"
CONFIG_ROOT = "/etc/headscale-backup"
PACKAGE_ROOT = "/usr/local/lib/headscale-backup/headscale_backup"


def config(path, schema, fields, gid=0, mode=0o600):
    raw = s.trusted_file(path, gid=gid, mode=mode)
    value = c.decode(raw, 8192)
    c.object_fields(value, {**c.BASE, "schema": c.literal(schema), **fields})
    return value


def activation(stream, role):
    # The disabled provisioning role deliberately never writes this artifact.
    # A separate enablement review must supply it, INCLUDING notifier readiness.
    c.require(role in ("source", "collector"), "approval_required")
    gid, mode = (0, 0o600) if role == "source" else (grp.getgrnam("hsbackup").gr_gid, 0o640)
    # Root-only source approval cannot be read by hsbackup; collector approval
    # must be root-controlled but readable by exactly its runtime group.
    value = config(CONFIG_ROOT + "/activation-" + role + ".json", "headscale-backup-activation",
                   {"role": lambda v: c.require(type(v) is str and v == role, "approval_required"),
                    "installed_runtime_verified": c.literal(True),
                    "notifier_ready": c.literal(True), "approval_id": c.APPROVAL}, gid=gid, mode=mode)
    c.require(value["stream_id"] == stream, "approval_required")


def tmpfs(directory):
    buffer = ctypes.create_string_buffer(256)
    libc = ctypes.CDLL(None, use_errno=True)
    c.require(libc.fstatfs(directory.fd, ctypes.byref(buffer)) == 0, "runtime_unsupported")
    magic = ctypes.c_long.from_buffer(buffer).value
    c.require(magic == 0x01021994, "runtime_unsupported")
    # Runtime no-active-swap check, not merely a provisioning assertion.
    with open("/proc/swaps", "rb") as source:
        data = source.read(8193)
    c.require(len(data) <= 8192 and len(data.splitlines()) == 1, "runtime_unsupported")


def source_runtime(scratch):
    tmpfs(scratch)
    with Child(["/usr/bin/timedatectl", "show", "--property=NTPSynchronized", "--value"],
               c.Deadline(5), "clock_invalid") as process:
        data = bytearray()
        while True:
            part = process.read(16)
            if not part:
                break
            data.extend(part)
            c.require(len(data) <= 16, "clock_invalid")
        process.finish()
        c.require(bytes(data) == b"yes\n", "clock_invalid")


def code_trust():
    # Isolated mode is mandatory: writable cwd/env cannot shadow imports. The
    # interpreter is the kernel-resolved real path, not a symlink to trust.
    c.require(sys.flags.isolated == 1 and sys.executable == os.path.realpath(sys.executable)
              and sys.executable.startswith("/usr/bin/python3"), "runtime_unsupported")
    s.trusted_executable(sys.executable)
    for name in ("__init__", "contracts", "storage", "archive", "process", "producer", "reader",
                 "transport", "collector", "policy", "inspect", "cli"):
        parent, leaf = s.trusted_parent(PACKAGE_ROOT + "/" + name + ".py")
        try:
            with s.Dir(parent, 0, 0, None, owned=False) as directory:
                directory.read(leaf, 1024 * 1024, 0o644)
        finally:
            os.close(parent)


def _dispatch(arguments):
    c.require(arguments and arguments[0] in ("producer", "reader", "collector", "freshness", "retention", "inspector"))
    operation = arguments[0]
    apply_digest = None
    if operation == "retention" and len(arguments) == 3 and arguments[1] == "--apply":
        c.HASH(arguments[2])
        apply_digest = arguments[2]
    else:
        c.require(len(arguments) == 1)
    code_trust()
    with contextlib.ExitStack() as stack:
        def directory(path, uid, gid, mode):
            return stack.enter_context(s.Dir.open(path, uid, gid, mode, trusted=True))
        if operation in ("producer", "reader"):
            gid = grp.getgrnam("hsbackup-read").gr_gid
            root = directory(SOURCE_ROOT, 0, gid, 0o750)
            generations = stack.enter_context(root.child("generations", 0o750))
            if operation == "reader":
                value = config(CONFIG_ROOT + "/reader.json", "headscale-backup-reader-config", {}, gid, 0o640)
                slots = stack.enter_context(root.child("reader-slots", 0o750))
                command = os.environ.get("SSH_ORIGINAL_COMMAND", "")
                op, _ = reader.request(command)
                deadline = c.Deadline(15 if op == "list" else 180)
                reader.serve(reader.Context(generations, slots, value["stream_id"]), command, reader.FDOutput(1, deadline), deadline)
                return None, 0
            c.require(os.geteuid() == 0, "unsafe_file")
            value = config(CONFIG_ROOT + "/source/source.json", "headscale-backup-source-config", {"recipient": c.recipient})
            activation(value["stream_id"], "source")
            s.trusted_executable("/usr/bin/age")
            s.trusted_executable("/usr/bin/timedatectl")
            staging = stack.enter_context(root.child("staging", 0o2700))
            state = stack.enter_context(root.child("state", 0o700, gid=0))
            locks = stack.enter_context(root.child("locks", 0o700, gid=0))
            scratch = directory("/run/headscale-backup-plain", 0, 0, 0o700)
            headscale = pwd.getpwnam("headscale")
            live = directory("/var/lib/headscale", headscale.pw_uid, headscale.pw_gid, 0o700)
            result = producer.produce(producer.Context(generations, staging, state, locks, scratch, live,
                                      value["stream_id"], value["recipient"], producer.Age(), lambda: source_runtime(scratch)))
            if result.get("source_capacity_warning"):
                sys.stderr.write('{"warning":"source_capacity_80_percent"}\n')
            return result, 0
        if operation == "inspector":
            c.require(os.geteuid() == 0, "unsafe_file")
            scratch = directory("/run/headscale-backup-inspect", 0, 0, 0o700)
            tmpfs(scratch)
            expected = c.manifest(c.decode(scratch.read("expected-manifest.json", 4096), 4096))
            fd = scratch.file("input.tar")
            c.require(os.fstat(fd).st_size <= c.MAX_ARCHIVE, "limit_exceeded")
            with os.fdopen(fd, "rb") as plaintext:
                return inspector.inspect(plaintext, expected, scratch), 0
        user = pwd.getpwnam("hsbackup")
        c.require(os.geteuid() == user.pw_uid and os.getegid() == user.pw_gid
                  and set(os.getgroups()) <= {user.pw_gid}, "unsafe_file")
        value = config(CONFIG_ROOT + "/collector/collector.json", "headscale-backup-collector-config",
                       {"recipient_sha256": c.HASH, "source_address": c.pattern(r"[0-9.]{7,15}"),
                        "source_port": c.PORT, "source_user": c.USER,
                        "source_host_key_sha256": c.PIN}, user.pw_gid, 0o640)
        root = directory(COLLECTOR_ROOT, 0, user.pw_gid, 0o750)
        # Writable service-owned children under the immutable root parent.
        def store(name):
            return stack.enter_context(root.child(name, 0o700, uid=user.pw_uid, gid=user.pw_gid))
        anchors_dir = directory(CONFIG_ROOT, 0, user.pw_gid, 0o750)
        registry = policy.Registry(anchors_dir)
        ctx = collector.Context(store("history"), store("staging"), store("state"), store("trash"),
                                value["stream_id"], value["source_host_key_sha256"], value["recipient_sha256"], registry=registry)
        if operation == "freshness":
            report = policy.evaluate(ctx, c.utcnow())
            return report, 0 if report["status"] == "fresh" else 1
        activation(ctx.stream, "collector")
        if operation == "retention":
            if apply_digest:
                saved = c.decode(ctx.state.read("retention-plan.json", 2 * 1024 * 1024), 2 * 1024 * 1024)
                return policy.apply(saved, ctx, registry, c.utcnow(), apply_digest=apply_digest), 0
            result = policy.plan(ctx, registry, c.utcnow())
            with s.lock(ctx.state, "store.lock"):
                ctx.state.atomic("retention-plan.json", c.canonical(result))
            return result, 0
        s.trusted_executable("/usr/bin/ssh")
        key_path, pin_path = CONFIG_ROOT + "/collector/identity", CONFIG_ROOT + "/collector/known_hosts"
        key = s.trusted_file(key_path, gid=user.pw_gid, mode=0o640, limit=16384)
        c.require(key.startswith(b"-----BEGIN OPENSSH PRIVATE KEY-----\n"), "unsafe_file")
        pin_raw = s.trusted_file(pin_path, gid=user.pw_gid, mode=0o640, limit=4096)
        transport.pin(pin_raw, value["source_address"], ctx.fingerprint, value["source_port"])
        ctx.transport = transport.SSH(value["source_address"], ctx.fingerprint, key_path, pin_path, ctx.stream,
                                      port=value["source_port"], user=value["source_user"])
        result = collector.collect(ctx)
        return result, 0 if result["freshness"]["status"] == "fresh" else 1


def main(arguments=None):
    arguments = list(sys.argv[1:] if arguments is None else arguments)
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: (_ for _ in ()).throw(c.Failure("interrupted", 1)))
    reader_mode = arguments == ["reader"]
    try:
        report, code = _dispatch(arguments)
    except c.Failure as error:
        report, code = {"code": error.code}, error.exit_code
    except (OSError, ValueError, KeyError, RuntimeError):
        report, code = {"code": "unsafe_file"}, 2
    except Exception:
        report, code = {"code": "runtime_unsupported"}, 2
    if report is not None:
        # Reader errors go to stderr ONLY: stdout may already carry a response
        # header or ciphertext body. The wire error document is identifier-only
        # and never appended to the payload channel. Other entrypoints keep
        # their plain {"code": ...} status document on stdout.
        if reader_mode:
            sys.stderr.buffer.write(c.canonical(dict(
                report, schema="headscale-backup-wire", version=1, operation="error")))
        else:
            sys.stdout.buffer.write(c.canonical(report))
    return code
