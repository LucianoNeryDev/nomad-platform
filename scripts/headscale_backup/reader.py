"""Ciphertext-only fixed LIST/GET forced-command interface."""
import contextlib
from dataclasses import dataclass
import fcntl
import os
import select

from . import contracts as c, storage as s


def request(command):
    c.require(type(command) is str and command.isascii() and len(command) <= 128)
    if command == "HSB1 LIST":
        return "list", None
    prefix = "HSB1 GET "
    c.require(command.startswith(prefix))
    generation = command[len(prefix):]
    c.GENERATION(generation)
    return "get", generation


class FDOutput:
    def __init__(self, fd, deadline):
        self.fd, self.deadline = fd, deadline

    def write(self, value):
        flags = fcntl.fcntl(self.fd, fcntl.F_GETFL)
        fcntl.fcntl(self.fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)
        try:
            view = memoryview(value)
            while view:
                select.select([], [self.fd], [], self.deadline.remaining())
                self.deadline.remaining()
                try:
                    count = os.write(self.fd, view)
                except BlockingIOError:
                    continue
                c.require(count > 0, "transport_failed")
                view = view[count:]
            return len(value)
        finally:
            fcntl.fcntl(self.fd, fcntl.F_SETFL, flags)


@dataclass
class Context:
    generations: s.Dir
    slots: s.Dir
    stream: str
    now: object = c.utcnow
    dir_mode: int = 0o750
    file_mode: int = 0o640


@contextlib.contextmanager
def slot(directory):
    c.require(set(directory.entries(5)) == {f"slot-{i}.lock" for i in range(4)}, "unsafe_file")
    selected = None
    try:
        for i in range(4):
            fd = directory.file(f"slot-{i}.lock", 0o640)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                selected = fd
                break
            except BlockingIOError:
                os.close(fd)
        if selected is None:
            raise c.Failure("busy", 75)
        yield
    finally:
        if selected is not None:
            os.close(selected)


def serve(ctx, original_command, output, deadline=None):
    try:
        return _serve(ctx, original_command, output, deadline)
    except OSError:
        raise c.Failure("unsafe_file") from None


def _serve(ctx, original_command, output, deadline=None):
    operation, name = request(original_command)
    deadline = deadline or c.Deadline(15 if operation == "list" else 180)
    c.STREAM(ctx.stream)
    def write(raw):
        deadline.remaining()
        view = memoryview(raw)
        while view:
            count = output.write(view)
            c.require(type(count) is int and 0 < count <= len(view), "transport_failed")
            view = view[count:]
            deadline.remaining()
    with slot(ctx.slots):
        if operation == "list":
            values = []
            for entry in ctx.generations.entries(128, deadline):
                with s.Generation(ctx.generations, entry, ctx.dir_mode, ctx.file_mode, deadline, full_hash=False) as generation:
                    values.append(generation.manifest)
            value = {"schema": "headscale-backup-wire", "version": 1, "operation": "list",
                     "source_id": c.SOURCE, "stream_id": ctx.stream, "served_at": c.stamp(ctx.now()),
                     "generations": values}
            c.listing(value, ctx.stream)
            raw = c.canonical(value)
            c.require(len(raw) <= 1048576, "limit_exceeded")
            write(raw)
        else:
            # Both descriptors and full membership are validated before header.
            with s.Generation(ctx.generations, name, ctx.dir_mode, ctx.file_mode, deadline, full_hash=False) as generation:
                c.require(generation.manifest["stream_id"] == ctx.stream)
                write(c.canonical({"schema": "headscale-backup-wire", "version": 1,
                                   "operation": "get", "manifest": generation.manifest}))
                remaining = generation.manifest["ciphertext_bytes"]
                while remaining:
                    part = os.read(generation.fd, min(65536, remaining))
                    c.require(part, "unsafe_file")
                    remaining -= len(part)
                    write(part)
                c.require(not os.read(generation.fd, 1), "unsafe_file")
    return {"operation": operation}
