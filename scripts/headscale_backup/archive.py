"""Exact bounded USTAR streaming, not a general-purpose extraction interface."""
import hashlib
import os
import sqlite3
import tarfile

from . import contracts as c
from .storage import write_all

MEMBERS = (("metadata.json", 8192), ("db.sqlite", c.MAX_DB), ("noise_private.key", 4096))


def chunks(metadata, database_fd, noise, deadline):
    raw = c.canonical(c.payload(metadata))
    size = os.fstat(database_fd).st_size
    c.require(0 < size <= c.MAX_DB and 0 < len(noise) <= 4096, "limit_exceeded")
    total = 0
    for name, length, source in (("metadata.json", len(raw), raw), ("db.sqlite", size, database_fd),
                                 ("noise_private.key", len(noise), noise)):
        header = tarfile.TarInfo(name)
        header.size, header.mode = length, 0o600
        header.mtime = int(c.timestamp(metadata["capture_started_at"]).timestamp())
        yield header.tobuf(format=tarfile.USTAR_FORMAT)
        total += 512 + length + (-length % 512)
        if type(source) is int:
            os.lseek(source, 0, os.SEEK_SET)
            remaining = length
            while remaining:
                deadline.remaining()
                part = os.read(source, min(65536, remaining))
                c.require(part, "snapshot_invalid")
                remaining -= len(part)
                yield part
        else:
            yield source
        yield bytes(-length % 512)
    c.require(total + 1024 <= c.MAX_ARCHIVE, "limit_exceeded")
    yield bytes(1024)


def integrity(connection, deadline, *, nodes=False):
    connection.set_progress_handler(lambda: 1 if deadline.clock() >= deadline.end else 0, 1000)
    try:
        c.require(connection.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "snapshot_invalid")
        count = None
        if nodes:
            count = connection.execute("SELECT COUNT(*) FROM nodes").fetchone()[0]
            c.integer()(count)
        deadline.remaining()
        return count
    except sqlite3.Error:
        raise c.Failure("snapshot_invalid", 1) from None


class BoundedInput:
    def __init__(self, source, deadline):
        self.source, self.deadline, self.total = source, deadline, 0

    def read(self, size, exact=True):
        result = bytearray()
        while len(result) < size:
            self.deadline.remaining()
            part = self.source.read(min(65536, size - len(result)))
            c.require(type(part) is bytes)
            self.total += len(part)
            c.require(self.total <= c.MAX_ARCHIVE, "limit_exceeded")
            if not part:
                c.require(not exact, "snapshot_invalid")
                break
            result.extend(part)
        return bytes(result)


def read_archive(source, expected, workspace, deadline):
    stream, metadata, noise_digest = BoundedInput(source, deadline), None, None
    for name, maximum in MEMBERS:
        raw = stream.read(512)
        try:
            info = tarfile.TarInfo.frombuf(raw, "ascii", "strict")
        except (tarfile.TarError, ValueError, UnicodeError):
            raise c.Failure("snapshot_invalid") from None
        c.require(raw[257:265] == b"ustar\x0000" and not any(raw[345:])
                  and info.name == name and info.type == tarfile.REGTYPE and info.mode == 0o600
                  and info.uid == 0 and info.gid == 0 and not info.uname and not info.gname
                  and not info.linkname and info.devmajor == 0 and info.devminor == 0
                  and 0 < info.size <= maximum, "snapshot_invalid")
        h, remaining, data = hashlib.sha256(), info.size, bytearray()
        fd = workspace.file("db.sqlite", 0o600, os.O_WRONLY | os.O_CREAT | os.O_EXCL) if name == "db.sqlite" else None
        try:
            while remaining:
                part = stream.read(min(65536, remaining))
                h.update(part)
                remaining -= len(part)
                if fd is not None:
                    write_all(fd, part, deadline)
                else:
                    data.extend(part)
            if fd is not None:
                os.fsync(fd)
        finally:
            if fd is not None:
                os.close(fd)
        c.require(not any(stream.read(-info.size % 512)), "snapshot_invalid")
        if name == "metadata.json":
            metadata = c.payload(c.decode(bytes(data), 8192))
            for key in c.IDENTITY | c.TIMES:
                c.require(metadata[key] == expected[key], "snapshot_invalid")
        else:
            description = metadata["database" if name == "db.sqlite" else "noise_key"]
            c.require(info.size == description["bytes"] and h.hexdigest() == description["sha256"], "digest_invalid")
            if name == "noise_private.key":
                noise_digest = h.hexdigest()
    c.require(not any(stream.read(1024)), "snapshot_invalid")
    while True:
        extra = stream.read(512, exact=False)
        if not extra:
            break
        c.require(len(extra) == 512 and not any(extra), "snapshot_invalid")
    c.require(noise_digest is not None, "snapshot_invalid")
    return metadata
