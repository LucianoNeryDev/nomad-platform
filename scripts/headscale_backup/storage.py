"""Linux descriptor-relative storage. No recursive deletion or overwriting commits."""
import contextlib
import ctypes
import errno
import fcntl
import hashlib
import os
import re
import secrets
import stat

from . import contracts as c

FLAGS = os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK


def component(name):
    c.require(type(name) is str and re.fullmatch(r"[A-Za-z0-9._-]{1,128}", name)
              and name not in (".", ".."), "unsafe_file")


def checked(fd, uid, gid, mode, directory=False, device=None):
    info = os.fstat(fd)
    c.require((stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
              and info.st_uid == uid and info.st_gid == gid
              and stat.S_IMODE(info.st_mode) in (mode if isinstance(mode, tuple) else (mode,))
              and (directory or info.st_nlink == 1)
              and (device is None or info.st_dev == device), "unsafe_file")
    return info


def trusted_parent(path):
    """Production ancestry: each opened ancestor root-owned and non-writable."""
    c.require(type(path) is str and path.startswith("/") and "//" not in path, "unsafe_file")
    parts = path.split("/")[1:]
    for name in parts:
        component(name)
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | FLAGS)
    try:
        for name in parts[:-1]:
            new = os.open(name, os.O_RDONLY | os.O_DIRECTORY | FLAGS, dir_fd=fd)
            os.close(fd)
            fd = new
            info = os.fstat(fd)
            c.require(info.st_uid == 0 and not info.st_mode & 0o022, "unsafe_file")
        return fd, parts[-1]
    except BaseException:
        os.close(fd)
        raise


def trusted_file(path, uid=0, gid=0, mode=0o600, limit=8192):
    parent, name = trusted_parent(path)
    try:
        with Dir(parent, uid, gid, None, owned=False) as directory:
            return directory.read(name, limit, mode=mode)
    finally:
        os.close(parent)


def trusted_executable(path):
    parent, name = trusted_parent(path)
    try:
        fd = os.open(name, os.O_RDONLY | FLAGS, dir_fd=parent)
        try:
            info = os.fstat(fd)
            c.require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
                      and not info.st_mode & 0o022 and info.st_mode & 0o111, "unsafe_file")
        finally:
            os.close(fd)
    finally:
        os.close(parent)


class Dir:
    def __init__(self, fd, uid, gid, mode, *, owned=True, device=None):
        self.fd, self.uid, self.gid, self.mode, self.owned = fd, uid, gid, mode, owned
        try:
            info = os.fstat(fd) if mode is None else checked(fd, uid, gid, mode, True, device)
            self.device = info.st_dev
        except BaseException:
            if owned:
                os.close(fd)
            raise

    @classmethod
    def open(cls, path, uid, gid, mode, *, trusted=False):
        if trusted:
            parent, name = trusted_parent(path)
            try:
                fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | FLAGS, dir_fd=parent)
            finally:
                os.close(parent)
        else:  # Library-only synthetic contexts. Never production configuration.
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | FLAGS)
        return cls(fd, uid, gid, mode)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        if self.owned:
            os.close(self.fd)

    def child(self, name, mode, uid=None, gid=None):
        component(name)
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | FLAGS, dir_fd=self.fd)
        return Dir(fd, self.uid if uid is None else uid, self.gid if gid is None else gid,
                   mode, device=self.device)

    def mkdir(self, name, mode=0o700):
        component(name)
        os.mkdir(name, mode & 0o777, dir_fd=self.fd)
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | FLAGS, dir_fd=self.fd)
        try:
            info = checked(fd, self.uid, self.gid, (mode, mode | 0o2000), True, self.device)
            if stat.S_IMODE(info.st_mode) != mode:
                os.fchmod(fd, mode)
        finally:
            os.close(fd)
        with self.child(name, mode) as directory:
            directory.sync()
        self.sync()

    def entries(self, maximum, deadline=None):
        result = []
        with os.scandir(self.fd) as iterator:
            for item in iterator:
                if deadline:
                    deadline.remaining()
                c.require(len(result) < maximum, "limit_exceeded")
                component(item.name)
                result.append(item.name)
        return sorted(result)

    def file(self, name, mode=0o600, flags=os.O_RDONLY):
        component(name)
        creation_mode = mode[0] if isinstance(mode, tuple) else mode
        fd = os.open(name, flags | FLAGS, creation_mode, dir_fd=self.fd)
        try:
            checked(fd, self.uid, self.gid, mode, device=self.device)
            return fd
        except BaseException:
            os.close(fd)
            raise

    def read(self, name, maximum, mode=0o600):
        fd = self.file(name, mode)
        try:
            size = os.fstat(fd).st_size
            c.require(0 <= size <= maximum, "limit_exceeded")
            data = bytearray()
            while len(data) < size:
                part = os.read(fd, min(65536, size - len(data)))
                c.require(part, "unsafe_file")
                data.extend(part)
            c.require(not os.read(fd, 1), "unsafe_file")
            return bytes(data)
        finally:
            os.close(fd)

    def write(self, name, data, mode=0o600):
        fd = self.file(name, mode, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        try:
            write_all(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)

    def atomic(self, name, data):
        # Replacement is reserved for validated mutable state, never generations.
        temporary = "txn-" + secrets.token_hex(16)
        self.write(temporary, data)
        try:
            if name in self.entries(8192):
                existing = self.file(name)
                os.close(existing)
            os.replace(temporary, name, src_dir_fd=self.fd, dst_dir_fd=self.fd)
            self.sync()
        finally:
            if temporary in self.entries(8192):
                self.unlink(temporary)

    def sync(self):
        os.fsync(self.fd)

    def unlink(self, name, mode=0o600):
        fd = self.file(name, mode)
        try:
            opened, current = os.fstat(fd), os.stat(name, dir_fd=self.fd, follow_symlinks=False)
            c.require((opened.st_ino, opened.st_dev) == (current.st_ino, current.st_dev), "unsafe_file")
            os.unlink(name, dir_fd=self.fd)
        finally:
            os.close(fd)
        self.sync()


def write_all(fd, data, deadline=None):
    view = memoryview(data)
    while view:
        if deadline:
            deadline.remaining()
        count = os.write(fd, view)
        c.require(count > 0, "unsafe_file")
        view = view[count:]


def hash_file(fd, maximum, deadline):
    info = os.fstat(fd)
    c.require(0 < info.st_size <= maximum, "limit_exceeded")
    os.lseek(fd, 0, os.SEEK_SET)
    h = hashlib.sha256()
    total = 0
    while True:
        deadline.remaining()
        part = os.read(fd, 65536)
        if not part:
            break
        total += len(part)
        c.require(total <= maximum, "limit_exceeded")
        h.update(part)
    c.require(total == info.st_size, "unsafe_file")
    os.lseek(fd, 0, os.SEEK_SET)
    return total, h.hexdigest()


@contextlib.contextmanager
def lock(directory, name, mode=0o600):
    fd = directory.file(name, mode)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise c.Failure("busy", 75) from None
        yield fd
    finally:
        os.close(fd)


def rename(source, name, destination, target):
    """Linux renameat2(RENAME_NOREPLACE), fail closed if unavailable."""
    component(name)
    component(target)
    c.require(source.device == destination.device, "unsafe_file")
    library = ctypes.CDLL(None, use_errno=True)
    operation = getattr(library, "renameat2", None)
    c.require(operation is not None, "runtime_unsupported")
    operation.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    operation.restype = ctypes.c_int
    if operation(source.fd, name.encode("ascii"), destination.fd, target.encode("ascii"), 1):
        error = ctypes.get_errno()
        raise c.Failure("generation_conflict" if error == errno.EEXIST else "unsafe_file")
    destination.sync()
    source.sync()  # Both parents are part of cross-directory crash durability.


def remove_generation(parent, name, directory_mode, file_mode, allowed, *, incomplete=False):
    """Only named contract files, never recursive or symlink-following cleanup."""
    with parent.child(name, directory_mode) as directory:
        entries = directory.entries(len(allowed) + 1)
        c.require(set(entries) <= set(allowed) if incomplete else set(entries) == set(allowed), "unsafe_file")
        # Validate every opened file before removing any.
        for entry in entries:
            fd = directory.file(entry, file_mode)
            os.close(fd)
        for entry in entries:
            directory.unlink(entry, file_mode)
        info = os.fstat(directory.fd)
        current = os.stat(name, dir_fd=parent.fd, follow_symlinks=False)
        c.require((info.st_dev, info.st_ino) == (current.st_dev, current.st_ino), "unsafe_file")
        os.rmdir(name, dir_fd=parent.fd)
    parent.sync()


def recover_staging(staging, dir_mode, file_mode, allowed, maximum, deadline):
    for name in staging.entries(maximum, deadline):
        c.require(name.startswith("partial-"), "unsafe_file")
        c.GENERATION(name[8:])
        remove_generation(staging, name, dir_mode, file_mode, allowed, incomplete=True)


def capacity(directory, estimated, existing_bytes, quota):
    info = os.fstatvfs(directory.fd)
    c.require(existing_bytes + estimated <= quota and
              info.f_bavail * info.f_frsize >= estimated + 256 * 1024 * 1024, "capacity_exceeded")


class Generation:
    def __init__(self, parent, name, dir_mode, file_mode, deadline, *, collected=False, full_hash=True):
        c.GENERATION(name)
        self.directory = parent.child(name, dir_mode)
        self.fd = None
        try:
            expected = {"manifest.json", "payload.age"} | ({"receipt.json"} if collected else set())
            c.require(set(self.directory.entries(4, deadline)) == expected, "unsafe_file")
            self.raw = self.directory.read("manifest.json", 4096, file_mode)
            self.manifest = c.manifest(c.decode(self.raw, 4096))
            c.require(self.raw == c.canonical(self.manifest) and self.manifest["generation_id"] == name)
            self.fd = self.directory.file("payload.age", file_mode)
            c.require(os.fstat(self.fd).st_size == self.manifest["ciphertext_bytes"], "digest_invalid")
            if full_hash:
                size, sha = hash_file(self.fd, c.MAX_CIPHER, deadline)
                c.require(size == self.manifest["ciphertext_bytes"] and sha == self.manifest["ciphertext_sha256"], "digest_invalid")
            self.receipt = self.receipt_raw = None
            if collected:
                self.receipt_raw = self.directory.read("receipt.json", 4096, file_mode)
                self.receipt = c.receipt(c.decode(self.receipt_raw, 4096), self.manifest)
                c.require(self.receipt_raw == c.canonical(self.receipt), "receipt_invalid")
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
        self.directory.__exit__()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def summary(self):
        c.require(self.receipt is not None, "receipt_invalid")
        return {"generation_id": self.manifest["generation_id"], "sequence": self.manifest["sequence"],
                "capture_started_at": self.manifest["capture_started_at"], "accepted_at": self.receipt["accepted_at"],
                "manifest_sha256": c.digest(self.raw), "ciphertext_sha256": self.manifest["ciphertext_sha256"],
                "receipt_sha256": c.digest(self.receipt_raw)}


def clean_transactions(directory, allowed):
    for name in directory.entries(32):
        if re.fullmatch(r"txn-[0-9a-f]{32}", name):
            directory.unlink(name)
        else:
            c.require(name in allowed, "state_invalid")


def directory_bytes(directory, deadline):
    """Sum regular-file sizes for capacity accounting; never follows links."""
    total = 0
    for name in directory.entries(4096, deadline):
        fd = directory.file(name)
        try:
            total += os.fstat(fd).st_size
        finally:
            os.close(fd)
        deadline.remaining()
    return total
