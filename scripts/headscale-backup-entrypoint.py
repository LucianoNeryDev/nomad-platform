#!/usr/bin/python3
"""Installed root-owned bootstrap; validate import ancestry BEFORE importing."""
import os
import stat
import sys


def trusted(path, directory=False):
    parts = path.split("/")[1:]
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        for i, part in enumerate(parts):
            leaf = i == len(parts) - 1
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
            if not leaf or directory:
                flags |= os.O_DIRECTORY
            new = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = new
            info = os.fstat(fd)
            if info.st_uid != 0 or info.st_mode & 0o022 or (leaf and not directory and
                    (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1)):
                raise ValueError
    finally:
        os.close(fd)


try:
    if not sys.flags.isolated or sys.executable != os.path.realpath(sys.executable) \
            or not sys.executable.startswith("/usr/bin/python3"):
        raise ValueError
    trusted(sys.executable)
    trusted("/usr/local/libexec/headscale-backup")
    trusted("/usr/local/lib/headscale-backup/headscale_backup", directory=True)
    # All files imported by __init__/cli must pass before any package code runs.
    for name in ("__init__", "contracts", "storage", "archive", "process", "producer", "reader",
                 "transport", "collector", "policy", "inspect", "cli"):
        trusted("/usr/local/lib/headscale-backup/headscale_backup/" + name + ".py")
except Exception:
    os.write(2, b'{"code":"unsafe_file"}\n')
    sys.exit(2)
sys.path.insert(0, "/usr/local/lib/headscale-backup")
from headscale_backup.cli import main
sys.exit(main())
