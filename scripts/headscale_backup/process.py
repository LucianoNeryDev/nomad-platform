"""Bounded shell-free child I/O with one monotonic budget and redacted errors."""
import os
import selectors
import signal
import subprocess

from . import contracts as c
from .storage import write_all

ENV = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "HOME": "/nonexistent"}


class Child:
    def __init__(self, argv, deadline, error, *, input_pipe=False):
        self.deadline, self.error, self.stderr_bytes = deadline, error, 0
        try:
            self.process = subprocess.Popen(argv, stdin=subprocess.PIPE if input_pipe else subprocess.DEVNULL,
                                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV,
                                            cwd="/", start_new_session=True, close_fds=True)
        except OSError:
            raise c.Failure(error, 1) from None
        self.selector = selectors.DefaultSelector()
        for stream, label in ((self.process.stdout, "out"), (self.process.stderr, "err")):
            os.set_blocking(stream.fileno(), False)
            self.selector.register(stream, selectors.EVENT_READ, label)
        if input_pipe:
            os.set_blocking(self.process.stdin.fileno(), False)
        self.eof = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def close(self):
        if self.process.poll() is None:
            try:
                os.killpg(self.process.pid, signal.SIGTERM)
                self.process.wait(timeout=0.2)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                try:
                    os.killpg(self.process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                self.process.wait(timeout=2)
        self.selector.close()
        for stream in (self.process.stdin, self.process.stdout, self.process.stderr):
            if stream:
                stream.close()

    def _stderr(self, stream):
        part = os.read(stream.fileno(), 8193)
        self.stderr_bytes += len(part)
        c.require(self.stderr_bytes <= 8192, self.error)
        if not part:
            self.selector.unregister(stream)

    def read(self, maximum):
        c.require(maximum > 0)
        while not self.eof:
            events = self.selector.select(self.deadline.remaining())
            self.deadline.remaining()
            for key, _ in events:
                if key.data == "err":
                    self._stderr(key.fileobj)
                elif key.data == "out":
                    part = os.read(key.fd, maximum)
                    if not part:
                        self.selector.unregister(key.fileobj)
                        self.eof = True
                    return part
        return b""

    def finish(self):
        c.require(not self.read(1), self.error)
        while self.selector.get_map():
            for key, _ in self.selector.select(self.deadline.remaining()):
                self._stderr(key.fileobj)
        try:
            code = self.process.wait(timeout=self.deadline.remaining())
        except subprocess.TimeoutExpired:
            raise c.Failure(self.error, 1) from None
        c.require(code == 0, self.error)

    def encrypt(self, chunks, sink, maximum):
        """Multiplex input/output so a full pipe cannot defeat timeout or quota."""
        self.selector.register(self.process.stdin, selectors.EVENT_WRITE, "in")
        chunks, pending, finished, total = iter(chunks), b"", False, 0
        while self.selector.get_map():
            for key, _ in self.selector.select(self.deadline.remaining()):
                self.deadline.remaining()
                if key.data == "err":
                    self._stderr(key.fileobj)
                elif key.data == "out":
                    part = os.read(key.fd, 65536)
                    if not part:
                        self.selector.unregister(key.fileobj)
                        self.eof = True
                    else:
                        total += len(part)
                        c.require(total <= maximum, "limit_exceeded")
                        write_all(sink, part, self.deadline)
                else:
                    if not pending:
                        try:
                            pending = next(chunks)
                        except StopIteration:
                            self.selector.unregister(key.fileobj)
                            self.process.stdin.close()
                            finished = True
                            continue
                    try:
                        count = os.write(key.fd, pending)
                    except BrokenPipeError:
                        raise c.Failure(self.error, 1) from None
                    c.require(count > 0, self.error)
                    pending = pending[count:]
        c.require(finished and total > 0, self.error)
        self.finish()
        return total


def read_line(stream, maximum, deadline):
    # A byte at a time prevents consuming ciphertext after the header. Bounded
    # header lengths make this deliberately simple, and each read has a budget.
    result = bytearray()
    while len(result) < maximum:
        deadline.remaining()
        part = stream.read(1)
        c.require(part, "protocol_invalid")
        result.extend(part)
        if part == b"\n":
            return bytes(result)
    raise c.Failure("limit_exceeded")
