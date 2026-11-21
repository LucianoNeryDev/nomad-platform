"""Production SSH transport: one dedicated identity and one pinned host key."""
import base64
import contextlib
import hashlib
import ipaddress
import time

from . import contracts as c
from .process import Child, read_line


def known_host(address, port):
    """The host field OpenSSH writes to known_hosts for this address and port."""
    return address if port == 22 else f"[{address}]:{port}"


def pin(raw, address, fingerprint, port=22):
    c.PIN(fingerprint)
    c.PORT(port)
    try:
        ipaddress.IPv4Address(address)
        fields = raw.decode("ascii").strip().split(" ")
        c.require(len(fields) == 3 and fields[0] == known_host(address, port) and fields[1] == "ssh-ed25519", "host_key_rejected")
        blob = base64.b64decode(fields[2], validate=True)
        # Reject malformed key encodings rather than treating arbitrary bytes as
        # a reviewed pin. SSH string(type) + SSH string(32-byte key).
        c.require(len(blob) == 51 and blob[:19] == b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20", "host_key_rejected")
        calculated = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
        c.require(calculated == fingerprint, "host_key_rejected")
        return fingerprint
    except (ValueError, UnicodeError):
        raise c.Failure("host_key_rejected") from None


class SSH:
    def __init__(self, address, fingerprint, key_path, pin_path, stream, *, port=22, user="deploy",
                 executable="/usr/bin/ssh"):
        ipaddress.IPv4Address(address)
        c.PIN(fingerprint)
        c.STREAM(stream)
        c.PORT(port)
        c.USER(user)
        self.address, self.fingerprint, self.key_path, self.pin_path, self.stream = address, fingerprint, key_path, pin_path, stream
        self.port, self.user = port, user
        self.executable = executable

    def arguments(self, command):
        from .reader import request
        request(command)
        options = ("BatchMode=yes", "IdentitiesOnly=yes", "IdentityAgent=none", "StrictHostKeyChecking=yes",
                   "UpdateHostKeys=no", "GlobalKnownHostsFile=/dev/null", f"UserKnownHostsFile={self.pin_path}",
                   "HostKeyAlgorithms=ssh-ed25519", "PasswordAuthentication=no", "KbdInteractiveAuthentication=no",
                   "PreferredAuthentications=publickey", "ControlMaster=no", "ControlPath=none", "ControlPersist=no",
                   "ProxyCommand=none", "ProxyJump=none", "ClearAllForwardings=yes", "ForwardAgent=no",
                   "ForwardX11=no", "PermitLocalCommand=no", "LocalCommand=none", "RequestTTY=no",
                   "ConnectionAttempts=1", "ConnectTimeout=10", "ServerAliveInterval=10", "ServerAliveCountMax=1",
                   "CanonicalizeHostname=no", "VerifyHostKeyDNS=no", "LogLevel=ERROR")
        args = [self.executable, "-F", "/dev/null", "-T", "-p", str(self.port), "-i", self.key_path]
        for value in options:
            args.extend(("-o", value))
        return args + ["--", self.user + "@" + self.address, command]

    @contextlib.contextmanager
    def get(self, generation_id, deadline):
        c.GENERATION(generation_id)
        # No retry after any bytes: interrupted partial transfers cannot be
        # mistaken for a completed response. Neither operation retries; the
        # next hourly poll is the retry.
        with Child(self.arguments("HSB1 GET " + generation_id), deadline, "transport_failed") as process:
            yield process

    def list(self, deadline):
        # Deliberate deviation from the generic one-retry policy: OpenSSH
        # exposes no reliable class that separates transient connection loss
        # from a host-key, protocol or digest rejection, so a retry could mask a
        # pin rejection. Fail closed and rely on the next hourly poll.
        with Child(self.arguments("HSB1 LIST"), deadline.child(15), "transport_failed") as process:
            raw = read_line(process, 1048576, deadline)
            process.finish()
            return c.listing(c.decode(raw, 1048576), self.stream)
