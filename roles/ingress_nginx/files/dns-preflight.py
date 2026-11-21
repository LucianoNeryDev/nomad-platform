#!/usr/bin/env python3
"""Fail closed unless public DNS is exactly this host's HTTP-01 answer.

Do not use getent ahosts for this. glibc getaddrinfo applies AI_ADDRCONFIG, so
an IPv4-only host can omit an AAAA that is published. This script queries the
system resolver for type A and type AAAA explicitly. A query error is not
treated as "no AAAA".
"""

from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import os
import secrets
import socket
import struct
import sys
from pathlib import Path


class DnsError(Exception):
    pass


def classify(text: str, expected_ipv4: str, expected_ipv6: str, allow_aaaa: bool) -> dict:
    v4: set[str] = set()
    v6: set[str] = set()
    for line in text.splitlines():
        parts = line.split()
        if not parts:
            continue
        try:
            parsed = ipaddress.ip_address(parts[0])
        except ValueError:
            continue
        if parsed.version == 4:
            v4.add(str(parsed))
        else:
            v6.add(parsed.compressed)

    try:
        want_v4 = str(ipaddress.ip_address(expected_ipv4))
    except ValueError:
        return _result(v4, v6, False, False, "expected IPv4 is not an address")

    want_v6 = ""
    if expected_ipv6 and expected_ipv6 != "none":
        try:
            want_v6 = ipaddress.ip_address(expected_ipv6).compressed
        except ValueError:
            return _result(v4, v6, False, False, "expected IPv6 is not an address")

    ok_v4 = v4 == {want_v4}
    if allow_aaaa:
        ok_v6 = bool(want_v6) and v6 == {want_v6}
        v6_reason = "AAAA must be exactly the expected public IPv6"
    else:
        ok_v6 = len(v6) == 0
        v6_reason = "IPv4-only host must not publish an AAAA"

    if ok_v4 and ok_v6:
        reason = "ok"
    elif not ok_v4 and not ok_v6:
        reason = f"A record must be exactly {want_v4}; {v6_reason}"
    elif not ok_v4:
        reason = f"A record must be exactly {want_v4}"
    else:
        reason = v6_reason
    return _result(v4, v6, ok_v4, ok_v6, reason)


def _result(v4: set[str], v6: set[str], ok_v4: bool, ok_v6: bool, reason: str) -> dict:
    return {
        "v4": sorted(v4),
        "v6": sorted(v6),
        "ok_v4": ok_v4,
        "ok_v6": ok_v6,
        "ok": ok_v4 and ok_v6,
        "reason": reason,
    }


def encode_qname(name: str) -> bytes:
    labels = name.rstrip(".").split(".")
    if not labels or any(not label or len(label.encode("ascii")) > 63 for label in labels):
        raise DnsError("invalid DNS name")
    return b"".join(bytes([len(label)]) + label.encode("ascii") for label in labels) + b"\x00"


def build_query(name: str, qtype: int, qid: int | None = None) -> bytes:
    if qid is None:
        qid = secrets.randbits(16)
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 1)
    question = encode_qname(name) + struct.pack("!HH", qtype, 1)
    opt = b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0)
    return header + question + opt


def build_response(name: str, v4: list[str], v6: list[str], rcode: int = 0, truncated: bool = False,
                   qtype: int = 1, owner: str | None = None, answer_class: int = 1, qid: int = 0x214E) -> bytes:
    flags = 0x8180 | (rcode & 0xF)
    if truncated:
        flags |= 0x0200
    answers = []
    for ip in v4:
        raw = ipaddress.IPv4Address(ip).packed
        answers.append(encode_qname(owner or name) + struct.pack("!HHIH", 1, answer_class, 60, len(raw)) + raw)
    for ip in v6:
        raw = ipaddress.IPv6Address(ip).packed
        answers.append(encode_qname(owner or name) + struct.pack("!HHIH", 28, answer_class, 60, len(raw)) + raw)
    header = struct.pack("!HHHHHH", qid, flags, 1, len(answers), 0, 0)
    question = encode_qname(name) + struct.pack("!HH", qtype, 1)
    return header + question + b"".join(answers)


def _read_name(packet: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    end = offset
    seen = 0
    while True:
        if offset >= len(packet) or seen > 20:
            raise DnsError("truncated DNS name")
        length = packet[offset]
        seen += 1
        if length == 0:
            if not jumped:
                end = offset + 1
            return ".".join(labels), end
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                raise DnsError("truncated DNS pointer")
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            if not jumped:
                end = offset + 2
            offset = pointer
            jumped = True
            continue
        if length & 0xC0:
            raise DnsError("bad DNS label")
        start = offset + 1
        offset = start + length
        if offset > len(packet):
            raise DnsError("truncated DNS label")
        try:
            labels.append(packet[start:offset].decode("ascii"))
        except UnicodeDecodeError as exc:
            raise DnsError("non-ASCII DNS label") from exc
        if not jumped:
            end = offset


def parse_response(packet: bytes, name: str | None = None, qtype: int | None = None, qid: int | None = None) -> dict:
    if len(packet) < 12:
        raise DnsError("short DNS header")
    response_id, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", packet[:12])
    if qid is not None and response_id != qid:
        raise DnsError("DNS response ID does not match query")
    if not (flags & 0x8000) or flags & 0x7800:
        raise DnsError("packet is not a standard DNS response")
    if qdcount != 1:
        raise DnsError("DNS response must contain exactly one question")
    if flags & 0x0200:
        raise DnsError("truncated DNS answer; not assuming AAAA is absent")
    rcode = flags & 0x000F
    if rcode not in (0, 3):
        raise DnsError(f"DNS rcode {rcode}; not assuming AAAA is absent")
    offset = 12
    question_name = ""
    question_type = question_class = None
    for _ in range(qdcount):
        question_name, offset = _read_name(packet, offset)
        if offset + 4 > len(packet):
            raise DnsError("truncated DNS question")
        question_type, question_class = struct.unpack("!HH", packet[offset:offset + 4])
        offset += 4
    if name is not None and question_name.lower() != name.rstrip(".").lower():
        raise DnsError("DNS response question name does not match query")
    if qtype is not None and (question_type != qtype or question_class != 1):
        raise DnsError("DNS response question type/class does not match query")
    v4: list[str] = []
    v6: list[str] = []
    for _ in range(ancount):
        owner, offset = _read_name(packet, offset)
        if offset + 10 > len(packet):
            raise DnsError("truncated DNS record")
        rtype, rclass, _ttl, rdlen = struct.unpack("!HHIH", packet[offset:offset + 10])
        offset += 10
        rdata = packet[offset:offset + rdlen]
        if len(rdata) != rdlen:
            raise DnsError("truncated DNS rdata")
        offset += rdlen
        if name is not None and (owner.lower() != name.rstrip(".").lower() or rclass != 1 or rtype != qtype):
            raise DnsError("DNS response contains an unrelated answer owner/class/type")
        if rclass != 1:
            raise DnsError("DNS response answer class is not IN")
        if rtype == 1 and rdlen == 4:
            v4.append(str(ipaddress.IPv4Address(rdata)))
        elif rtype == 28 and rdlen == 16:
            v6.append(ipaddress.IPv6Address(rdata).compressed)
        else:
            raise DnsError("DNS response answer has invalid type or address length")
    for _ in range(nscount + arcount):
        _, offset = _read_name(packet, offset)
        if offset + 10 > len(packet):
            raise DnsError("truncated DNS authority/additional record")
        _rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", packet[offset:offset + 10])
        offset += 10 + rdlen
        if offset > len(packet):
            raise DnsError("truncated DNS authority/additional data")
    if offset != len(packet):
        raise DnsError("trailing data in DNS response")
    return {"rcode": rcode, "v4": v4, "v6": v6}


def nameservers(resolv_text: str) -> list[str]:
    found = []
    for line in resolv_text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            found.append(parts[1])
    return found


def query_type(name: str, qtype: int, server: str, timeout: float = 3.0) -> dict:
    qid = secrets.randbits(16)
    query = build_query(name, qtype, qid)
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        sock.sendto(query, (server, 53))
        data, addr = sock.recvfrom(4096)
        if ipaddress.ip_address(addr[0]) != ipaddress.ip_address(server) or addr[1] != 53:
            raise DnsError(f"DNS response source {addr[0]}:{addr[1]} does not match resolver {server}:53")
    finally:
        sock.close()
    return parse_response(data, name=name, qtype=qtype, qid=qid)


def explicit_answers(name: str, resolv_text: str, query=query_type) -> str:
    servers = nameservers(resolv_text)
    if not servers:
        raise DnsError("no nameserver in resolv.conf; not assuming AAAA is absent")
    all_v4: set[str] = set()
    all_v6: set[str] = set()
    for server in servers:
        try:
            a = query(name, 1, server)
            aaaa = query(name, 28, server)
        except (OSError, DnsError) as exc:
            raise DnsError(f"resolver {server} query failed; not assuming AAAA is absent: {exc}") from exc
        if a["rcode"] != 0:
            raise DnsError(f"resolver {server} A query rcode {a['rcode']}")
        if not a["v4"]:
            raise DnsError(f"resolver {server} A query returned no A record")
        if aaaa["rcode"] != 0:
            raise DnsError(f"resolver {server} AAAA query rcode {aaaa['rcode']}; not assuming AAAA is absent")
        all_v4.update(a["v4"])
        all_v6.update(aaaa["v6"])
    lines = [f"{ip} STREAM" for ip in sorted(all_v4) + sorted(all_v6)]
    return "\n".join(lines) + ("\n" if lines else "")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expected-ipv4", required=True)
    parser.add_argument("--expected-ipv6", default="none")
    parser.add_argument("--allow-aaaa", choices=("true", "false"), required=True)
    parser.add_argument("--answers-file")
    parser.add_argument("--query", help="Ask the system resolver for explicit A and AAAA")
    args = parser.parse_args(argv)

    try:
        if args.query and args.answers_file:
            raise DnsError("pass only one of --query and --answers-file")
        if args.query:
            text = explicit_answers(args.query, Path("/etc/resolv.conf").read_text(encoding="utf-8"))
        elif args.answers_file:
            text = Path(args.answers_file).read_text(encoding="utf-8")
        else:
            raw = os.environ.get("INGRESS_DNS_ANSWERS_B64", "")
            text = base64.b64decode(raw).decode("utf-8") if raw else ""
        result = classify(text, args.expected_ipv4, args.expected_ipv6, args.allow_aaaa == "true")
    except DnsError as exc:
        print(json.dumps({"ok": False, "reason": str(exc)}, sort_keys=True))
        print(str(exc), file=sys.stderr)
        return 1

    print(json.dumps(result, sort_keys=True))
    if not result["ok"]:
        print(result["reason"], file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
