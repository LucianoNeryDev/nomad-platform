#!/usr/bin/env python3
"""Classify `ufw status` before a node-local ingress may install nginx.

Initial run: UFW active, default incoming deny, exact named SSH/Tailscale rules,
and no HTTP allows. Rerun: exact named IPv4 HTTP/HTTPS rules only. Any
unknown rule, profile, range, LIMIT, or IPv6 web allow fails closed. The caller
still proves the on-disk vhost, local echo, and DNS before a rerun continues.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
from pathlib import Path

DEFAULT_INCOMING_DENY = re.compile(r"\bDefault:\s*deny\s+\(incoming\)(?:,|$)", re.IGNORECASE)
RULE = re.compile(
    r"^(?P<to>\S+(?:\s+\(v6\))?)\s+(?P<action>ALLOW|DENY|REJECT|LIMIT)\s+"
    r"(?P<direction>IN|OUT)\s+"
    r"(?P<source>Anywhere(?:\s+\(v6\))?|0\.0\.0\.0/0)(?:\s+#\s*(?P<comment>.*))?$",
    re.IGNORECASE,
)


DEFAULTS = {
    "ssh_port": 22,
    "tailscale_port": 41641,
    "http_comment": "ingress-http",
    "https_comment": "ingress-https",
}


def _known_allow(to: str, source: str, comment: str, expected: dict) -> str | None:
    original_source = " ".join(source.split()).lower()
    source = original_source.removesuffix(" (v6)")
    comment = comment.strip().lower()
    target = " ".join(to.split()).lower().removesuffix(" (v6)")
    if target == f"{expected['ssh_port']}/tcp" and source == "anywhere" and comment == "ssh":
        return "ssh"
    if target == f"{expected['tailscale_port']}/udp" and source == "anywhere" and comment == "tailscale":
        return "tailscale"
    if target == "80/tcp" and source in {"anywhere", "0.0.0.0/0"} and comment == expected["http_comment"].lower():
        return "80"
    if target == "443/tcp" and source in {"anywhere", "0.0.0.0/0"} and comment == expected["https_comment"].lower():
        return "443"
    return None


def classify(text: str, **overrides) -> dict:
    expected = {**DEFAULTS, **{key: value for key, value in overrides.items() if value is not None}}
    lines = [line.strip() for line in text.splitlines()]
    active = "Status: active" in lines
    inactive = "Status: inactive" in lines
    default_deny = any(DEFAULT_INCOMING_DENY.search(line) for line in lines)
    in_rules = False
    parse_error = False
    forbidden_rule = False
    allowed: set[str] = set()
    http_ports: set[str] = set()
    for line in lines:
        if line.startswith("To ") or line.startswith("-- "):
            in_rules = True
            continue
        if not in_rules or not line:
            continue
        match = RULE.match(line)
        if not match:
            parse_error = True
            continue
        to = match.group("to")
        action = match.group("action").upper()
        direction = match.group("direction").upper()
        source = match.group("source")
        comment = match.group("comment") or ""
        if direction != "IN":
            forbidden_rule = True
            continue
        if action in {"DENY", "REJECT"}:
            # A deny/reject can shadow the named allow depending on UFW rule
            # ordering; do not accept a firewall state we cannot prove.
            forbidden_rule = True
        canonical_to = " ".join(to.split()).lower().removesuffix(" (v6)")
        if action == "ALLOW" and canonical_to in {"80/tcp", "443/tcp"}:
            http_ports.add(canonical_to.split("/", 1)[0])
        # Deny/reject rules cannot expose HTTP; LIMIT is not a closed port.
        if action == "LIMIT":
            forbidden_rule = True
        if action != "ALLOW":
            continue
        key = _known_allow(to, source, comment, expected)
        if key is None:
            # Profiles, ranges, multiports, untagged rules, and any other
            # effective allow are not provably safe. Fail closed.
            forbidden_rule = True
            continue
        allowed.add(key)
        if key in {"80", "443"} and (
            source.lower().endswith("(v6)") or "(v6)" in match.group("to").lower()
        ):
            # Public HTTP opened by this gate is IPv4-only; refuse even a named IPv6 rule.
            forbidden_rule = True
    ssh_allowed = "ssh" in allowed
    nomad_allowed = any(re.search(r"464[678]", line) and "ALLOW" in line.upper() for line in lines)
    http_denied = not http_ports
    http_both_allowed = http_ports == {"80", "443"}
    partial = not http_denied and not http_both_allowed
    ok = (
        active and not inactive and default_deny and ssh_allowed and
        not nomad_allowed and not partial and not forbidden_rule and not parse_error
    )
    if not active or inactive:
        reason = "UFW must already be active before nginx is installed"
    elif not default_deny:
        reason = "UFW default incoming policy must be deny"
    elif not ssh_allowed:
        reason = f"exact named SSH {expected['ssh_port']}/tcp ALLOW Anywhere # ssh rule is required"
    elif nomad_allowed:
        reason = "Nomad 4646-4648 must not be public"
    elif parse_error or forbidden_rule:
        reason = "UFW contains an unknown, non-canonical, limited, or effective allow rule"
    elif partial:
        reason = "public HTTP is only partly allowed"
    elif http_denied:
        reason = "initial run: UFW active and HTTP denied"
    else:
        reason = "rerun: HTTP already allowed"
    return {
        "active": active and not inactive,
        "default_deny": default_deny,
        "ssh_allowed": ssh_allowed,
        "nomad_allowed": nomad_allowed,
        "parse_error": parse_error,
        "forbidden_rule": forbidden_rule,
        "http_ports": sorted(http_ports),
        "http_denied": http_denied,
        "http_both_allowed": http_both_allowed,
        "partial": partial,
        "ok_to_install_nginx": ok,
        "reason": reason,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--status-file")
    parser.add_argument("--ssh-port", type=int, default=DEFAULTS["ssh_port"])
    parser.add_argument("--tailscale-port", type=int, default=DEFAULTS["tailscale_port"])
    parser.add_argument("--http-comment", default=DEFAULTS["http_comment"])
    parser.add_argument("--https-comment", default=DEFAULTS["https_comment"])
    args = parser.parse_args(argv)
    if args.status_file:
        text = Path(args.status_file).read_text(encoding="utf-8")
    else:
        raw = os.environ.get("INGRESS_UFW_STATUS_B64", "")
        text = base64.b64decode(raw).decode("utf-8") if raw else ""
    result = classify(
        text,
        ssh_port=args.ssh_port,
        tailscale_port=args.tailscale_port,
        http_comment=args.http_comment,
        https_comment=args.https_comment,
    )
    print(json.dumps(result, sort_keys=True))
    if not result["ok_to_install_nginx"]:
        print(result["reason"], file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
