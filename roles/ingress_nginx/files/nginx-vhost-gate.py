#!/usr/bin/env python3
"""Fail closed unless the enabled nginx configuration is the ingress allow-list."""

from __future__ import annotations

import argparse
import re
import shlex
import subprocess
import sys
from pathlib import Path


class GateError(Exception):
    pass


SECTION = re.compile(r"^# configuration file (.+):\s*$")


def _tokens(source: Path, text: str) -> list[tuple[str, Path]]:
    """Split nginx config into directives/braces, ignoring comments and quoted delimiters."""
    result: list[tuple[str, Path]] = []
    value: list[str] = []
    quote = ""
    escaped = False
    comment = False
    for char in text:
        if comment:
            if char == "\n":
                comment = False
            continue
        if escaped:
            value.append(char)
            escaped = False
            continue
        if quote and char == "\\":
            value.append(char)
            escaped = True
            continue
        if char in {'"', "'"}:
            if not quote:
                quote = char
            elif quote == char:
                quote = ""
            value.append(char)
            continue
        if not quote and char == "#":
            comment = True
            continue
        if not quote and char in "{};":
            directive = "".join(value).strip()
            if directive:
                result.append((directive, source))
            result.append((char, source))
            value.clear()
        else:
            value.append(char)
    if quote or escaped:
        raise GateError(f"unterminated quoted string in {source}")
    directive = "".join(value).strip()
    if directive:
        result.append((directive, source))
    return result


def server_blocks(nginx_dump: str) -> list[tuple[Path, list[str]]]:
    """Return every effective server block with its source and direct server_name values."""
    tokens: list[tuple[str, Path]] = []
    current_source: Path | None = None
    section_seen = False
    section_text: list[str] = []

    def flush() -> None:
        nonlocal section_text
        if current_source is not None:
            tokens.extend(_tokens(current_source, "".join(section_text)))
        section_text = []

    for line in nginx_dump.splitlines(keepends=True):
        match = SECTION.match(line.rstrip("\n"))
        if match:
            flush()
            current_source = Path(match.group(1)).resolve()
            section_seen = True
        elif current_source is not None:
            section_text.append(line)
    flush()
    if not section_seen:
        raise GateError("nginx -T output contains no configuration file headings")

    depth = 0
    statement = ""
    active: list[dict] = []
    found: list[tuple[Path, list[str]]] = []
    for token, source in tokens:
        if token == "{":
            if statement.strip() == "server":
                active.append({"source": source, "depth": depth + 1, "names": []})
            depth += 1
            statement = ""
        elif token == "}":
            if depth <= 0:
                raise GateError("unbalanced closing brace in effective nginx config")
            for block in list(active):
                if block["depth"] == depth:
                    found.append((block["source"], block["names"]))
                    active.remove(block)
            depth -= 1
            statement = ""
        elif token == ";":
            if active and depth == active[-1]["depth"]:
                try:
                    parts = shlex.split(statement, comments=False, posix=True)
                except ValueError as exc:
                    raise GateError(f"malformed directive in effective nginx config: {exc}") from exc
                if parts and parts[0] == "server_name":
                    active[-1]["names"].extend(parts[1:])
            statement = ""
        else:
            statement = token
    if depth or active:
        raise GateError("unbalanced or unterminated server block in effective nginx config")
    return found


def inspect_config(sites: Path, backends: Path, conf_d: Path, hostname: str, nginx_dump: str) -> None:
    if not sites.is_dir() or not backends.is_dir() or not conf_d.is_dir():
        raise GateError("nginx include directories are missing")

    enabled = {path.name for path in sites.iterdir()}
    if enabled != {"default-deny"}:
        raise GateError(f"enabled sites must be exactly default-deny (found {sorted(enabled)})")
    backend_entries = {path.name for path in backends.iterdir()}
    if backend_entries != {"keep.conf", "echo.conf"}:
        raise GateError(f"backend directory must contain exactly keep.conf and echo.conf (found {sorted(backend_entries)})")
    conf_files = {path.name for path in conf_d.glob("*.conf")}
    if conf_files:
        raise GateError(f"unexpected nginx conf.d files: {sorted(conf_files)}")

    blocks = server_blocks(nginx_dump)
    default_source = (sites / "default-deny").resolve()
    echo_source = (backends / "echo.conf").resolve()
    default_blocks = [names for source, names in blocks if source == default_source]
    echo_blocks = [names for source, names in blocks if source == echo_source]
    unexpected = [(str(source), names) for source, names in blocks if source not in {default_source, echo_source}]
    if unexpected:
        raise GateError(f"effective server blocks exist outside allow-listed files: {unexpected}")
    if len(default_blocks) != 1 or default_blocks[0] != ["_"]:
        raise GateError(f"default-deny must contain exactly one catch-all server block (found {default_blocks})")
    if len(echo_blocks) not in {1, 2} or any(names != [hostname] for names in echo_blocks):
        raise GateError(f"echo.conf must contain one pre-cert or two TLS server blocks named {hostname} (found {echo_blocks})")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hostname", required=True)
    parser.add_argument("--sites-enabled", default="/etc/nginx/sites-enabled")
    parser.add_argument("--backends-dir", default="/etc/nginx/backends.d")
    parser.add_argument("--conf-d", default="/etc/nginx/conf.d")
    args = parser.parse_args()
    try:
        result = subprocess.run(["nginx", "-T"], text=True, capture_output=True, check=False)
        if result.returncode:
            raise GateError(f"nginx -T failed: {result.stderr.strip()}")
        inspect_config(Path(args.sites_enabled), Path(args.backends_dir), Path(args.conf_d), args.hostname, result.stdout)
    except (OSError, GateError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print("nginx effective vhost allow-list ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
