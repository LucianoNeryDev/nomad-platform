"""Inspection of operator-supplied plaintext only; no keys or restore execution."""
import os
import secrets
import sqlite3

from . import archive, contracts as c
from .storage import remove_generation


def inspect(plaintext_archive, expected_manifest, scratch, *, now=c.utcnow,
            deadline=None, evidence_kind="operator-supplied-plaintext"):
    deadline = deadline or c.Deadline(300)
    c.manifest(expected_manifest)
    c.require(evidence_kind in ("synthetic", "operator-supplied-plaintext"))
    name = "inspect-" + secrets.token_hex(16)
    scratch.mkdir(name)
    try:
        with scratch.child(name, 0o700) as workspace:
            archive.read_archive(plaintext_archive, expected_manifest, workspace, deadline)
            fd = workspace.file("db.sqlite")
            try:
                connection = sqlite3.connect(f"file:/proc/self/fd/{fd}?mode=ro", uri=True, timeout=0.1)
                try:
                    count = archive.integrity(connection, deadline.child(30), nodes=True)
                finally:
                    connection.close()
            finally:
                os.close(fd)
        return {"schema": "headscale-backup-inspection", "version": 1,
                "generation_id": expected_manifest["generation_id"],
                "manifest_sha256": c.digest(c.canonical(expected_manifest)), "inspected_at": c.stamp(now()),
                "archive_structure": "pass", "payload_hashes": "pass", "sqlite_integrity": "pass",
                "nodes_query": "pass", "node_count": count, "noise_present": True,
                "evidence_kind": evidence_kind, "decryption_verified": False, "restore_executed": False}
    finally:
        remove_generation(scratch, name, 0o700, 0o600,
                          ("db.sqlite", "db.sqlite-wal", "db.sqlite-shm"), incomplete=True)
