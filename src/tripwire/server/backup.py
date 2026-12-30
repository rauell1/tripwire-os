"""Atomic hot backup for TripWire Fleet Server (SQLite database + uploads archive)."""

from __future__ import annotations

import os
import sqlite3
import tarfile
import tempfile
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def create_server_backup(
    data_dir: str | Path,
    output_dir: str | Path | None = None,
    *,
    keep: int = 7,
    upload_url: str | None = None,
    upload_token: str | None = None,
) -> dict[str, Any]:
    """Create a consistent tar.gz snapshot of fleet.db and uploads/, then prune old backups."""
    if upload_url and not upload_url.lower().startswith("https://"):
        raise ValueError("The upload address must start with https://.")
    src_dir = Path(data_dir).expanduser().resolve()
    db_file = src_dir / "fleet.db"
    if not db_file.is_file():
        raise FileNotFoundError(f"Fleet database not found at {db_file}")

    dest_dir = Path(output_dir).expanduser().resolve() if output_dir else (src_dir / "backups")
    dest_dir.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            dest_dir.chmod(0o700)
        except OSError:
            pass

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    archive_path = dest_dir / f"tripwire-fleet-backup-{stamp}.tar.gz"
    temp_archive = dest_dir / f".{archive_path.name}.tmp"

    with tempfile.TemporaryDirectory(prefix="tripwire-backup-") as stage:
        stage_path = Path(stage)
        db_copy = stage_path / "fleet.db"
        # Use SQLite online backup API so WAL transactions are flushed cleanly.
        src_conn = sqlite3.connect(str(db_file))
        dst_conn = sqlite3.connect(str(db_copy))
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
            src_conn.close()

        try:
            with tarfile.open(temp_archive, "w:gz") as tar:
                tar.add(db_copy, arcname="fleet.db")
                uploads = src_dir / "uploads"
                if uploads.is_dir():
                    tar.add(uploads, arcname="uploads")
                vapid = src_dir / "push-signing-key.pem"
                if vapid.is_file():
                    tar.add(vapid, arcname="push-signing-key.pem")
        except BaseException:
            temp_archive.unlink(missing_ok=True)
            raise

    os.replace(temp_archive, archive_path)
    if os.name != "nt":
        try:
            archive_path.chmod(0o600)
        except OSError:
            pass

    pruned = 0
    if keep > 0:
        existing = sorted(
            dest_dir.glob("tripwire-fleet-backup-*.tar.gz"),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        for stale in existing[keep:]:
            try:
                stale.unlink(missing_ok=True)
                pruned += 1
            except OSError:
                pass

    uploaded = False
    if upload_url:
        payload = archive_path.read_bytes()
        headers = {
            "Content-Type": "application/gzip",
            "X-TripWire-Backup-Name": archive_path.name,
        }
        if upload_token:
            headers["Authorization"] = f"Bearer {upload_token}"
        req = urllib.request.Request(upload_url, data=payload, headers=headers, method="PUT")
        with urllib.request.urlopen(req, timeout=60) as resp:
            uploaded = 200 <= resp.status < 300

    return {
        "archive_path": str(archive_path),
        "size_bytes": archive_path.stat().st_size,
        "pruned": pruned,
        "uploaded": uploaded,
        "created_at": stamp,
    }
