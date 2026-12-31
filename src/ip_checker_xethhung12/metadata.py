from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ip_checker_xethhung12.sources.base import SyncResult

METADATA_FILENAME = "metadata.json"


def atomic_write_bytes(target_path: Path, content: bytes) -> None:
    target_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target_path.parent,
            prefix=f".{target_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            tmp_file.write(content)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, target_path)
    except Exception:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def atomic_write_text(
    target_path: Path, content: str, encoding: str = "utf-8"
) -> None:
    atomic_write_bytes(target_path, content.encode(encoding))


def load_metadata(storage_dir: Path) -> dict[str, dict[str, Any]]:
    meta_path = storage_dir / METADATA_FILENAME
    if not meta_path.is_file():
        return {}
    try:
        data = json.loads(meta_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (json.JSONDecodeError, OSError):
        return {}


def save_metadata(storage_dir: Path, metadata: dict[str, dict[str, Any]]) -> None:
    meta_path = storage_dir / METADATA_FILENAME
    atomic_write_text(meta_path, json.dumps(metadata, indent=2) + "\n")


def update_source_metadata(
    storage_dir: Path, result: SyncResult
) -> dict[str, dict[str, Any]]:
    metadata = load_metadata(storage_dir)
    metadata[result.source_name] = {
        "last_synced_at": result.synced_at,
        "entry_count": result.entry_count,
        "http_status": result.http_status,
        "source_url": result.source_url,
        "file_path": str(result.file_path),
    }
    save_metadata(storage_dir, metadata)
    return metadata
