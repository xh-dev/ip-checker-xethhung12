from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv6Address
from pathlib import Path
from typing import Any, Protocol

from ip_checker_xethhung12.config import SourceConfig

IPAddress = IPv4Address | IPv6Address


class MissingApiKeyError(Exception):
    """Raised when a source requires an API key that is not configured."""


class SourceFetchError(Exception):
    """Raised when downloading or saving a threat feed fails."""


@dataclass
class SyncResult:
    source_name: str
    file_path: Path
    entry_count: int
    http_status: int
    source_url: str
    synced_at: str


@dataclass
class CheckMatch:
    source_name: str
    matched: bool
    file_path: Path | None
    last_synced_at: str | None
    details: dict[str, Any] = field(default_factory=dict)
    status_note: str | None = None


class ThreatSource(Protocol):
    format_name: str
    file_extension: str

    def fetch(self, cfg: SourceConfig, storage_dir: Path) -> SyncResult:
        """Download feed, write atomically to storage_dir, and return SyncResult."""
        ...

    def check(
        self,
        ip: IPAddress,
        data_path: Path,
        cfg: SourceConfig,
        metadata: dict[str, Any] | None = None,
    ) -> CheckMatch:
        """Parse local data_path and check whether ip matches."""
        ...


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def count_data_lines(text: str) -> int:
    count = 0
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        count += 1
    return count
