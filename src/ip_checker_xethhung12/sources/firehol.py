from __future__ import annotations

from ipaddress import ip_network
from pathlib import Path
from typing import Any

import requests

from ip_checker_xethhung12.config import SourceConfig
from ip_checker_xethhung12.metadata import atomic_write_text
from ip_checker_xethhung12.sources.base import (
    CheckMatch,
    IPAddress,
    SourceFetchError,
    SyncResult,
    count_data_lines,
    utc_now_iso,
)


class FireholNetsetSource:
    format_name = "cidr_netset"
    file_extension = ".netset"

    def fetch(self, cfg: SourceConfig, storage_dir: Path) -> SyncResult:
        try:
            resp = requests.get(cfg.url, timeout=30)
            resp.raise_for_status()
        except requests.RequestException as exc:
            raise SourceFetchError(
                f"Failed to download '{cfg.name}' from {cfg.url}: {exc}"
            ) from exc

        target_path = storage_dir / f"{cfg.name}{self.file_extension}"
        atomic_write_text(target_path, resp.text)

        return SyncResult(
            source_name=cfg.name,
            file_path=target_path,
            entry_count=count_data_lines(resp.text),
            http_status=resp.status_code,
            source_url=cfg.url,
            synced_at=utc_now_iso(),
        )

    def check(
        self,
        ip: IPAddress,
        data_path: Path,
        cfg: SourceConfig,
        metadata: dict[str, Any] | None = None,
    ) -> CheckMatch:
        last_synced_at = metadata.get("last_synced_at") if metadata else None

        if not data_path.is_file():
            return CheckMatch(
                source_name=cfg.name,
                matched=False,
                file_path=data_path,
                last_synced_at=last_synced_at,
                status_note="unsynced",
            )

        with data_path.open("r", encoding="utf-8", errors="replace") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                # Strip inline comments if present
                token = line.split("#", 1)[0].strip()
                if not token:
                    continue
                try:
                    network = ip_network(token, strict=False)
                except ValueError:
                    continue
                if network.version == ip.version and ip in network:
                    return CheckMatch(
                        source_name=cfg.name,
                        matched=True,
                        file_path=data_path,
                        last_synced_at=last_synced_at,
                        details={"matched_cidr": str(network)},
                    )

        return CheckMatch(
            source_name=cfg.name,
            matched=False,
            file_path=data_path,
            last_synced_at=last_synced_at,
        )
