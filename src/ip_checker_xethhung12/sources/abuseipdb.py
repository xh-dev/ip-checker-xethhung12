from __future__ import annotations

from ipaddress import ip_address
from pathlib import Path
from typing import Any

import requests

from ip_checker_xethhung12.config import SourceConfig
from ip_checker_xethhung12.metadata import atomic_write_text
from ip_checker_xethhung12.sources.base import (
    CheckMatch,
    IPAddress,
    MissingApiKeyError,
    SourceFetchError,
    SyncResult,
    count_data_lines,
    utc_now_iso,
)


class AbuseIpDbSource:
    format_name = "ip_plaintext"
    file_extension = ".txt"

    def fetch(self, cfg: SourceConfig, storage_dir: Path) -> SyncResult:
        if not cfg.api_key:
            raise MissingApiKeyError(
                f"Source '{cfg.name}' requires an API key (api_key is missing or unset)."
            )

        headers = {
            "Key": cfg.api_key,
            "Accept": "text/plain",
        }
        try:
            resp = requests.get(
                cfg.url,
                headers=headers,
                params=cfg.params or None,
                timeout=30,
            )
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

        confidence_min = cfg.params.get("confidenceMinimum")

        with data_path.open("r", encoding="utf-8", errors="replace") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                token = line.split("#", 1)[0].strip()
                if not token:
                    continue
                try:
                    entry_ip = ip_address(token)
                except ValueError:
                    continue
                if entry_ip == ip:
                    details: dict[str, Any] = {}
                    if confidence_min is not None:
                        details["confidence_minimum"] = confidence_min
                    return CheckMatch(
                        source_name=cfg.name,
                        matched=True,
                        file_path=data_path,
                        last_synced_at=last_synced_at,
                        details=details,
                    )

        return CheckMatch(
            source_name=cfg.name,
            matched=False,
            file_path=data_path,
            last_synced_at=last_synced_at,
        )
