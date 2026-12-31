"""IP2Location LITE databases (location, proxy, ASN): sync and lookup."""

from __future__ import annotations

from collections.abc import Iterator
import csv
import io
import json
import os
from pathlib import Path
import shutil
import tempfile
from typing import Any
import zipfile

import requests

from ip_checker_xethhung12.config import AppConfig, Ip2LocationConfig
from ip_checker_xethhung12.metadata import load_metadata, update_source_metadata
from ip_checker_xethhung12.sources.base import (
    IPAddress,
    MissingApiKeyError,
    SourceFetchError,
    SyncResult,
    utc_now_iso,
)

GROUP_NAME = "ip2location"
KINDS = ("location", "proxy", "asn")
ATTRIBUTION = "This product uses IP2Location LITE data from https://lite.ip2location.com"

# Columns following ip_from and ip_to. Smaller editions (e.g. DB5, PX8) are prefixes.
_COLUMNS = {
    "location": (
        "country_code", "country_name", "region_name", "city_name",
        "latitude", "longitude", "zip_code", "time_zone",
    ),
    "proxy": (
        "proxy_type", "country_code", "country_name", "region_name", "city_name",
        "isp", "domain", "usage_type", "asn", "as", "last_seen", "threat",
        "provider", "fraud_score",
    ),
    "asn": ("cidr", "asn", "as"),
}


def source_name(kind: str) -> str:
    return f"{GROUP_NAME}-{kind}"


def sync_targets() -> dict[str, tuple[str, ...]]:
    """Names accepted by 'sync --from', mapped to the databases they cover."""
    return {GROUP_NAME: KINDS, **{source_name(k): (k,) for k in KINDS}}


def data_path(storage_dir: Path, cfg: Ip2LocationConfig, kind: str) -> Path:
    # The file code is part of the name, so changing edition never misreads old data.
    return storage_dir / GROUP_NAME / f"{cfg.databases[kind]}.csv"


def _download(cfg: Ip2LocationConfig, kind: str, storage_dir: Path) -> SyncResult:
    name = source_name(kind)
    if not cfg.token:
        raise MissingApiKeyError(
            f"Source '{name}' requires a download token (ip2location.token is missing or unset)."
        )

    code = cfg.databases[kind]
    target = data_path(storage_dir, cfg, kind)
    target.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(dir=target.parent) as tmp_dir:
        archive = Path(tmp_dir) / "download.zip"
        try:
            with requests.get(
                cfg.url,
                params={"token": cfg.token, "file": code},
                stream=True,
                timeout=60,
            ) as resp:
                resp.raise_for_status()
                with archive.open("wb") as fh:
                    for chunk in resp.iter_content(chunk_size=1 << 20):
                        fh.write(chunk)
                http_status = resp.status_code
        except requests.RequestException as exc:
            # The request URL contains the token; never let it reach logs or responses.
            message = str(exc).replace(cfg.token, "***")
            raise SourceFetchError(f"Failed to download '{name}' ({code}): {message}") from None

        if not zipfile.is_zipfile(archive):
            # Errors such as a bad token or exceeded quota arrive as short plain text.
            with archive.open("rb") as fh:
                reply = fh.read(200).decode("utf-8", errors="replace").strip()
            raise SourceFetchError(f"Failed to download '{name}' ({code}): {reply}")

        extracted = Path(tmp_dir) / "data.csv"
        try:
            with zipfile.ZipFile(archive) as zf:
                members = [m for m in zf.namelist() if m.upper().endswith(".CSV")]
                if not members:
                    raise SourceFetchError(f"No CSV file in '{name}' ({code}) download")
                with zf.open(members[0]) as src, extracted.open("wb") as dst:
                    shutil.copyfileobj(src, dst, 1 << 20)
        except zipfile.BadZipFile as exc:
            raise SourceFetchError(f"Corrupt archive for '{name}' ({code}): {exc}") from exc

        with extracted.open("rb") as fh:
            entry_count = sum(1 for _ in fh)
        os.replace(extracted, target)

    return SyncResult(
        source_name=name,
        file_path=target,
        entry_count=entry_count,
        http_status=http_status,
        source_url=f"{cfg.url}?file={code}",
        synced_at=utc_now_iso(),
    )


def sync(
    cfg: AppConfig, kinds: tuple[str, ...] = KINDS
) -> Iterator[tuple[str, SyncResult | Exception]]:
    """Sync each database, yielding its result or error so one failure does not stop the rest."""
    for kind in kinds:
        try:
            result = _download(cfg.ip2location, kind, cfg.storage_dir)
            update_source_metadata(cfg.storage_dir, result)
        except (MissingApiKeyError, SourceFetchError, OSError) as exc:
            yield source_name(kind), exc
        else:
            yield source_name(kind), result


def _find_row(path: Path, number: int) -> list[str] | None:
    """Binary search a CSV sorted by ip_from without loading it into memory."""
    best = b""
    with path.open("rb") as fh:
        low, high = 0, path.stat().st_size
        while low < high:
            middle = (low + high) // 2
            fh.seek(max(middle - 1, 0))
            if middle:
                fh.readline()  # advance to the first line starting at or after middle
            position = fh.tell()
            line = fh.readline()
            if line and int(line.split(b",", 1)[0].strip(b'"')) <= number:
                best = line
                low = position + len(line)
            else:
                high = middle
    if not best:
        return None
    row = next(csv.reader([best.decode("utf-8", errors="replace").rstrip("\r\n")]))
    return row if number <= int(row[1]) else None


def _ip_number(ip: IPAddress, ipv6_file: bool) -> int | None:
    if ipv6_file:
        # IPv6 editions store IPv4 addresses as ::ffff:a.b.c.d
        return int(ip) + 0xFFFF00000000 if ip.version == 4 else int(ip)
    if ip.version == 4:
        return int(ip)
    return int(ip.ipv4_mapped) if ip.ipv4_mapped else None


def lookup(cfg: AppConfig, ip: IPAddress) -> dict[str, Any]:
    metadata = load_metadata(cfg.storage_dir)
    payload: dict[str, Any] = {"ip": str(ip)}

    for kind in KINDS:
        code = cfg.ip2location.databases[kind].upper()
        path = data_path(cfg.storage_dir, cfg.ip2location, kind)
        section: dict[str, Any] = {
            "status": "UNSYNCED",
            "database": code,
            "last_synced_at": None,
            "data": None,
        }
        payload[kind] = section
        if not path.is_file():
            continue

        section["last_synced_at"] = metadata.get(source_name(kind), {}).get("last_synced_at")
        number = _ip_number(ip, "IPV6" in code)
        if number is None:
            section["status"] = "UNSUPPORTED"
            continue
        try:
            row = _find_row(path, number)
        except (ValueError, IndexError, OSError, csv.Error):
            section["status"] = "ERROR"
            continue

        columns = _COLUMNS[kind]
        if kind == "proxy" and code.startswith("PX1LITE"):
            columns = columns[1:]  # PX1 has no proxy_type column
        data = (
            {key: None if value == "-" else value for key, value in zip(columns, row[2:])}
            if row
            else {}
        )
        # A range with only '-' values means the database knows nothing about the IP.
        if any(value not in (None, "0.000000") for value in data.values()):
            section["status"] = "FOUND"
            section["data"] = data
        else:
            section["status"] = "NOT_FOUND"

    payload["attribution"] = ATTRIBUTION
    return payload


def format_info_json(info: dict[str, Any]) -> str:
    return json.dumps(info, indent=2) + "\n"


# CSV column -> (database, field)
_CSV_FIELDS = {
    "country_code": ("location", "country_code"),
    "country_name": ("location", "country_name"),
    "region": ("location", "region_name"),
    "city": ("location", "city_name"),
    "latitude": ("location", "latitude"),
    "longitude": ("location", "longitude"),
    "zip_code": ("location", "zip_code"),
    "time_zone": ("location", "time_zone"),
    "asn": ("asn", "asn"),
    "as_name": ("asn", "as"),
    "cidr": ("asn", "cidr"),
    "proxy_type": ("proxy", "proxy_type"),
    "isp": ("proxy", "isp"),
    "domain": ("proxy", "domain"),
    "usage_type": ("proxy", "usage_type"),
    "last_seen": ("proxy", "last_seen"),
    "threat": ("proxy", "threat"),
    "provider": ("proxy", "provider"),
    "fraud_score": ("proxy", "fraud_score"),
}


def format_info_csv(infos: list[dict[str, Any]]) -> str:
    """One header line, then one line per IP."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["ip", "location_status", "asn_status", "is_proxy", *_CSV_FIELDS])
    for info in infos:
        proxy_status = info["proxy"]["status"]
        writer.writerow(
            [
                info["ip"],
                info["location"]["status"],
                info["asn"]["status"],
                # Falls back to the status (e.g. UNSYNCED) when the answer is unknown.
                {"FOUND": "yes", "NOT_FOUND": "no"}.get(proxy_status, proxy_status),
                *(
                    (info[kind]["data"] or {}).get(key) or ""
                    for kind, key in _CSV_FIELDS.values()
                ),
            ]
        )
    return buffer.getvalue()
