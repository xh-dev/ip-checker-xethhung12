from __future__ import annotations

from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address, ip_network
import json
from pathlib import Path
import sys
import threading
from typing import Any, TextIO
from urllib.parse import unquote

from ip_checker_xethhung.config import AppConfig
from ip_checker_xethhung.metadata import load_metadata, update_source_metadata
from ip_checker_xethhung.registry import SourceRegistry, UnknownSourceFormatError
from ip_checker_xethhung.sources.base import (
    CheckMatch,
    IPAddress,
    MissingApiKeyError,
    SourceFetchError,
)


def parse_single_ip_or_host_cidr(raw: str) -> IPAddress:
    text = raw.strip()
    if not text:
        raise ValueError("Empty IP value")
    if "/" in text:
        net = ip_network(text, strict=True)
        if net.prefixlen != net.max_prefixlen:
            raise ValueError(
                f"CIDR prefix must be /32 for IPv4 or /128 for IPv6, got '{raw}'"
            )
        return net.network_address
    return ip_address(text)


class _CachedIndex:
    """In-memory index for fast repeated lookups across large threat lists."""

    def __init__(self, mtime_ns: int, fmt: str, data: Any) -> None:
        self.mtime_ns = mtime_ns
        self.fmt = fmt
        self.data = data


class ThreatCheckService:
    def __init__(
        self,
        cfg: AppConfig,
        registry: SourceRegistry,
        read_only: bool = False,
    ) -> None:
        self.cfg = cfg
        self.registry = registry
        self.read_only = read_only
        self._lock = threading.RLock()
        self._index_cache: dict[str, _CachedIndex] = {}

    def _load_index(self, source_name: str, fmt: str, data_path: Path) -> _CachedIndex | None:
        if not data_path.is_file():
            return None
        mtime_ns = data_path.stat().st_mtime_ns
        with self._lock:
            cached = self._index_cache.get(source_name)
            if cached is not None and cached.mtime_ns == mtime_ns and cached.fmt == fmt:
                return cached

        if fmt == "cidr_netset":
            networks = []
            with data_path.open("r", encoding="utf-8", errors="replace") as fh:
                for raw_line in fh:
                    line = raw_line.strip()
                    if not line or line.startswith("#"):
                        continue
                    token = line.split("#", 1)[0].strip()
                    if not token:
                        continue
                    try:
                        networks.append(ip_network(token, strict=False))
                    except ValueError:
                        continue
            index = _CachedIndex(mtime_ns, fmt, networks)
        elif fmt == "ip_score_tsv":
            scores: dict[IPAddress, int] = {}
            with data_path.open("r", encoding="utf-8", errors="replace") as fh:
                for raw_line in fh:
                    line = raw_line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split()
                    if len(parts) < 2:
                        continue
                    try:
                        scores[ip_address(parts[0])] = int(parts[1])
                    except ValueError:
                        continue
            index = _CachedIndex(mtime_ns, fmt, scores)
        elif fmt == "ip_plaintext":
            ips: set[IPAddress] = set()
            with data_path.open("r", encoding="utf-8", errors="replace") as fh:
                for raw_line in fh:
                    line = raw_line.strip()
                    if not line or line.startswith("#"):
                        continue
                    token = line.split("#", 1)[0].strip()
                    if not token:
                        continue
                    try:
                        ips.add(ip_address(token))
                    except ValueError:
                        continue
            index = _CachedIndex(mtime_ns, fmt, ips)
        else:
            return None

        with self._lock:
            self._index_cache[source_name] = index
        return index

    def check_ip(self, parsed_ip: IPAddress) -> dict[str, Any]:
        metadata = load_metadata(self.cfg.storage_dir)
        matches: list[CheckMatch] = []

        for src_cfg in self.cfg.sources.values():
            if not src_cfg.enabled:
                continue
            try:
                provider = self.registry.get(src_cfg.format)
            except UnknownSourceFormatError:
                continue

            data_path = self.cfg.storage_dir / f"{src_cfg.name}{provider.file_extension}"
            src_meta = metadata.get(src_cfg.name)
            last_synced_at = src_meta.get("last_synced_at") if src_meta else None

            index = self._load_index(src_cfg.name, src_cfg.format, data_path)
            if index is None:
                matches.append(
                    provider.check(parsed_ip, data_path, src_cfg, src_meta)
                )
                continue

            if src_cfg.format == "cidr_netset":
                matched_cidr: str | None = None
                for net in index.data:
                    if net.version == parsed_ip.version and parsed_ip in net:
                        matched_cidr = str(net)
                        break
                matches.append(
                    CheckMatch(
                        source_name=src_cfg.name,
                        matched=matched_cidr is not None,
                        file_path=data_path,
                        last_synced_at=last_synced_at,
                        details={"matched_cidr": matched_cidr} if matched_cidr else {},
                    )
                )
            elif src_cfg.format == "ip_score_tsv":
                score = index.data.get(parsed_ip)
                if score is None:
                    matches.append(
                        CheckMatch(
                            source_name=src_cfg.name,
                            matched=False,
                            file_path=data_path,
                            last_synced_at=last_synced_at,
                        )
                    )
                elif src_cfg.min_score is not None and score < src_cfg.min_score:
                    matches.append(
                        CheckMatch(
                            source_name=src_cfg.name,
                            matched=False,
                            file_path=data_path,
                            last_synced_at=last_synced_at,
                            details={
                                "hit_score": score,
                                "min_score": src_cfg.min_score,
                                "below_threshold": True,
                            },
                        )
                    )
                else:
                    matches.append(
                        CheckMatch(
                            source_name=src_cfg.name,
                            matched=True,
                            file_path=data_path,
                            last_synced_at=last_synced_at,
                            details={"hit_score": score},
                        )
                    )
            elif src_cfg.format == "ip_plaintext":
                is_match = parsed_ip in index.data
                details: dict[str, Any] = {}
                if is_match and src_cfg.params.get("confidenceMinimum") is not None:
                    details["confidence_minimum"] = src_cfg.params["confidenceMinimum"]
                matches.append(
                    CheckMatch(
                        source_name=src_cfg.name,
                        matched=is_match,
                        file_path=data_path,
                        last_synced_at=last_synced_at,
                        details=details,
                    )
                )

        matched_sources = [m.source_name for m in matches if m.matched]
        checked_count = sum(1 for m in matches if m.status_note != "unsynced")
        details_payload = [
            {
                "source": m.source_name,
                "matched": m.matched,
                "status": "UNSYNCED"
                if m.status_note == "unsynced"
                else ("MATCH" if m.matched else "CLEAN"),
                "file": m.file_path.as_posix() if m.file_path else None,
                "last_synced_at": m.last_synced_at,
                "info": dict(m.details),
            }
            for m in matches
        ]
        return {
            "ip": str(parsed_ip),
            "status": "FLAGGED" if matched_sources else "CLEAN",
            "matched_count": len(matched_sources),
            "checked_count": checked_count,
            "matched_sources": matched_sources,
            "details": details_payload,
        }

    def check_batch(self, raw_items: list[str]) -> list[dict[str, Any]]:
        parsed_items: list[tuple[str, IPAddress]] = [
            (item, parse_single_ip_or_host_cidr(item)) for item in raw_items
        ]
        results: list[dict[str, Any]] = []
        for raw_item, parsed_ip in parsed_items:
            entry = self.check_ip(parsed_ip)
            entry["input"] = raw_item
            results.append(entry)
        return results

    def sync_all(self) -> tuple[int, dict[str, Any]]:
        results: list[dict[str, Any]] = []
        had_error = False

        for src_cfg in self.cfg.sources.values():
            if not src_cfg.enabled:
                continue
            try:
                provider = self.registry.get(src_cfg.format)
                sync_res = provider.fetch(src_cfg, self.cfg.storage_dir)
                update_source_metadata(self.cfg.storage_dir, sync_res)
                with self._lock:
                    self._index_cache.pop(src_cfg.name, None)
                results.append(
                    {
                        "source": src_cfg.name,
                        "status": "synced",
                        "entry_count": sync_res.entry_count,
                        "http_status": sync_res.http_status,
                        "last_synced_at": sync_res.synced_at,
                    }
                )
            except MissingApiKeyError as exc:
                results.append(
                    {
                        "source": src_cfg.name,
                        "status": "skipped",
                        "reason": str(exc),
                    }
                )
            except (SourceFetchError, UnknownSourceFormatError) as exc:
                had_error = True
                results.append(
                    {
                        "source": src_cfg.name,
                        "status": "error",
                        "error": str(exc),
                    }
                )

        status_code = HTTPStatus.BAD_GATEWAY if had_error else HTTPStatus.OK
        return status_code, {"status": "error" if had_error else "ok", "sources": results}


def create_http_server(
    host: str,
    port: int,
    service: ThreatCheckService,
) -> ThreadingHTTPServer:
    class RequestHandler(BaseHTTPRequestHandler):
        server_version = "ip-checker-xethhung/1.0"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, payload: Any) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> Any:
            raw_len = self.headers.get("Content-Length")
            if raw_len is None:
                raise ValueError("Missing Content-Length header")
            try:
                length = int(raw_len)
            except ValueError as exc:
                raise ValueError("Invalid Content-Length header") from exc
            if length <= 0:
                raise ValueError("Request body cannot be empty")
            raw_body = self.rfile.read(length)
            try:
                return json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValueError(f"Invalid JSON payload: {exc}") from exc

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            prefix = "/api/v1/check/"
            if path.startswith(prefix):
                raw_ip = unquote(path[len(prefix) :]).strip()
                if not raw_ip or "/" in raw_ip:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": f"Invalid IP address '{raw_ip}'"},
                    )
                    return
                try:
                    parsed_ip = ip_address(raw_ip)
                except ValueError:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": f"Invalid IP address '{raw_ip}'"},
                    )
                    return
                self._send_json(HTTPStatus.OK, service.check_ip(parsed_ip))
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def do_POST(self) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/api/v1/sync" or path.startswith("/api/v1/sync/"):
                if service.read_only:
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"error": "Sync API is disabled in read-only mode"},
                    )
                    return
                if path == "/api/v1/sync/all":
                    status_code, payload = service.sync_all()
                    self._send_json(status_code, payload)
                    return
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
                return

            if path == "/api/v1/check":
                try:
                    body = self._read_json_body()
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                if isinstance(body, dict) and "ips" in body:
                    raw_items = body["ips"]
                else:
                    raw_items = body

                if not isinstance(raw_items, list) or not all(
                    isinstance(item, str) for item in raw_items
                ):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {
                            "error": "Payload must be a JSON array of IP/CIDR strings (or {\"ips\": [...]})"
                        },
                    )
                    return

                try:
                    results = service.check_batch(raw_items)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                self._send_json(HTTPStatus.OK, {"results": results})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    return ThreadingHTTPServer((host, port), RequestHandler)


def run_server(
    cfg: AppConfig,
    registry: SourceRegistry,
    host: str = "127.0.0.1",
    port: int = 8000,
    read_only: bool = False,
    stdout: TextIO | None = None,
) -> int:
    out = stdout or sys.stdout
    service = ThreatCheckService(cfg, registry, read_only=read_only)
    httpd = create_http_server(host, port, service)
    mode_label = "read-only" if read_only else "read-write"
    print(
        f"Listening on http://{host}:{httpd.server_port} ({mode_label})",
        file=out,
        flush=True,
    )
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0
