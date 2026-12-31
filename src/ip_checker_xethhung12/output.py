from __future__ import annotations

import json
from typing import Any

from ip_checker_xethhung12.sources.base import CheckMatch


def _status_tag(match: CheckMatch) -> str:
    if match.status_note == "unsynced":
        return "UNSYNCED"
    return "MATCH" if match.matched else "CLEAN"


def format_check_text(ip_str: str, matches: list[CheckMatch]) -> str:
    matched_sources = [m.source_name for m in matches if m.matched]
    checked_count = sum(1 for m in matches if m.status_note != "unsynced")
    overall_status = "FLAGGED" if matched_sources else "CLEAN"
    matched_label = ", ".join(matched_sources) if matched_sources else "none"
    return (
        f"[{overall_status}] {ip_str} "
        f"({len(matched_sources)} of {checked_count} matched: {matched_label})\n"
    )


def format_check_json(ip_str: str, matches: list[CheckMatch]) -> str:
    matched_sources = [m.source_name for m in matches if m.matched]
    checked_count = sum(1 for m in matches if m.status_note != "unsynced")

    details_payload: list[dict[str, Any]] = []
    for match in matches:
        entry: dict[str, Any] = {
            "source": match.source_name,
            "matched": match.matched,
            "status": _status_tag(match),
            "file": match.file_path.as_posix() if match.file_path else None,
            "last_synced_at": match.last_synced_at,
            "info": dict(match.details),
        }
        details_payload.append(entry)

    payload = {
        "ip": ip_str,
        "status": "FLAGGED" if matched_sources else "CLEAN",
        "matched_count": len(matched_sources),
        "checked_count": checked_count,
        "matched_sources": matched_sources,
        "details": details_payload,
    }
    return json.dumps(payload, indent=2) + "\n"
