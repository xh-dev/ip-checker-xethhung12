from __future__ import annotations

from collections.abc import Iterable
import ipaddress
from pathlib import Path
import sys


def extract_distinct_ips(lines: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    distinct: list[str] = []

    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        first_token = stripped.split(None, 1)[0]
        try:
            ip = str(ipaddress.ip_address(first_token))
        except ValueError:
            continue
        if ip not in seen:
            seen.add(ip)
            distinct.append(ip)

    return distinct


def main() -> None:
    if len(sys.argv) > 1:
        with Path(sys.argv[1]).open("r", encoding="utf-8", errors="replace") as f:
            ips = extract_distinct_ips(f)
    else:
        ips = extract_distinct_ips(sys.stdin)

    for ip in ips:
        print(ip)


if __name__ == "__main__":
    main()
