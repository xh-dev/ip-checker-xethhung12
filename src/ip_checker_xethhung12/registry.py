from __future__ import annotations

from ip_checker_xethhung12.sources.base import ThreatSource


class UnknownSourceFormatError(Exception):
    """Raised when no ThreatSource is registered for a given format."""


class SourceRegistry:
    def __init__(self) -> None:
        self._by_format: dict[str, ThreatSource] = {}

    def register(self, source: ThreatSource) -> None:
        self._by_format[source.format_name] = source

    def get(self, format_name: str) -> ThreatSource:
        if format_name not in self._by_format:
            raise UnknownSourceFormatError(
                f"No ThreatSource registered for format '{format_name}'"
            )
        return self._by_format[format_name]

    def list_formats(self) -> list[str]:
        return sorted(self._by_format.keys())
