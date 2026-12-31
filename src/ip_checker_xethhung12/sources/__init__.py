from __future__ import annotations

from ip_checker_xethhung12.registry import SourceRegistry
from ip_checker_xethhung12.sources.abuseipdb import AbuseIpDbSource
from ip_checker_xethhung12.sources.firehol import FireholNetsetSource
from ip_checker_xethhung12.sources.ipsum import IpsumTsvSource


def create_default_registry() -> SourceRegistry:
    registry = SourceRegistry()
    registry.register(FireholNetsetSource())
    registry.register(IpsumTsvSource())
    registry.register(AbuseIpDbSource())
    return registry


__all__ = [
    "AbuseIpDbSource",
    "FireholNetsetSource",
    "IpsumTsvSource",
    "create_default_registry",
]
