from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import re
from typing import Any

import yaml

_ENV_VAR_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_FULL_ENV_VAR_PATTERN = re.compile(r"^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$")


class ConfigError(Exception):
    """Raised when configuration cannot be loaded or is invalid."""


SAMPLE_CONFIG_YAML = """storage:
  # Directory where downloaded IP/CIDR lists and metadata will be stored
  dir: "./data/ip-lists"

sources:
  firehol_level1:
    enabled: true
    url: "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"
    format: "cidr_netset"

  ipsum:
    enabled: true
    # Use the main scored file so the tool can report the exact hit count per IP
    url: "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt"
    format: "ip_score_tsv"
    min_score: 3

  abuse-ip-db:
    enabled: true
    url: "https://api.abuseipdb.com/api/v2/blacklist"
    format: "ip_plaintext"
    api_key: "${ABUSEIPDB_API_KEY}"
    params:
      ipVersion: 4
      confidenceMinimum: 100
      plaintext: true

ip2location:
  enabled: true
  # Download token from your https://lite.ip2location.com account
  token: "${IP2LOCATION_TOKEN}"
  url: "https://www.ip2location.com/download"
  # File codes of the CSV editions; the IPV6 editions also cover IPv4
  databases:
    location: "DB11LITECSVIPV6"
    proxy: "PX12LITECSVIPV6"
    asn: "DBASNLITECSVIPV6"
"""


def generate_sample_config(output_path: Path, force: bool = False) -> Path:
    if output_path.exists() and not force:
        raise ConfigError(
            f"Configuration file already exists: {output_path}. Use --force to overwrite."
        )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(SAMPLE_CONFIG_YAML, encoding="utf-8")
    return output_path


@dataclass(frozen=True)
class SourceConfig:
    name: str
    enabled: bool
    url: str
    format: str
    api_key: str | None = None
    min_score: int | None = None
    params: dict[str, Any] = field(default_factory=dict)


DEFAULT_IP2LOCATION_URL = "https://www.ip2location.com/download"
DEFAULT_IP2LOCATION_DATABASES = {
    "location": "DB11LITECSVIPV6",
    "proxy": "PX12LITECSVIPV6",
    "asn": "DBASNLITECSVIPV6",
}


@dataclass(frozen=True)
class Ip2LocationConfig:
    enabled: bool = False
    token: str | None = None
    url: str = DEFAULT_IP2LOCATION_URL
    databases: dict[str, str] = field(
        default_factory=lambda: dict(DEFAULT_IP2LOCATION_DATABASES)
    )


@dataclass(frozen=True)
class AppConfig:
    storage_dir: Path
    sources: dict[str, SourceConfig]
    ip2location: Ip2LocationConfig = field(default_factory=Ip2LocationConfig)


def expand_env_vars(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None

    full_match = _FULL_ENV_VAR_PATTERN.match(text)
    if full_match:
        env_value = os.environ.get(full_match.group(1), "").strip()
        return env_value if env_value else None

    return _ENV_VAR_PATTERN.sub(
        lambda m: os.environ.get(m.group(1), ""),
        text,
    )


def _load_ip2location(raw: Any) -> Ip2LocationConfig:
    if raw is None:
        return Ip2LocationConfig()
    if not isinstance(raw, dict):
        raise ConfigError("'ip2location' configuration must be a mapping")

    databases = raw.get("databases") or {}
    if not isinstance(databases, dict):
        raise ConfigError("'ip2location.databases' must be a mapping")
    for kind, code in databases.items():
        if kind not in DEFAULT_IP2LOCATION_DATABASES:
            raise ConfigError(f"Unknown ip2location database '{kind}'")
        if not re.fullmatch(r"[A-Za-z0-9]+", str(code)):
            raise ConfigError(f"Invalid ip2location file code for '{kind}': {code}")

    return Ip2LocationConfig(
        enabled=bool(raw.get("enabled", True)),
        token=expand_env_vars(raw.get("token")),
        url=str(raw.get("url") or DEFAULT_IP2LOCATION_URL),
        databases={
            **DEFAULT_IP2LOCATION_DATABASES,
            **{kind: str(code) for kind, code in databases.items()},
        },
    )


def load_config(config_path: Path) -> AppConfig:
    if not config_path.is_file():
        raise ConfigError(f"Configuration file not found: {config_path}")

    try:
        raw = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"Invalid YAML in {config_path}: {exc}") from exc

    if not isinstance(raw, dict):
        raise ConfigError(f"Configuration root must be a mapping in {config_path}")

    storage_raw = raw.get("storage")
    if not isinstance(storage_raw, dict) or not storage_raw.get("dir"):
        raise ConfigError("Configuration must define 'storage.dir'")

    storage_dir = Path(str(storage_raw["dir"]))

    sources_raw = raw.get("sources")
    if not isinstance(sources_raw, dict) or not sources_raw:
        raise ConfigError("Configuration must define a non-empty 'sources' mapping")

    sources: dict[str, SourceConfig] = {}
    for name, src_raw in sources_raw.items():
        if not isinstance(src_raw, dict):
            raise ConfigError(f"Source '{name}' configuration must be a mapping")

        url = src_raw.get("url")
        fmt = src_raw.get("format")
        if not url or not fmt:
            raise ConfigError(f"Source '{name}' must define 'url' and 'format'")

        min_score_raw = src_raw.get("min_score")
        min_score: int | None = None
        if min_score_raw is not None:
            try:
                min_score = int(min_score_raw)
            except (TypeError, ValueError) as exc:
                raise ConfigError(
                    f"Source '{name}' has invalid 'min_score': {min_score_raw}"
                ) from exc

        params_raw = src_raw.get("params") or {}
        if not isinstance(params_raw, dict):
            raise ConfigError(f"Source '{name}' field 'params' must be a mapping")

        sources[str(name)] = SourceConfig(
            name=str(name),
            enabled=bool(src_raw.get("enabled", True)),
            url=str(url),
            format=str(fmt),
            api_key=expand_env_vars(src_raw.get("api_key")),
            min_score=min_score,
            params=dict(params_raw),
        )

    return AppConfig(
        storage_dir=storage_dir,
        sources=sources,
        ip2location=_load_ip2location(raw.get("ip2location")),
    )
