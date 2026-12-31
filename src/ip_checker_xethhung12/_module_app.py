from __future__ import annotations

import argparse
from ipaddress import ip_address
import json
from pathlib import Path
import sys
from typing import TextIO

from ip_checker_xethhung.config import (
    AppConfig,
    ConfigError,
    generate_sample_config,
    load_config,
)
from ip_checker_xethhung.metadata import load_metadata, update_source_metadata
from ip_checker_xethhung.output import format_check_json, format_check_text
from ip_checker_xethhung.registry import SourceRegistry, UnknownSourceFormatError
from ip_checker_xethhung.server import ThreatCheckService, run_server
from ip_checker_xethhung.sources import create_default_registry
from ip_checker_xethhung.sources.base import (
    CheckMatch,
    MissingApiKeyError,
    SourceFetchError,
)


def run_sync(
    cfg: AppConfig,
    registry: SourceRegistry,
    sync_all: bool,
    from_source: str | None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    if from_source is not None:
        if from_source not in cfg.sources:
            print(f"Error: Unknown source '{from_source}'.", file=err)
            return 1
        targets = [cfg.sources[from_source]]
    elif sync_all:
        targets = [src for src in cfg.sources.values() if src.enabled]
    else:
        print("Error: Specify either --all or --from <source>.", file=err)
        return 1

    if not targets:
        print("No enabled sources to sync.", file=out)
        return 0

    had_error = False
    for src_cfg in targets:
        try:
            provider = registry.get(src_cfg.format)
            result = provider.fetch(src_cfg, cfg.storage_dir)
            update_source_metadata(cfg.storage_dir, result)
            print(
                f"[OK] {src_cfg.name}: {result.entry_count} entries -> {result.file_path.as_posix()}",
                file=out,
            )
        except MissingApiKeyError as exc:
            if sync_all and from_source is None:
                print(f"[WARN] Skipping '{src_cfg.name}': {exc}", file=err)
            else:
                print(f"[ERROR] {exc}", file=err)
                had_error = True
        except (SourceFetchError, UnknownSourceFormatError) as exc:
            print(f"[ERROR] {exc}", file=err)
            had_error = True

    return 1 if had_error else 0


def run_check(
    cfg: AppConfig,
    registry: SourceRegistry,
    ip_str: str,
    as_json: bool = False,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    try:
        parsed_ip = ip_address(ip_str.strip())
    except ValueError:
        print(f"Error: Invalid IP address '{ip_str}'.", file=err)
        return 1

    metadata = load_metadata(cfg.storage_dir)
    matches: list[CheckMatch] = []

    for src_cfg in cfg.sources.values():
        if not src_cfg.enabled:
            continue
        try:
            provider = registry.get(src_cfg.format)
        except UnknownSourceFormatError as exc:
            print(f"[WARN] Skipping '{src_cfg.name}': {exc}", file=err)
            continue

        data_path = cfg.storage_dir / f"{src_cfg.name}{provider.file_extension}"
        src_meta = metadata.get(src_cfg.name)
        match = provider.check(parsed_ip, data_path, src_cfg, src_meta)
        matches.append(match)

    if as_json:
        out.write(format_check_json(str(parsed_ip), matches))
    else:
        out.write(format_check_text(str(parsed_ip), matches))
    return 0


def run_check_file(
    cfg: AppConfig,
    registry: SourceRegistry,
    file_path: Path,
    as_json: bool = False,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    if not file_path.is_file():
        print(f"Error: Input file not found: {file_path}", file=err)
        return 1

    raw_items: list[str] = []
    for raw_line in file_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        token = line.split("#", 1)[0].strip()
        if token:
            raw_items.append(token)

    service = ThreatCheckService(cfg, registry, read_only=True)
    try:
        results = service.check_batch(raw_items)
    except ValueError as exc:
        print(f"Error: {exc}", file=err)
        return 1

    if as_json:
        out.write(json.dumps({"results": results}, indent=2) + "\n")
    else:
        flagged = [r for r in results if r["status"] == "FLAGGED"]
        out.write("=== Batch Summary ===\n")
        out.write(f"Total Checked: {len(results)}\n")
        out.write(f"Flagged: {len(flagged)}\n")
        out.write(f"Clean: {len(results) - len(flagged)}\n\n")
        for r in results:
            matched_label = ", ".join(r["matched_sources"]) if r["matched_sources"] else "none"
            out.write(
                f"[{r['status']}] {r['input']} ({r['matched_count']} of {r['checked_count']} matched: {matched_label})\n"
            )
    return 0


def run_config_gen(
    output_path: Path,
    force: bool = False,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    try:
        written_path = generate_sample_config(output_path, force=force)
    except ConfigError as exc:
        print(f"Error: {exc}", file=err)
        return 1

    print(f"[OK] Generated sample configuration -> {written_path.as_posix()}", file=out)
    return 0


def start_app(
    args: argparse.Namespace,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    out = stdout or sys.stdout
    err = stderr or sys.stderr

    if args.command == "config-gen":
        target = Path(args.output if args.output is not None else args.config)
        return run_config_gen(
            target,
            force=args.force,
            stdout=out,
            stderr=err,
        )

    config_path = Path(args.config)
    try:
        cfg = load_config(config_path)
    except ConfigError as exc:
        print(f"Error: {exc}", file=err)
        return 1

    registry = create_default_registry()

    if args.command == "sync":
        return run_sync(
            cfg,
            registry,
            sync_all=args.all,
            from_source=args.source_name,
            stdout=out,
            stderr=err,
        )
    if args.command == "check":
        if args.ip_file is not None:
            return run_check_file(
                cfg,
                registry,
                file_path=Path(args.ip_file),
                as_json=args.json,
                stdout=out,
                stderr=err,
            )
        return run_check(
            cfg,
            registry,
            ip_str=args.ip,
            as_json=args.json,
            stdout=out,
            stderr=err,
        )
    if args.command == "server":
        return run_server(
            cfg,
            registry,
            host=args.host,
            port=args.port,
            read_only=args.read_only,
            stdout=out,
        )

    print(f"Error: Unknown command '{args.command}'.", file=err)
    return 1