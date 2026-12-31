from __future__ import annotations

import argparse
from collections.abc import Sequence
import sys

import ip_checker_xethhung12 as project


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ip-checker-xethhung12",
        description="Download threat-intelligence IP/CIDR lists and check IP addresses.",
    )
    parser.add_argument(
        "--config",
        default="config.yaml",
        help="Path to configuration YAML file (default: ./config.yaml)",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    sync_parser = subparsers.add_parser(
        "sync",
        help="Download threat lists to local storage.",
    )
    sync_group = sync_parser.add_mutually_exclusive_group(required=True)
    sync_group.add_argument(
        "--all",
        action="store_true",
        help="Sync all enabled sources from config.yaml.",
    )
    sync_group.add_argument(
        "--from",
        dest="source_name",
        metavar="SOURCE",
        help="Sync only the specified source key (or ip2location, ip2location-{location,proxy,asn}).",
    )

    check_parser = subparsers.add_parser(
        "check",
        help="Check an IP address or a file of IPs against locally synced threat lists.",
    )
    check_group = check_parser.add_mutually_exclusive_group(required=True)
    check_group.add_argument(
        "--ip",
        help="IPv4 or IPv6 address to check.",
    )
    check_group.add_argument(
        "-f",
        "--file",
        dest="ip_file",
        metavar="FILE",
        help="Path to a file containing one IP or /32|/128 CIDR per line.",
    )
    check_parser.add_argument(
        "--json",
        action="store_true",
        help="Output results as JSON.",
    )

    info_parser = subparsers.add_parser(
        "info",
        help="Show IP2Location details (location, ASN, proxy) for an IP address.",
    )
    info_group = info_parser.add_mutually_exclusive_group(required=True)
    info_group.add_argument("--ip", help="IPv4 or IPv6 address.")
    info_group.add_argument(
        "-f",
        "--file",
        dest="ip_file",
        metavar="FILE",
        help="Path to a file containing one IP or /32|/128 CIDR per line.",
    )
    info_parser.add_argument(
        "--json",
        action="store_true",
        help="Output detailed results as JSON instead of CSV.",
    )

    config_gen_parser = subparsers.add_parser(
        "config-gen",
        help="Generate a sample config.yaml file.",
    )
    config_gen_parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="Output path for the sample config (defaults to --config / ./config.yaml).",
    )
    config_gen_parser.add_argument(
        "-f",
        "--force",
        action="store_true",
        help="Overwrite the target file if it already exists.",
    )

    server_parser = subparsers.add_parser(
        "server",
        help="Start a RESTful HTTP API server for syncing and checking IPs.",
    )
    server_parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind host address (default: 127.0.0.1).",
    )
    server_parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Bind port (default: 8000).",
    )
    server_parser.add_argument(
        "--read-only",
        action="store_true",
        help="Disable /api/v1/sync endpoints.",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return project.start_app(args)


if __name__ == "__main__":
    sys.exit(main())
