"""Command line entry point: ``check-config``, ``run`` and ``status``.

There is deliberately no command that resets, skips, replays or force-unlocks anything: every
such command would bypass checkpoint safety or discard events.
"""

import argparse
import os
import sys
import threading
import tomllib
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from soc_collector import __version__
from soc_collector.config import Config, _absolute, load_config
from soc_collector.errors import CollectorError, ConfigError
from soc_collector.health import StatusExit, StatusUnavailable, load_status, summarize
from soc_collector.mapping import required_source_apps
from soc_collector.runner import (
    ExitCode,
    ForcedExit,
    check_state_dir,
    configure_logging,
    install_signal_handlers,
    preflight_sources,
    run_collector,
)


def describe(config: Config) -> str:
    """Human summary of a validated configuration. Never includes the API key."""
    lines = [
        "Configuration OK.",
        f"  server:    {config.server.ingest_url} (timeout {config.server.timeout_seconds:g}s)",
        "  api key:   present (not shown)",
        f"  state_dir: {config.state_dir}",
        f"  host_ip:   {config.host_ip or 'not set: local sudo/PAM events will be unpublishable'}",
        f"  options:   from_start={config.options.from_start} "
        f"sudo_log_args={config.options.sudo_log_args} include_raw={config.options.include_raw} "
        f"emit_preauth_close={config.options.emit_preauth_close} "
        f"batch_size={config.options.batch_size}",
    ]
    for s in config.sources:
        if s.kind == "nginx_access":
            fmt = s.log_format.template if s.log_format else "combined"
            lines.append(f"  source:    {s.path} (nginx access log, format: {fmt})")
        elif s.kind == "nginx_error":
            lines.append(
                f"  source:    {s.path} (nginx error log, times in {s.timestamp_timezone})"
            )
        else:
            lines.append(f"  source:    {s.path} (legacy timestamps: {s.timestamp_timezone})")
    lines.append(f"  source_app values sent: {', '.join(required_source_apps(config))}")
    lines.append(
        "             If the SOC-Lite source for this API key restricts allowed_apps, it must list"
    )
    lines.append(
        "             every value above, or the server rejects the events and delivery halts."
    )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="soc-collector", description="SOC-Lite log collector")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check-config", help="validate the configuration and credentials")
    check.add_argument("--config", required=True, type=Path, help="path to the TOML configuration")
    check.add_argument(
        "--check-sources",
        action="store_true",
        help="also check the log sources and the state directory (read-only; takes no lock)",
    )

    run = sub.add_parser("run", help="run the collector until stopped (SIGINT/SIGTERM/SIGHUP)")
    run.add_argument("--config", required=True, type=Path, help="path to the TOML configuration")
    run.add_argument("--log-level", choices=["debug", "info", "warning", "error"], default="info")

    status = sub.add_parser("status", help="show the collector's last reported status (read-only)")
    where = status.add_mutually_exclusive_group(required=True)
    where.add_argument("--config", type=Path, help="read collector.state_dir from this TOML file")
    where.add_argument("--state-dir", type=Path, help="the collector's state directory")
    return parser


def _check_config(args: argparse.Namespace) -> int:
    try:
        config = load_config(args.config, os.environ)
    except CollectorError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return int(ExitCode.CONFIG)
    print(describe(config))
    if not args.check_sources:
        return 0
    failed = False
    report = preflight_sources(config.sources)
    for check in report.checks:
        if check.problem is None:
            print(f"  source ok:       {check.path}")
        elif check.problem.value == "missing":
            print(f"  source missing:  {check.path} (allowed: monitored until it appears)")
        else:
            print(f"  source PROBLEM:  {check.path}: {check.problem.value}")
    if report.fatal:
        print(
            "error: no usable log source, and at least one exists but is unusable", file=sys.stderr
        )
        failed = True
    problem = check_state_dir(Path(config.state_dir))
    if problem is not None:
        print(f"error: state directory: {problem}", file=sys.stderr)
        failed = True
    else:
        print(f"  state dir ok:    {config.state_dir}")
    if os.geteuid() == 0:
        print("warning: running as root; use a dedicated service user that can read the logs")
    return int(ExitCode.STARTUP) if failed else 0


def _run(args: argparse.Namespace) -> int:
    try:
        config = load_config(args.config, os.environ)
    except CollectorError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return int(ExitCode.CONFIG)
    configure_logging(args.log_level)
    stop = threading.Event()
    restore = install_signal_handlers(stop)
    previous_umask = os.umask(0o077)  # anything the process creates is private by default
    try:
        return run_collector(config, stop=stop)
    except ForcedExit as forced:  # the second signal arrived outside run_collector's own handler
        return forced.code
    finally:
        os.umask(previous_umask)
        restore()


def _state_dir_from(args: argparse.Namespace) -> Path:
    if args.state_dir is not None:
        return Path(args.state_dir)
    try:
        with Path(args.config).open("rb") as handle:
            data = tomllib.load(handle)
        table = data.get("collector")
        value = table.get("state_dir") if isinstance(table, dict) else None
        return Path(str(_absolute(value, "collector.state_dir")))
    except (OSError, tomllib.TOMLDecodeError):
        msg = "Cannot read the configuration file."
        raise ConfigError(msg) from None


def _status(args: argparse.Namespace) -> int:
    try:
        state_dir = _state_dir_from(args)
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return int(ExitCode.CONFIG)
    try:
        summary = summarize(load_status(state_dir), now=datetime.now(UTC))
    except StatusUnavailable as exc:
        print(f"status unavailable: {exc.reason}", file=sys.stderr)
        return int(StatusExit.UNAVAILABLE)
    print(summary.headline)
    print("\n".join(summary.lines))
    return int(summary.exit_code)


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "run":
        return _run(args)
    if args.command == "status":
        return _status(args)
    return _check_config(args)
