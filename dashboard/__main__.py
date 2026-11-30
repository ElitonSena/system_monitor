"""CLI entry point for the Windows System Monitor Dashboard (`python -m dashboard`)."""

from __future__ import annotations

import argparse
import tkinter as tk
from pathlib import Path

from dashboard.app import SystemMonitorDashboardApp
from dashboard.data_provider import DashboardDataProvider, resolve_default_db_path
from dashboard.queries import PERIOD_PRESETS
from shared.constants import IPC_PIPE_NAME


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m dashboard",
        description="Windows System Monitor — Read-only Dashboard (IPC + SQLite WAL)",
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=None,
        help="Path to SQLite telemetry database (opened strictly read-only).",
    )
    parser.add_argument(
        "--service",
        action="store_true",
        help=(
            r"Use installed Windows Service DB path "
            r"(%ProgramData%\WindowsSystemMonitor\data\monitor.db) read-only."
        ),
    )
    parser.add_argument(
        "--pipe",
        type=str,
        default=IPC_PIPE_NAME,
        help="Read-only Named Pipe IPC path.",
    )
    parser.add_argument(
        "--no-ipc",
        action="store_true",
        help="Disable IPC polling and read historical SQLite data only.",
    )
    parser.add_argument(
        "--refresh-ms",
        type=int,
        default=2000,
        help="Periodic UI refresh interval in milliseconds (default: 2000).",
    )
    parser.add_argument(
        "--period",
        choices=tuple(PERIOD_PRESETS.keys()),
        default="15m",
        help="Initial historical window preset (default: 15m).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    db_path = args.db if args.db is not None else resolve_default_db_path(service_mode=args.service)
    provider = DashboardDataProvider(
        db_path=db_path,
        pipe_name=args.pipe,
        enable_ipc=not args.no_ipc,
    )
    root = tk.Tk()
    SystemMonitorDashboardApp(
        root,
        provider,
        refresh_interval_ms=args.refresh_ms,
        initial_period=args.period,
        auto_refresh=True,
    )
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
