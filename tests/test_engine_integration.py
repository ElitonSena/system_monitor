"""End-to-end integration test for MonitorEngine continuous collection."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from engine.config import load_config
from engine.main import MonitorEngine


def test_engine_continuous_collection_and_clean_shutdown(tmp_path: Path) -> None:
    cfg_file = tmp_path / "settings.json"
    cfg_file.write_text(
        json.dumps(
            {
                "engine": {
                    "sample_interval_seconds": 0.5,
                    "process_sample_interval_seconds": 0.5,
                    "flush_interval_seconds": 1.0,
                    "max_buffered_samples": 10,
                    "enable_gpu": True,
                },
                "storage": {
                    "database_path": "data/test_monitor.db",
                },
                "logging": {
                    "log_dir": "logs",
                },
            }
        ),
        encoding="utf-8",
    )

    cfg = load_config(config_path=cfg_file, base_dir=tmp_path)
    engine = MonitorEngine(config=cfg)
    engine.run(max_duration_seconds=5.0)

    assert engine.samples_collected >= 3
    assert engine.samples_flushed == engine.samples_collected

    db_path = cfg.resolved_db_path
    assert db_path.exists()

    conn = sqlite3.connect(str(db_path))
    try:
        integrity = conn.execute("PRAGMA quick_check;").fetchone()[0]
        assert integrity == "ok"

        sess = conn.execute(
            "SELECT windows_boot_utc, engine_start_utc, engine_end_utc FROM sessions"
        ).fetchone()
        assert sess is not None
        assert sess[0] and sess[1] and sess[2]

        sample_count = conn.execute("SELECT COUNT(*) FROM samples").fetchone()[0]
        cpu_count = conn.execute("SELECT COUNT(*) FROM cpu_metrics").fetchone()[0]
        ram_count = conn.execute("SELECT COUNT(*) FROM ram_metrics").fetchone()[0]
        proc_count = conn.execute("SELECT COUNT(*) FROM process_snapshots").fetchone()[0]
        startup_count = conn.execute("SELECT COUNT(*) FROM startup_events").fetchone()[0]
        max_rss_mb = conn.execute("SELECT MAX(engine_rss_mb) FROM samples").fetchone()[0]

        assert sample_count == engine.samples_collected
        assert cpu_count == sample_count
        assert ram_count == sample_count
        assert proc_count >= sample_count
        assert startup_count >= 1
        assert max_rss_mb < 100.0  # Keep engine lightweight for 8 GB RAM host
    finally:
        conn.close()


def test_engine_start_failure_cleans_up_collector_and_monitors(tmp_path: Path) -> None:
    import pytest

    cfg_file = tmp_path / "settings.json"
    cfg_file.write_text(
        json.dumps(
            {
                "engine": {
                    "enable_gpu": False,
                    "enable_sensors": False,
                    "enable_etw": False,
                    "enable_event_log": True,
                    "enable_ipc": False,
                },
                "storage": {"database_path": "data/test_fail_cleanup.db"},
                "logging": {"log_dir": "logs"},
            }
        ),
        encoding="utf-8",
    )
    cfg = load_config(config_path=cfg_file, base_dir=tmp_path)
    engine = MonitorEngine(config=cfg, enable_ipc=False)

    shutdown_calls: list[str] = []
    orig_col_shutdown = engine.collector.shutdown
    orig_evt_shutdown = engine.event_monitor.shutdown

    def _track_col_shutdown() -> None:
        shutdown_calls.append("collector")
        orig_col_shutdown()

    def _track_evt_shutdown() -> None:
        shutdown_calls.append("event_monitor")
        orig_evt_shutdown()

    def _boom_init(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("simulated_event_log_init_failure")

    engine.collector.shutdown = _track_col_shutdown  # type: ignore[method-assign]
    engine.event_monitor.shutdown = _track_evt_shutdown  # type: ignore[method-assign]
    engine.event_monitor.initialize = _boom_init  # type: ignore[method-assign]

    with pytest.raises(RuntimeError, match="simulated_event_log_init_failure"):
        engine.start()

    assert "collector" in shutdown_calls
    assert "event_monitor" in shutdown_calls
    assert engine.db._conn is None
