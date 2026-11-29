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
    engine.run(max_duration_seconds=4.0)

    assert engine.samples_collected >= 4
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
