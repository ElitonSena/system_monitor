"""Tests for configuration loading, validation, and path resolution."""

from __future__ import annotations

import json
from pathlib import Path

from engine.config import load_config


def test_load_config_defaults(tmp_path: Path) -> None:
    cfg = load_config(config_path=tmp_path / "missing.json", base_dir=tmp_path)
    assert cfg.engine.sample_interval_seconds == 2.0
    assert cfg.storage.retention_days_raw == 7
    assert cfg.resolved_db_path == (tmp_path / "data" / "monitor.db").resolve()
    assert cfg.resolved_db_path.parent.exists()
    assert cfg.resolved_log_dir.exists()


def test_load_config_overrides_and_clamping(tmp_path: Path) -> None:
    cfg_file = tmp_path / "settings.json"
    cfg_file.write_text(
        json.dumps(
            {
                "engine": {
                    "sample_interval_seconds": 0.1,  # clamped to 0.5
                    "process_top_n": 999,  # clamped to 200
                    "enable_gpu": False,
                },
                "storage": {
                    "retention_days_raw": 0,  # clamped to 1
                    "database_path": "custom/test.db",
                },
            }
        ),
        encoding="utf-8",
    )

    cfg = load_config(config_path=cfg_file, base_dir=tmp_path)
    assert cfg.engine.sample_interval_seconds == 0.5
    assert cfg.engine.process_top_n == 200
    assert cfg.engine.enable_gpu is False
    assert cfg.storage.retention_days_raw == 1
    assert cfg.resolved_db_path == (tmp_path / "custom" / "test.db").resolve()
