"""Configuration loader and path resolution for MonitorEngine and Dashboard.

Supports development mode, portable executable mode, and installed service mode
(%ProgramData%\\WindowsSystemMonitor).
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from shared.constants import APP_NAME, IPC_PIPE_NAME


def resolve_service_base_dir() -> Path:
    """Resolve the ProgramData base directory used when running as a Windows Service."""
    env_home = os.environ.get("WSM_HOME")
    if env_home:
        return Path(env_home).resolve()
    program_data = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData"))
    return (program_data / APP_NAME).resolve()


def resolve_base_dir(*, service_mode: bool = False) -> Path:
    """Resolve the base directory for configuration and relative paths."""
    if service_mode:
        return resolve_service_base_dir()

    env_home = os.environ.get("WSM_HOME")
    if env_home:
        return Path(env_home).resolve()

    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        # Portable mode if config/settings.json sits beside the executable
        if (exe_dir / "config" / "settings.json").exists():
            return exe_dir
        return resolve_service_base_dir()

    return Path(__file__).resolve().parent.parent


@dataclass(slots=True)
class EngineSettings:
    sample_interval_seconds: float = 2.0
    process_sample_interval_seconds: float = 2.0
    flush_interval_seconds: float = 5.0
    max_buffered_samples: int = 30
    process_top_n: int = 30
    process_cpu_threshold_percent: float = 1.0
    process_ram_threshold_mb: float = 100.0
    process_io_threshold_kb_s: float = 256.0
    enable_network_process_mapping: bool = True
    enable_gpu: bool = True
    enable_sensors: bool = True
    enable_asus_atkacpi: bool = True
    atkacpi_timeout_seconds: float = 1.5
    enable_lhm_optional: bool = False
    lhm_dll_path: str = ""
    enable_event_log: bool = True
    event_log_poll_interval_seconds: float = 60.0
    event_log_lookback_days: int = 7
    event_log_core_windows_services: list[str] = field(default_factory=list)
    event_log_monitor_services: list[str] = field(default_factory=list)
    enable_etw: bool = True
    etw_session_name: str = "WindowsSystemMonitor_KernelProcess"
    etw_stats_interval_seconds: float = 30.0
    etw_short_lived_threshold_ms: float = 2500.0
    etw_queue_max_size: int = 4096
    enable_ipc: bool = False
    ipc_pipe_name: str = IPC_PIPE_NAME
    ipc_sddl: str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;IU)"


@dataclass(slots=True)
class StorageSettings:
    database_path: str = "data/monitor.db"
    retention_days_raw: int = 7
    retention_days_events: int = 30
    retention_cleanup_interval_minutes: int = 60
    max_database_size_mb: int = 512
    sqlite_busy_timeout_ms: int = 5000


@dataclass(slots=True)
class AlertSettings:
    cpu_high_percent: float = 85.0
    ram_high_percent: float = 90.0
    gpu_temp_high_c: float = 82.0
    cpu_temp_high_c: float = 88.0
    temp_spike_delta_c: float = 12.0
    temp_spike_window_seconds: int = 15
    disk_high_mb_s: float = 250.0
    process_cpu_high_percent: float = 50.0


@dataclass(slots=True)
class LoggingSettings:
    log_dir: str = "logs"
    level: str = "INFO"
    max_file_size_mb: int = 5
    backup_count: int = 5


@dataclass(slots=True)
class AppConfig:
    base_dir: Path
    config_path: Path
    engine: EngineSettings = field(default_factory=EngineSettings)
    storage: StorageSettings = field(default_factory=StorageSettings)
    alerts: AlertSettings = field(default_factory=AlertSettings)
    logging: LoggingSettings = field(default_factory=LoggingSettings)

    @property
    def resolved_db_path(self) -> Path:
        p = Path(self.storage.database_path)
        return p if p.is_absolute() else (self.base_dir / p).resolve()

    @property
    def resolved_log_dir(self) -> Path:
        p = Path(self.logging.log_dir)
        return p if p.is_absolute() else (self.base_dir / p).resolve()

    def ensure_directories(self) -> None:
        self.resolved_db_path.parent.mkdir(parents=True, exist_ok=True)
        self.resolved_log_dir.mkdir(parents=True, exist_ok=True)


def _merge_dataclass(instance: Any, overrides: dict[str, Any]) -> None:
    if not isinstance(overrides, dict):
        return
    for key, value in overrides.items():
        if hasattr(instance, key):
            setattr(instance, key, value)


def _validate_config(cfg: AppConfig) -> None:
    cfg.engine.sample_interval_seconds = max(0.5, float(cfg.engine.sample_interval_seconds))
    cfg.engine.process_sample_interval_seconds = max(
        0.5, float(cfg.engine.process_sample_interval_seconds)
    )
    cfg.engine.flush_interval_seconds = max(1.0, float(cfg.engine.flush_interval_seconds))
    cfg.engine.max_buffered_samples = max(1, int(cfg.engine.max_buffered_samples))
    cfg.engine.process_top_n = max(5, min(200, int(cfg.engine.process_top_n)))

    cfg.storage.retention_days_raw = max(1, int(cfg.storage.retention_days_raw))
    cfg.storage.retention_days_events = max(1, int(cfg.storage.retention_days_events))
    cfg.storage.retention_cleanup_interval_minutes = max(
        5, int(cfg.storage.retention_cleanup_interval_minutes)
    )
    cfg.storage.max_database_size_mb = max(32, int(cfg.storage.max_database_size_mb))
    cfg.storage.sqlite_busy_timeout_ms = max(1000, int(cfg.storage.sqlite_busy_timeout_ms))

    cfg.logging.max_file_size_mb = max(1, int(cfg.logging.max_file_size_mb))
    cfg.logging.backup_count = max(1, int(cfg.logging.backup_count))


def load_config(
    config_path: str | Path | None = None,
    base_dir: str | Path | None = None,
    *,
    service_mode: bool = False,
) -> AppConfig:
    """Load settings.json with safe defaults and bounds validation."""
    resolved_base = (
        Path(base_dir).resolve() if base_dir else resolve_base_dir(service_mode=service_mode)
    )
    resolved_cfg = (
        Path(config_path).resolve()
        if config_path
        else (resolved_base / "config" / "settings.json").resolve()
    )

    cfg = AppConfig(base_dir=resolved_base, config_path=resolved_cfg)
    if service_mode:
        cfg.engine.enable_ipc = True

    if resolved_cfg.exists():
        raw = json.loads(resolved_cfg.read_text(encoding="utf-8"))
        _merge_dataclass(cfg.engine, raw.get("engine", {}))
        _merge_dataclass(cfg.storage, raw.get("storage", {}))
        _merge_dataclass(cfg.alerts, raw.get("alerts", {}))
        _merge_dataclass(cfg.logging, raw.get("logging", {}))

    _validate_config(cfg)
    cfg.ensure_directories()
    return cfg
