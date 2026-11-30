"""SQLite WAL storage engine for continuous, crash-resilient telemetry persistence."""

from __future__ import annotations

import csv
import json
import logging
import os
import sqlite3
import tempfile
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from shared.constants import DB_SCHEMA_VERSION, DataProvenance, PowerMetricStatus
from shared.models import (
    AlertRecord,
    EtwStatsRecord,
    ProcessEvent,
    SessionRecord,
    StartupEvent,
    SystemEventRecord,
    TelemetryBatchItem,
    UserMarker,
)

logger = logging.getLogger("wsm.database")

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    hostname TEXT NOT NULL,
    os_version TEXT NOT NULL,
    cpu_model TEXT NOT NULL,
    ram_total_bytes INTEGER NOT NULL,
    windows_boot_utc TEXT NOT NULL,
    engine_start_utc TEXT NOT NULL,
    engine_start_ns INTEGER NOT NULL,
    engine_end_utc TEXT,
    boot_provenance TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS samples (
    sample_id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    timestamp_utc TEXT NOT NULL,
    timestamp_ns INTEGER NOT NULL,
    monotonic_ns INTEGER NOT NULL,
    session_phase TEXT NOT NULL,
    engine_rss_mb REAL NOT NULL,
    engine_cpu_percent REAL NOT NULL,
    FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS cpu_metrics (
    sample_id INTEGER PRIMARY KEY,
    timestamp_ns INTEGER NOT NULL,
    total_percent REAL NOT NULL,
    per_core_json TEXT NOT NULL,
    freq_current_mhz REAL,
    freq_max_mhz REAL,
    temp_c REAL,
    temp_status TEXT NOT NULL,
    power_w REAL,
    power_status TEXT NOT NULL,
    provenance TEXT NOT NULL,
    FOREIGN KEY (sample_id) REFERENCES samples(sample_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS ram_metrics (
    sample_id INTEGER PRIMARY KEY,
    timestamp_ns INTEGER NOT NULL,
    total_bytes INTEGER NOT NULL,
    available_bytes INTEGER NOT NULL,
    used_bytes INTEGER NOT NULL,
    percent REAL NOT NULL,
    swap_total_bytes INTEGER,
    swap_used_bytes INTEGER,
    swap_percent REAL,
    provenance TEXT NOT NULL,
    FOREIGN KEY (sample_id) REFERENCES samples(sample_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS gpu_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sample_id INTEGER NOT NULL,
    timestamp_ns INTEGER NOT NULL,
    gpu_index INTEGER NOT NULL,
    name TEXT NOT NULL,
    driver_version TEXT NOT NULL,
    status TEXT NOT NULL,
    util_gpu_percent REAL,
    util_mem_percent REAL,
    vram_total_bytes INTEGER,
    vram_used_bytes INTEGER,
    temp_c REAL,
    power_w REAL,
    power_limit_w REAL,
    clock_graphics_mhz REAL,
    clock_memory_mhz REAL,
    fan_percent REAL,
    fan_status TEXT NOT NULL,
    active_processes_json TEXT NOT NULL DEFAULT '[]',
    provenance TEXT NOT NULL,
    FOREIGN KEY (sample_id) REFERENCES samples(sample_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS disk_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sample_id INTEGER NOT NULL,
    timestamp_ns INTEGER NOT NULL,
    device TEXT NOT NULL,
    read_bytes_s REAL NOT NULL,
    write_bytes_s REAL NOT NULL,
    read_count_s REAL NOT NULL,
    write_count_s REAL NOT NULL,
    busy_percent REAL,
    provenance TEXT NOT NULL,
    FOREIGN KEY (sample_id) REFERENCES samples(sample_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS network_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sample_id INTEGER NOT NULL,
    timestamp_ns INTEGER NOT NULL,
    interface_name TEXT NOT NULL,
    recv_bytes_s REAL NOT NULL,
    sent_bytes_s REAL NOT NULL,
    packets_recv_s REAL NOT NULL,
    packets_sent_s REAL NOT NULL,
    is_up INTEGER NOT NULL,
    speed_mbps INTEGER,
    provenance TEXT NOT NULL,
    FOREIGN KEY (sample_id) REFERENCES samples(sample_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS sensor_readings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sample_id INTEGER NOT NULL,
    timestamp_ns INTEGER NOT NULL,
    hardware_name TEXT NOT NULL,
    hardware_type TEXT NOT NULL,
    sensor_name TEXT NOT NULL,
    sensor_type TEXT NOT NULL,
    value REAL,
    unit TEXT NOT NULL,
    status TEXT NOT NULL,
    source_provider TEXT NOT NULL,
    provenance TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    FOREIGN KEY (sample_id) REFERENCES samples(sample_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS process_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sample_id INTEGER NOT NULL,
    timestamp_ns INTEGER NOT NULL,
    pid INTEGER NOT NULL,
    ppid INTEGER,
    create_time_utc TEXT,
    name TEXT NOT NULL,
    exe_path TEXT,
    username TEXT,
    status TEXT NOT NULL,
    cpu_percent REAL NOT NULL,
    ram_rss_bytes INTEGER NOT NULL,
    ram_vms_bytes INTEGER,
    disk_read_bytes_s REAL NOT NULL,
    disk_write_bytes_s REAL NOT NULL,
    gpu_vram_bytes INTEGER,
    gpu_util_percent REAL,
    net_connections INTEGER NOT NULL DEFAULT 0,
    uptime_seconds REAL,
    is_active INTEGER NOT NULL DEFAULT 1,
    provenance TEXT NOT NULL,
    FOREIGN KEY (sample_id) REFERENCES samples(sample_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS process_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    timestamp_utc TEXT NOT NULL,
    timestamp_ns INTEGER NOT NULL,
    pid INTEGER NOT NULL,
    ppid INTEGER,
    name TEXT NOT NULL,
    exe_path TEXT,
    username TEXT,
    event_type TEXT NOT NULL,
    duration_ms REAL,
    cpu_percent REAL,
    ram_rss_bytes INTEGER,
    disk_io_bytes_s REAL,
    detail TEXT NOT NULL DEFAULT '',
    provenance TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS startup_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    timestamp_utc TEXT NOT NULL,
    timestamp_ns INTEGER NOT NULL,
    category TEXT NOT NULL,
    source_name TEXT NOT NULL,
    description TEXT NOT NULL,
    status TEXT NOT NULL,
    provenance TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    timestamp_utc TEXT NOT NULL,
    timestamp_ns INTEGER NOT NULL,
    alert_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    metric_name TEXT NOT NULL,
    measured_value REAL NOT NULL,
    threshold_value REAL NOT NULL,
    pid INTEGER,
    process_name TEXT,
    context_json TEXT NOT NULL DEFAULT '{}',
    provenance TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS user_markers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    timestamp_utc TEXT NOT NULL,
    timestamp_ns INTEGER NOT NULL,
    marker_type TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    provenance TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS engine_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT,
    timestamp_utc TEXT NOT NULL,
    timestamp_ns INTEGER NOT NULL,
    level TEXT NOT NULL,
    component TEXT NOT NULL,
    message TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_samples_session_ts ON samples(session_id, timestamp_ns);
CREATE INDEX IF NOT EXISTS idx_samples_ts ON samples(timestamp_ns);
CREATE INDEX IF NOT EXISTS idx_cpu_ts ON cpu_metrics(timestamp_ns);
CREATE INDEX IF NOT EXISTS idx_ram_ts ON ram_metrics(timestamp_ns);
CREATE INDEX IF NOT EXISTS idx_gpu_ts ON gpu_metrics(timestamp_ns);
CREATE INDEX IF NOT EXISTS idx_disk_ts ON disk_metrics(timestamp_ns);
CREATE INDEX IF NOT EXISTS idx_net_ts ON network_metrics(timestamp_ns);
CREATE INDEX IF NOT EXISTS idx_sensor_ts ON sensor_readings(timestamp_ns);
CREATE INDEX IF NOT EXISTS idx_proc_snap_ts ON process_snapshots(timestamp_ns);
CREATE INDEX IF NOT EXISTS idx_proc_snap_pid_ts ON process_snapshots(pid, timestamp_ns);
CREATE INDEX IF NOT EXISTS idx_proc_snap_name_ts ON process_snapshots(name, timestamp_ns);
CREATE INDEX IF NOT EXISTS idx_proc_evt_session_ts ON process_events(session_id, timestamp_ns);
CREATE INDEX IF NOT EXISTS idx_proc_evt_ts ON process_events(timestamp_ns);
CREATE INDEX IF NOT EXISTS idx_startup_session_ts ON startup_events(session_id, timestamp_ns);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(timestamp_ns);
CREATE INDEX IF NOT EXISTS idx_markers_ts ON user_markers(timestamp_ns);
CREATE INDEX IF NOT EXISTS idx_engine_logs_ts ON engine_logs(timestamp_ns);
"""

MIGRATION_V2_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS schema_migrations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        from_version INTEGER NOT NULL,
        to_version INTEGER NOT NULL,
        applied_utc TEXT NOT NULL,
        backup_path TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS system_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT,
        timestamp_utc TEXT NOT NULL,
        timestamp_ns INTEGER NOT NULL,
        channel TEXT NOT NULL,
        provider_name TEXT NOT NULL,
        event_id INTEGER NOT NULL,
        event_record_id INTEGER NOT NULL,
        category TEXT NOT NULL,
        level TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        raw_excerpt TEXT NOT NULL DEFAULT '',
        provenance TEXT NOT NULL,
        FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE SET NULL
    )
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS uq_system_events_dedup
        ON system_events(channel, provider_name, event_record_id)
    """,
    "CREATE INDEX IF NOT EXISTS idx_system_events_ts ON system_events(timestamp_ns)",
    "CREATE INDEX IF NOT EXISTS idx_system_events_cat_ts ON system_events(category, timestamp_ns)",
    """
    CREATE TABLE IF NOT EXISTS etw_stats (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT NOT NULL,
        timestamp_utc TEXT NOT NULL,
        timestamp_ns INTEGER NOT NULL,
        session_name TEXT NOT NULL,
        session_status TEXT NOT NULL,
        events_received INTEGER NOT NULL,
        events_processed INTEGER NOT NULL,
        etw_events_lost INTEGER NOT NULL,
        etw_buffers_lost INTEGER NOT NULL,
        app_queue_dropped INTEGER NOT NULL,
        active_tracked_processes INTEGER NOT NULL,
        short_lived_detected INTEGER NOT NULL,
        last_event_utc TEXT,
        last_event_ns INTEGER,
        last_activity_utc TEXT,
        last_activity_ns INTEGER,
        detail TEXT NOT NULL DEFAULT '',
        provenance TEXT NOT NULL,
        FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_etw_stats_session_ts ON etw_stats(session_id, timestamp_ns)",
    "CREATE INDEX IF NOT EXISTS idx_etw_stats_ts ON etw_stats(timestamp_ns)",
)

PROCESS_EVENTS_V2_COLUMNS: tuple[tuple[str, str], ...] = (
    ("process_instance_key", "TEXT"),
    ("session_num", "INTEGER"),
    ("exit_code", "INTEGER"),
    ("etw_sequence", "INTEGER"),
    ("is_preexisting", "INTEGER NOT NULL DEFAULT 0"),
)

PROCESS_EVENTS_V2_INDEXES: tuple[str, ...] = (
    "CREATE INDEX IF NOT EXISTS idx_proc_evt_instance_key ON process_events(process_instance_key)",
    "CREATE INDEX IF NOT EXISTS idx_proc_evt_ppid_ts ON process_events(ppid, timestamp_ns)",
)

GPU_METRICS_V4_COLUMNS: tuple[tuple[str, str], ...] = (
    ("adapter_luid", "TEXT DEFAULT NULL"),
    ("vendor_id", "INTEGER DEFAULT NULL"),
    ("device_id", "INTEGER DEFAULT NULL"),
    ("gpu_role", "TEXT DEFAULT NULL"),
    ("runtime_state", "TEXT DEFAULT NULL"),
    ("pnp_power_state", "TEXT DEFAULT NULL"),
    ("pnp_power_semantics", "TEXT DEFAULT NULL"),
    ("shared_mem_used_bytes", "INTEGER DEFAULT NULL"),
    ("shared_mem_total_bytes", "INTEGER DEFAULT NULL"),
    ("engines_json", "TEXT DEFAULT NULL"),
    ("raw_power_mw", "INTEGER DEFAULT NULL"),
    ("power_status", "TEXT DEFAULT NULL"),
    ("power_anomaly_reason", "TEXT DEFAULT NULL"),
    ("nvml_authorized", "INTEGER DEFAULT NULL"),
    ("pstate", "INTEGER DEFAULT NULL"),
)

PROCESS_SNAPSHOTS_V4_COLUMNS: tuple[tuple[str, str], ...] = (
    ("gpu_usage_by_adapter_json", "TEXT DEFAULT NULL"),
)

MIGRATION_V4_INDEXES: tuple[str, ...] = (
    "CREATE INDEX IF NOT EXISTS idx_gpu_sample_luid ON gpu_metrics(sample_id, adapter_luid)",
)


class MonitorDatabase:
    """Thread-safe SQLite WAL database manager with versioned migrations and retention control."""

    def __init__(self, db_path: Path, busy_timeout_ms: int = 5000) -> None:
        self.db_path = Path(db_path)
        self.busy_timeout_ms = busy_timeout_ms
        self._lock = threading.RLock()
        self._conn: sqlite3.Connection | None = None
        self.last_migration_backup_path: Path | None = None

    @staticmethod
    def _validate_conn_integrity(conn: sqlite3.Connection) -> tuple[bool, str]:
        row = conn.execute("PRAGMA quick_check;").fetchone()
        msg = str(row[0]) if row else "unknown"
        if msg.lower() != "ok":
            return False, f"quick_check={msg}"
        fk_rows = conn.execute("PRAGMA foreign_key_check;").fetchall()
        if fk_rows:
            return False, f"foreign_key_violations={len(fk_rows)}"
        return True, "ok"

    @staticmethod
    def _read_schema_version(conn: sqlite3.Connection) -> int | None:
        tbl = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='schema_meta'"
        ).fetchone()
        if tbl is None:
            return None
        row = conn.execute(
            "SELECT value FROM schema_meta WHERE key = 'schema_version'"
        ).fetchone()
        if row is None:
            return None
        try:
            return int(row[0])
        except ValueError:
            return None

    @staticmethod
    def _utc_backup_stamp() -> str:
        return datetime.now(UTC).strftime("%Y%m%d_%H%M%S_%f")

    @staticmethod
    def _cleanup_temp_sqlite_files(tmp_path: Path) -> None:
        for suffix in ("", "-wal", "-shm", "-journal"):
            candidate = Path(f"{tmp_path}{suffix}")
            try:
                candidate.unlink(missing_ok=True)
            except OSError:
                logger.warning("Failed to remove temporary backup file %s", candidate)

    @staticmethod
    def _run_backup_copy(
        source_conn: sqlite3.Connection,
        dest_conn: sqlite3.Connection,
    ) -> None:
        source_conn.backup(dest_conn)
        dest_conn.commit()

    @staticmethod
    def _verify_backup_integrity(dest_conn: sqlite3.Connection) -> None:
        row = dest_conn.execute("PRAGMA quick_check;").fetchone()
        status = str(row[0]) if row else "unknown"
        if status.lower() != "ok":
            raise RuntimeError(f"Backup integrity check failed: {status}")

    @staticmethod
    def _create_online_backup(source_conn: sqlite3.Connection, backup_path: Path) -> Path:
        backup_path = Path(backup_path)
        backup_path.parent.mkdir(parents=True, exist_ok=True)
        if backup_path.exists():
            raise FileExistsError(f"Refusing to overwrite existing backup: {backup_path}")

        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{backup_path.stem}.tmp_",
            suffix=".bak.db",
            dir=str(backup_path.parent),
        )
        os.close(fd)
        tmp_path = Path(tmp_name)

        dest_conn: sqlite3.Connection | None = None
        try:
            dest_conn = sqlite3.connect(str(tmp_path))
            MonitorDatabase._run_backup_copy(source_conn, dest_conn)
            MonitorDatabase._verify_backup_integrity(dest_conn)
            dest_conn.close()
            dest_conn = None

            if backup_path.exists():
                raise FileExistsError(f"Refusing to overwrite existing backup: {backup_path}")
            os.rename(tmp_path, backup_path)
        except Exception:
            if dest_conn is not None:
                dest_conn.close()
            MonitorDatabase._cleanup_temp_sqlite_files(tmp_path)
            raise

        return backup_path

    def _create_unique_pre_migration_backup(self, conn: sqlite3.Connection) -> Path:
        backups_dir = self.db_path.parent / "backups"
        backups_dir.mkdir(parents=True, exist_ok=True)
        stamp = self._utc_backup_stamp()
        for attempt in range(1000):
            suffix = "" if attempt == 0 else f"_{attempt:03d}"
            candidate = (
                backups_dir
                / f"{self.db_path.stem}.pre_v{DB_SCHEMA_VERSION}_{stamp}{suffix}.bak.db"
            )
            if candidate.exists():
                continue
            try:
                return self._create_online_backup(conn, candidate)
            except FileExistsError:
                continue
        raise RuntimeError(
            f"Could not allocate unique pre-migration backup path in {backups_dir}"
        )

    @staticmethod
    def _normalize_optional_bool(value: bool | None, field_name: str) -> int | None:
        if value is None:
            return None
        if isinstance(value, bool):
            return 1 if value else 0
        raise ValueError(
            f"{field_name} must be bool or None, got {type(value).__name__}: {value!r}"
        )

    @staticmethod
    def _validate_power_status(value: PowerMetricStatus | str | None) -> str | None:
        if value is None:
            return None
        if isinstance(value, PowerMetricStatus):
            return value.value
        if isinstance(value, str):
            try:
                return PowerMetricStatus(value).value
            except ValueError as exc:
                valid = ", ".join(m.value for m in PowerMetricStatus)
                raise ValueError(
                    f"Invalid power_status {value!r}; expected one of: {valid}"
                ) from exc
        raise ValueError(
            f"Invalid power_status type {type(value).__name__}; "
            "expected PowerMetricStatus, str, or None"
        )

    @staticmethod
    def _apply_v1_to_v2(conn: sqlite3.Connection, backup_path_str: str) -> None:
        """Idempotent transactional migration from schema v1 to v2."""
        now_utc = format_utc_from_ns(time.time_ns())

        conn.commit()
        conn.execute("BEGIN IMMEDIATE")
        try:
            current_ver = MonitorDatabase._read_schema_version(conn)
            if current_ver is not None and current_ver >= 2:
                conn.commit()
                return

            existing_cols = {
                str(r[1]) for r in conn.execute("PRAGMA table_info(process_events)").fetchall()
            }

            for stmt in MIGRATION_V2_STATEMENTS:
                conn.execute(stmt)

            for col_name, col_def in PROCESS_EVENTS_V2_COLUMNS:
                if col_name not in existing_cols:
                    conn.execute(f"ALTER TABLE process_events ADD COLUMN {col_name} {col_def}")

            for idx_stmt in PROCESS_EVENTS_V2_INDEXES:
                conn.execute(idx_stmt)

            conn.execute(
                "INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('schema_version', '2')"
            )
            conn.execute(
                """
                INSERT INTO schema_migrations (
                    from_version, to_version, applied_utc, backup_path, status
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (1, 2, now_utc, backup_path_str, "ok"),
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise

    @staticmethod
    def _apply_v2_to_v3(conn: sqlite3.Connection, backup_path_str: str) -> None:
        """Idempotent transactional migration from schema v2 to v3.

        Replaces uq_system_events_dedup(channel, provider_name, event_record_id) with
        uq_system_events_dedup(channel, provider_name, event_record_id, timestamp_ns)
        so Event Log clears that reset Record IDs never collide with historical events.
        """
        now_utc = format_utc_from_ns(time.time_ns())

        conn.commit()
        conn.execute("BEGIN IMMEDIATE")
        try:
            current_ver = MonitorDatabase._read_schema_version(conn)
            if current_ver is not None and current_ver >= 3:
                conn.commit()
                return

            conn.execute("DROP INDEX IF EXISTS uq_system_events_dedup")
            conn.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS uq_system_events_dedup
                    ON system_events(channel, provider_name, event_record_id, timestamp_ns)
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_system_events_ts ON system_events(timestamp_ns)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_system_events_cat_ts "
                "ON system_events(category, timestamp_ns)"
            )
            conn.execute(
                "INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('schema_version', '3')"
            )
            conn.execute(
                """
                INSERT INTO schema_migrations (
                    from_version, to_version, applied_utc, backup_path, status
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (2, 3, now_utc, backup_path_str, "ok"),
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise

    @staticmethod
    def _finalize_v3_to_v4_metadata(
        conn: sqlite3.Connection,
        now_utc: str,
        backup_path_str: str,
    ) -> None:
        """Record schema v4 version bump and migration audit entry inside an open transaction."""
        conn.execute(
            "INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('schema_version', '4')"
        )
        conn.execute(
            """
            INSERT INTO schema_migrations (
                from_version, to_version, applied_utc, backup_path, status
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (3, 4, now_utc, backup_path_str, "ok"),
        )

    @staticmethod
    def _apply_v3_to_v4(conn: sqlite3.Connection, backup_path_str: str) -> None:
        """Idempotent transactional additive migration from schema v3 to v4.

        Adds hybrid GPU identity/state/memory/power columns to gpu_metrics and
        per-adapter GPU breakdown JSON to process_snapshots. Strictly additive
        DDL with DEFAULT NULL; historical rows are never modified.
        """
        now_utc = format_utc_from_ns(time.time_ns())

        conn.commit()
        conn.execute("BEGIN IMMEDIATE")
        try:
            current_ver = MonitorDatabase._read_schema_version(conn)
            if current_ver is not None and current_ver >= 4:
                conn.commit()
                return

            gpu_existing_cols = {
                str(r[1]) for r in conn.execute("PRAGMA table_info(gpu_metrics)").fetchall()
            }
            proc_existing_cols = {
                str(r[1]) for r in conn.execute("PRAGMA table_info(process_snapshots)").fetchall()
            }

            for col_name, col_def in GPU_METRICS_V4_COLUMNS:
                if col_name not in gpu_existing_cols:
                    conn.execute(f"ALTER TABLE gpu_metrics ADD COLUMN {col_name} {col_def}")

            for col_name, col_def in PROCESS_SNAPSHOTS_V4_COLUMNS:
                if col_name not in proc_existing_cols:
                    conn.execute(f"ALTER TABLE process_snapshots ADD COLUMN {col_name} {col_def}")

            for idx_stmt in MIGRATION_V4_INDEXES:
                conn.execute(idx_stmt)

            MonitorDatabase._finalize_v3_to_v4_metadata(conn, now_utc, backup_path_str)
            conn.commit()
        except Exception:
            conn.rollback()
            raise

    def open(self) -> None:
        with self._lock:
            if self._conn is not None:
                return
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            preexisting_file = self.db_path.exists() and self.db_path.stat().st_size > 0

            conn = sqlite3.connect(
                str(self.db_path),
                timeout=self.busy_timeout_ms / 1000.0,
                check_same_thread=False,
            )
            conn.row_factory = sqlite3.Row
            try:
                # Apply non-mutating connection-local PRAGMAs before inspecting preexisting files
                conn.execute("PRAGMA foreign_keys=ON;")
                conn.execute(f"PRAGMA busy_timeout={int(self.busy_timeout_ms)};")
                conn.execute("PRAGMA temp_store=MEMORY;")
                conn.execute("PRAGMA cache_size=-8000;")  # ~8 MB page cache budget

                if preexisting_file:
                    ok_pre, msg_pre = self._validate_conn_integrity(conn)
                    if not ok_pre:
                        raise RuntimeError(
                            f"Pre-migration SQLite integrity check failed ({self.db_path}): {msg_pre}"
                        )

                current_ver = self._read_schema_version(conn)
                if preexisting_file and (current_ver is None or current_ver < 1):
                    raise RuntimeError(
                        f"Preexisting non-empty SQLite database has no valid schema_version "
                        f"({self.db_path}); refusing to initialize or overwrite"
                    )

                if current_ver is not None and current_ver > DB_SCHEMA_VERSION:
                    raise RuntimeError(
                        f"Database schema v{current_ver} is newer than supported v{DB_SCHEMA_VERSION}"
                    )

                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("PRAGMA synchronous=NORMAL;")

                if current_ver is None:
                    # Brand-new or empty database: create v1 base schema then migrate to latest
                    conn.executescript(SCHEMA_SQL)
                    conn.execute(
                        "INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('schema_version', '1')"
                    )
                    conn.commit()
                    current_ver = 1

                if current_ver < DB_SCHEMA_VERSION:
                    backup_str = ""
                    if preexisting_file:
                        backup_file = self._create_unique_pre_migration_backup(conn)
                        self.last_migration_backup_path = backup_file
                        backup_str = str(backup_file)
                        logger.info(
                            "Created verified pre-migration SQLite backup at %s",
                            backup_file,
                        )

                    if current_ver < 2:
                        self._apply_v1_to_v2(conn, backup_str)
                        logger.info("Migrated SQLite schema from v1 to v2 (%s)", self.db_path)

                    if current_ver < 3:
                        self._apply_v2_to_v3(conn, backup_str)
                        logger.info("Migrated SQLite schema from v2 to v3 (%s)", self.db_path)

                    if current_ver < 4:
                        self._apply_v3_to_v4(conn, backup_str)
                        logger.info("Migrated SQLite schema from v3 to v4 (%s)", self.db_path)

                    ok_post, msg_post = self._validate_conn_integrity(conn)
                    if not ok_post:
                        raise RuntimeError(
                            f"Post-migration SQLite integrity check failed ({self.db_path}): {msg_post}"
                        )

                self._conn = conn
                logger.info(
                    "Opened SQLite WAL database at %s (schema v%d)",
                    self.db_path,
                    DB_SCHEMA_VERSION,
                )
            except Exception:
                conn.close()
                raise

    def get_schema_version(self) -> int:
        with self._lock:
            ver = self._read_schema_version(self._require_conn())
            return ver if ver is not None else 0

    def create_consistent_backup(self, backup_path: Path) -> Path:
        with self._lock:
            return self._create_online_backup(self._require_conn(), Path(backup_path))

    def get_migration_history(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = (
                self._require_conn()
                .execute(
                    "SELECT from_version, to_version, applied_utc, backup_path, status "
                    "FROM schema_migrations ORDER BY id ASC"
                )
                .fetchall()
            )
            return [dict(r) for r in rows]

    def close(self) -> None:
        with self._lock:
            if self._conn is None:
                return
            try:
                self._conn.execute("PRAGMA wal_checkpoint(PASSIVE);")
            except sqlite3.Error as exc:
                logger.warning("WAL checkpoint during close failed: %s", exc)
            self._conn.close()
            self._conn = None
            logger.info("Closed SQLite database %s", self.db_path)

    def _require_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("Database connection is not open")
        return self._conn

    def get_journal_mode(self) -> str:
        with self._lock:
            row = self._require_conn().execute("PRAGMA journal_mode;").fetchone()
            return str(row[0]).lower() if row else ""

    def check_integrity(self) -> tuple[bool, str]:
        with self._lock:
            return self._validate_conn_integrity(self._require_conn())

    def register_session(self, session: SessionRecord) -> None:
        with self._lock:
            conn = self._require_conn()
            with conn:
                conn.execute(
                    """
                    INSERT INTO sessions (
                        session_id, hostname, os_version, cpu_model, ram_total_bytes,
                        windows_boot_utc, engine_start_utc, engine_start_ns,
                        engine_end_utc, boot_provenance, notes
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        session.session_id,
                        session.hostname,
                        session.os_version,
                        session.cpu_model,
                        session.ram_total_bytes,
                        session.windows_boot_utc,
                        session.engine_start_utc,
                        session.engine_start_ns,
                        session.engine_end_utc,
                        str(session.boot_provenance),
                        session.notes,
                    ),
                )

    def close_session(self, session_id: str, engine_end_utc: str) -> None:
        with self._lock:
            conn = self._require_conn()
            with conn:
                conn.execute(
                    "UPDATE sessions SET engine_end_utc = ? WHERE session_id = ?",
                    (engine_end_utc, session_id),
                )

    def write_batch(self, items: list[TelemetryBatchItem]) -> int:
        """Persist a batch of synchronized telemetry ticks in a single transaction."""
        if not items:
            return 0

        with self._lock:
            conn = self._require_conn()
            cur = conn.cursor()
            try:
                cur.execute("BEGIN")
                for item in items:
                    cur.execute(
                        """
                        INSERT INTO samples (
                            session_id, timestamp_utc, timestamp_ns, monotonic_ns,
                            session_phase, engine_rss_mb, engine_cpu_percent
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            item.session_id,
                            item.timestamp_utc,
                            item.timestamp_ns,
                            item.monotonic_ns,
                            str(item.session_phase),
                            item.engine_rss_mb,
                            item.engine_cpu_percent,
                        ),
                    )
                    sample_id = cur.lastrowid

                    cpu = item.cpu
                    cur.execute(
                        """
                        INSERT INTO cpu_metrics (
                            sample_id, timestamp_ns, total_percent, per_core_json,
                            freq_current_mhz, freq_max_mhz, temp_c, temp_status,
                            power_w, power_status, provenance
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            sample_id,
                            item.timestamp_ns,
                            cpu.total_percent,
                            json.dumps(cpu.per_core_percent, separators=(",", ":")),
                            cpu.freq_current_mhz,
                            cpu.freq_max_mhz,
                            cpu.temp_c,
                            str(cpu.temp_status),
                            cpu.power_w,
                            str(cpu.power_status),
                            str(cpu.provenance),
                        ),
                    )

                    ram = item.ram
                    cur.execute(
                        """
                        INSERT INTO ram_metrics (
                            sample_id, timestamp_ns, total_bytes, available_bytes,
                            used_bytes, percent, swap_total_bytes, swap_used_bytes,
                            swap_percent, provenance
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            sample_id,
                            item.timestamp_ns,
                            ram.total_bytes,
                            ram.available_bytes,
                            ram.used_bytes,
                            ram.percent,
                            ram.swap_total_bytes,
                            ram.swap_used_bytes,
                            ram.swap_percent,
                            str(ram.provenance),
                        ),
                    )

                    if item.gpus:
                        cur.executemany(
                            """
                            INSERT INTO gpu_metrics (
                                sample_id, timestamp_ns, gpu_index, name, driver_version,
                                status, util_gpu_percent, util_mem_percent,
                                vram_total_bytes, vram_used_bytes, temp_c, power_w,
                                power_limit_w, clock_graphics_mhz, clock_memory_mhz,
                                fan_percent, fan_status, active_processes_json, provenance,
                                adapter_luid, vendor_id, device_id, gpu_role, runtime_state,
                                pnp_power_state, pnp_power_semantics, shared_mem_used_bytes,
                                shared_mem_total_bytes, engines_json, raw_power_mw,
                                power_status, power_anomaly_reason, nvml_authorized, pstate
                            ) VALUES (
                                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                            )
                            """,
                            [
                                (
                                    sample_id,
                                    item.timestamp_ns,
                                    g.gpu_index,
                                    g.name,
                                    g.driver_version,
                                    str(g.status),
                                    g.util_gpu_percent,
                                    g.util_mem_percent,
                                    g.vram_total_bytes,
                                    g.vram_used_bytes,
                                    g.temp_c,
                                    g.power_w,
                                    g.power_limit_w,
                                    g.clock_graphics_mhz,
                                    g.clock_memory_mhz,
                                    g.fan_percent,
                                    str(g.fan_status),
                                    g.active_processes_json,
                                    str(g.provenance),
                                    g.adapter_luid,
                                    g.vendor_id,
                                    g.device_id,
                                    g.gpu_role,
                                    g.runtime_state,
                                    g.pnp_power_state,
                                    g.pnp_power_semantics,
                                    g.shared_mem_used_bytes,
                                    g.shared_mem_total_bytes,
                                    g.engines_json,
                                    g.raw_power_mw,
                                    self._validate_power_status(g.power_status),
                                    g.power_anomaly_reason,
                                    self._normalize_optional_bool(
                                        g.nvml_authorized, "nvml_authorized"
                                    ),
                                    g.pstate,
                                )
                                for g in item.gpus
                            ],
                        )

                    if item.disks:
                        cur.executemany(
                            """
                            INSERT INTO disk_metrics (
                                sample_id, timestamp_ns, device, read_bytes_s,
                                write_bytes_s, read_count_s, write_count_s,
                                busy_percent, provenance
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            [
                                (
                                    sample_id,
                                    item.timestamp_ns,
                                    d.device,
                                    d.read_bytes_s,
                                    d.write_bytes_s,
                                    d.read_count_s,
                                    d.write_count_s,
                                    d.busy_percent,
                                    str(d.provenance),
                                )
                                for d in item.disks
                            ],
                        )

                    if item.networks:
                        cur.executemany(
                            """
                            INSERT INTO network_metrics (
                                sample_id, timestamp_ns, interface_name, recv_bytes_s,
                                sent_bytes_s, packets_recv_s, packets_sent_s,
                                is_up, speed_mbps, provenance
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            [
                                (
                                    sample_id,
                                    item.timestamp_ns,
                                    n.interface_name,
                                    n.recv_bytes_s,
                                    n.sent_bytes_s,
                                    n.packets_recv_s,
                                    n.packets_sent_s,
                                    1 if n.is_up else 0,
                                    n.speed_mbps,
                                    str(n.provenance),
                                )
                                for n in item.networks
                            ],
                        )

                    if item.sensors:
                        cur.executemany(
                            """
                            INSERT INTO sensor_readings (
                                sample_id, timestamp_ns, hardware_name, hardware_type,
                                sensor_name, sensor_type, value, unit, status,
                                source_provider, provenance, detail
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            [
                                (
                                    sample_id,
                                    item.timestamp_ns,
                                    s.hardware_name,
                                    s.hardware_type,
                                    s.sensor_name,
                                    s.sensor_type,
                                    s.value,
                                    s.unit,
                                    str(s.status),
                                    s.source_provider,
                                    str(s.provenance),
                                    s.detail,
                                )
                                for s in item.sensors
                            ],
                        )

                    if item.processes:
                        cur.executemany(
                            """
                            INSERT INTO process_snapshots (
                                sample_id, timestamp_ns, pid, ppid, create_time_utc,
                                name, exe_path, username, status, cpu_percent,
                                ram_rss_bytes, ram_vms_bytes, disk_read_bytes_s,
                                disk_write_bytes_s, gpu_vram_bytes, gpu_util_percent,
                                net_connections, uptime_seconds, is_active, provenance,
                                gpu_usage_by_adapter_json
                            ) VALUES (
                                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                            )
                            """,
                            [
                                (
                                    sample_id,
                                    item.timestamp_ns,
                                    p.pid,
                                    p.ppid,
                                    p.create_time_utc,
                                    p.name,
                                    p.exe_path,
                                    p.username,
                                    p.status,
                                    p.cpu_percent,
                                    p.ram_rss_bytes,
                                    p.ram_vms_bytes,
                                    p.disk_read_bytes_s,
                                    p.disk_write_bytes_s,
                                    p.gpu_vram_bytes,
                                    p.gpu_util_percent,
                                    p.net_connections,
                                    p.uptime_seconds,
                                    1 if p.is_active else 0,
                                    str(p.provenance),
                                    p.gpu_usage_by_adapter_json,
                                )
                                for p in item.processes
                            ],
                        )

                    if item.process_events:
                        cur.executemany(
                            """
                            INSERT INTO process_events (
                                session_id, timestamp_utc, timestamp_ns, pid, ppid,
                                name, exe_path, username, event_type, duration_ms,
                                cpu_percent, ram_rss_bytes, disk_io_bytes_s,
                                detail, provenance, process_instance_key,
                                session_num, exit_code, etw_sequence, is_preexisting
                            ) VALUES (
                                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                            )
                            """,
                            [
                                (
                                    item.session_id,
                                    e.timestamp_utc,
                                    e.timestamp_ns,
                                    e.pid,
                                    e.ppid,
                                    e.name,
                                    e.exe_path,
                                    e.username,
                                    str(e.event_type),
                                    e.duration_ms,
                                    e.cpu_percent,
                                    e.ram_rss_bytes,
                                    e.disk_io_bytes_s,
                                    e.detail,
                                    str(e.provenance),
                                    e.process_instance_key,
                                    e.session_num,
                                    e.exit_code,
                                    e.etw_sequence,
                                    1 if e.is_preexisting else 0,
                                )
                                for e in item.process_events
                            ],
                        )

                    if item.alerts:
                        cur.executemany(
                            """
                            INSERT INTO alerts (
                                session_id, timestamp_utc, timestamp_ns, alert_type,
                                severity, metric_name, measured_value, threshold_value,
                                pid, process_name, context_json, provenance
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            [
                                (
                                    item.session_id,
                                    a.timestamp_utc,
                                    a.timestamp_ns,
                                    a.alert_type,
                                    str(a.severity),
                                    a.metric_name,
                                    a.measured_value,
                                    a.threshold_value,
                                    a.pid,
                                    a.process_name,
                                    a.context_json,
                                    str(a.provenance),
                                )
                                for a in item.alerts
                            ],
                        )

                conn.commit()
                return len(items)
            except Exception:
                conn.rollback()
                raise

    def insert_process_events(self, session_id: str, events: list[ProcessEvent]) -> int:
        if not events:
            return 0
        with self._lock:
            conn = self._require_conn()
            with conn:
                conn.executemany(
                    """
                    INSERT INTO process_events (
                        session_id, timestamp_utc, timestamp_ns, pid, ppid,
                        name, exe_path, username, event_type, duration_ms,
                        cpu_percent, ram_rss_bytes, disk_io_bytes_s, detail, provenance,
                        process_instance_key, session_num, exit_code, etw_sequence, is_preexisting
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            session_id,
                            e.timestamp_utc,
                            e.timestamp_ns,
                            e.pid,
                            e.ppid,
                            e.name,
                            e.exe_path,
                            e.username,
                            str(e.event_type),
                            e.duration_ms,
                            e.cpu_percent,
                            e.ram_rss_bytes,
                            e.disk_io_bytes_s,
                            e.detail,
                            str(e.provenance),
                            e.process_instance_key,
                            e.session_num,
                            e.exit_code,
                            e.etw_sequence,
                            1 if e.is_preexisting else 0,
                        )
                        for e in events
                    ],
                )
            return len(events)

    def insert_system_events(
        self, session_id: str | None, events: list[SystemEventRecord]
    ) -> int:
        """Persist Windows Event Log / system lifecycle events with deduplication.

        Stamps persisted_utc inside JSON raw_excerpt when present so event time,
        collection time, and persistence time remain explicitly differentiated.
        """
        if not events:
            return 0
        persisted_utc = format_utc_from_ns(time.time_ns())

        def _stamp_persisted(raw_excerpt: str) -> str:
            if raw_excerpt.startswith("{") and raw_excerpt.endswith("}"):
                try:
                    obj = json.loads(raw_excerpt)
                    if isinstance(obj, dict):
                        obj["persisted_utc"] = persisted_utc
                        return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
                except json.JSONDecodeError:
                    pass
            return raw_excerpt

        with self._lock:
            conn = self._require_conn()
            before_changes = conn.total_changes
            with conn:
                conn.executemany(
                    """
                    INSERT OR IGNORE INTO system_events (
                        session_id, timestamp_utc, timestamp_ns, channel, provider_name,
                        event_id, event_record_id, category, level, description,
                        raw_excerpt, provenance
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            session_id,
                            e.timestamp_utc,
                            e.timestamp_ns,
                            e.channel,
                            e.provider_name,
                            e.event_id,
                            e.event_record_id,
                            e.category,
                            e.level,
                            e.description,
                            _stamp_persisted(e.raw_excerpt),
                            str(e.provenance),
                        )
                        for e in events
                    ],
                )
            return conn.total_changes - before_changes

    def get_last_system_event_record_ids(self) -> dict[str, int]:
        """Return the highest persisted EventRecordID per Windows Event Log channel."""
        with self._lock:
            rows = (
                self._require_conn()
                .execute(
                    "SELECT channel, MAX(event_record_id) FROM system_events GROUP BY channel"
                )
                .fetchall()
            )
            return {str(r[0]): int(r[1]) for r in rows if r[1] is not None}

    def insert_etw_stats(self, session_id: str, stats: EtwStatsRecord) -> None:
        """Persist periodic ETW session health and separate kernel-loss vs queue-drop metrics."""
        with self._lock:
            conn = self._require_conn()
            with conn:
                conn.execute(
                    """
                    INSERT INTO etw_stats (
                        session_id, timestamp_utc, timestamp_ns, session_name, session_status,
                        events_received, events_processed, etw_events_lost, etw_buffers_lost,
                        app_queue_dropped, active_tracked_processes, short_lived_detected,
                        last_event_utc, last_event_ns, last_activity_utc, last_activity_ns,
                        detail, provenance
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        session_id,
                        stats.timestamp_utc,
                        stats.timestamp_ns,
                        stats.session_name,
                        stats.session_status,
                        stats.events_received,
                        stats.events_processed,
                        stats.etw_events_lost,
                        stats.etw_buffers_lost,
                        stats.app_queue_dropped,
                        stats.active_tracked_processes,
                        stats.short_lived_detected,
                        stats.last_event_utc,
                        stats.last_event_ns,
                        stats.last_activity_utc,
                        stats.last_activity_ns,
                        stats.detail,
                        str(stats.provenance),
                    ),
                )

    def insert_startup_events(self, session_id: str, events: list[StartupEvent]) -> int:
        if not events:
            return 0
        with self._lock:
            conn = self._require_conn()
            with conn:
                conn.executemany(
                    """
                    INSERT INTO startup_events (
                        session_id, timestamp_utc, timestamp_ns, category,
                        source_name, description, status, provenance
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            session_id,
                            e.timestamp_utc,
                            e.timestamp_ns,
                            e.category,
                            e.source_name,
                            e.description,
                            e.status,
                            str(e.provenance),
                        )
                        for e in events
                    ],
                )
            return len(events)

    def insert_user_marker(self, session_id: str, marker: UserMarker) -> None:
        with self._lock:
            conn = self._require_conn()
            with conn:
                conn.execute(
                    """
                    INSERT INTO user_markers (
                        session_id, timestamp_utc, timestamp_ns, marker_type, note, provenance
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        session_id,
                        marker.timestamp_utc,
                        marker.timestamp_ns,
                        marker.marker_type,
                        marker.note,
                        str(marker.provenance),
                    ),
                )

    def insert_engine_log(
        self,
        session_id: str | None,
        timestamp_utc: str,
        timestamp_ns: int,
        level: str,
        component: str,
        message: str,
    ) -> None:
        with self._lock:
            conn = self._require_conn()
            with conn:
                conn.execute(
                    """
                    INSERT INTO engine_logs (
                        session_id, timestamp_utc, timestamp_ns, level, component, message
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (session_id, timestamp_utc, timestamp_ns, level, component, message),
                )

    def insert_alerts(self, session_id: str, alerts: list[AlertRecord]) -> int:
        if not alerts:
            return 0
        with self._lock:
            conn = self._require_conn()
            with conn:
                conn.executemany(
                    """
                    INSERT INTO alerts (
                        session_id, timestamp_utc, timestamp_ns, alert_type,
                        severity, metric_name, measured_value, threshold_value,
                        pid, process_name, context_json, provenance
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            session_id,
                            a.timestamp_utc,
                            a.timestamp_ns,
                            a.alert_type,
                            str(a.severity),
                            a.metric_name,
                            a.measured_value,
                            a.threshold_value,
                            a.pid,
                            a.process_name,
                            a.context_json,
                            str(a.provenance),
                        )
                        for a in alerts
                    ],
                )
            return len(alerts)

    def purge_old_data(
        self,
        retention_days_raw: int,
        retention_days_events: int,
        now_ns: int | None = None,
    ) -> dict[str, int]:
        """Delete expired rows beyond retention thresholds while preserving recent history."""
        now_ns = now_ns if now_ns is not None else time.time_ns()
        raw_cutoff = now_ns - int(retention_days_raw * 86400 * 1_000_000_000)
        evt_cutoff = now_ns - int(retention_days_events * 86400 * 1_000_000_000)

        deleted: dict[str, int] = {}
        with self._lock:
            conn = self._require_conn()
            with conn:
                # Deleting from samples cascades to cpu, ram, gpu, disk, network, sensors, process_snapshots
                cur = conn.execute("DELETE FROM samples WHERE timestamp_ns < ?", (raw_cutoff,))
                deleted["samples"] = cur.rowcount

                for table in (
                    "process_events",
                    "alerts",
                    "engine_logs",
                    "startup_events",
                    "system_events",
                    "etw_stats",
                ):
                    cur = conn.execute(f"DELETE FROM {table} WHERE timestamp_ns < ?", (evt_cutoff,))
                    deleted[table] = cur.rowcount

            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        return deleted

    def get_table_counts(self) -> dict[str, int]:
        tables = (
            "sessions",
            "samples",
            "cpu_metrics",
            "ram_metrics",
            "gpu_metrics",
            "disk_metrics",
            "network_metrics",
            "sensor_readings",
            "process_snapshots",
            "process_events",
            "startup_events",
            "system_events",
            "etw_stats",
            "alerts",
            "user_markers",
            "engine_logs",
            "schema_migrations",
        )
        counts: dict[str, int] = {}
        with self._lock:
            conn = self._require_conn()
            for t in tables:
                row = conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()
                counts[t] = int(row[0]) if row else 0
        return counts

    def export_query_to_csv(self, sql: str, params: tuple[Any, ...], output_path: Path) -> int:
        """Export any read-only SELECT query result to CSV."""
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            conn = self._require_conn()
            cur = conn.execute(sql, params)
            columns = [desc[0] for desc in cur.description] if cur.description else []
            rows = cur.fetchall()

        with output_path.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            if columns:
                writer.writerow(columns)
            for row in rows:
                writer.writerow(list(row))
        return len(rows)

    def get_database_size_bytes(self) -> int:
        total = 0
        for suffix in ("", "-wal", "-shm"):
            p = Path(f"{self.db_path}{suffix}")
            if p.exists():
                total += p.stat().st_size
        return total


def format_utc_from_ns(timestamp_ns: int) -> str:
    """Format epoch nanoseconds to ISO-8601 UTC string with millisecond precision."""
    sec, rem_ns = divmod(timestamp_ns, 1_000_000_000)
    ms = rem_ns // 1_000_000
    t = time.gmtime(sec)
    return (
        f"{t.tm_year:04d}-{t.tm_mon:02d}-{t.tm_mday:02d}"
        f"T{t.tm_hour:02d}:{t.tm_min:02d}:{t.tm_sec:02d}.{ms:03d}Z"
    )


__all__ = ["DataProvenance", "MonitorDatabase", "format_utc_from_ns"]
