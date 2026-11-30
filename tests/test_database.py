"""Tests for SQLite WAL persistence, concurrency, retention, and CSV export."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from pathlib import Path

import pytest

from engine.database import (
    GPU_METRICS_V4_COLUMNS,
    PROCESS_SNAPSHOTS_V4_COLUMNS,
    SCHEMA_SQL,
    MonitorDatabase,
    format_utc_from_ns,
)
from shared.constants import (
    DB_SCHEMA_VERSION,
    DataProvenance,
    PowerMetricStatus,
    ProcessEventType,
    SensorStatus,
    SessionPhase,
)
from shared.models import (
    CpuSample,
    DiskSample,
    EtwStatsRecord,
    GpuSample,
    NetworkSample,
    ProcessEvent,
    ProcessSnapshot,
    RamSample,
    SensorReading,
    SessionRecord,
    SystemEventRecord,
    TelemetryBatchItem,
    UserMarker,
)


def _make_item(session_id: str, ts_ns: int) -> TelemetryBatchItem:
    ts_utc = format_utc_from_ns(ts_ns)
    return TelemetryBatchItem(
        session_id=session_id,
        timestamp_utc=ts_utc,
        timestamp_ns=ts_ns,
        monotonic_ns=time.monotonic_ns(),
        session_phase=SessionPhase.NORMAL,
        engine_rss_mb=32.5,
        engine_cpu_percent=0.4,
        cpu=CpuSample(
            total_percent=12.5,
            per_core_percent=[10.0, 15.0],
            freq_current_mhz=2100.0,
            freq_max_mhz=2400.0,
        ),
        ram=RamSample(
            total_bytes=8 * 1024**3,
            available_bytes=2 * 1024**3,
            used_bytes=6 * 1024**3,
            percent=75.0,
        ),
        gpus=[
            GpuSample(
                gpu_index=0,
                name="NVIDIA RTX 4050 Laptop",
                driver_version="621.01",
                status=SensorStatus.AVAILABLE,
                util_gpu_percent=4.0,
                util_mem_percent=1.0,
                vram_total_bytes=6 * 1024**3,
                vram_used_bytes=200 * 1024**2,
                temp_c=49.0,
                power_w=3.2,
                fan_percent=None,
                fan_status=SensorStatus.NOT_SUPPORTED,
            )
        ],
        disks=[
            DiskSample(
                device="PhysicalDrive0",
                read_bytes_s=1024.0,
                write_bytes_s=2048.0,
                read_count_s=2.0,
                write_count_s=4.0,
            )
        ],
        networks=[
            NetworkSample(
                interface_name="Wi-Fi",
                recv_bytes_s=5000.0,
                sent_bytes_s=1200.0,
                packets_recv_s=5.0,
                packets_sent_s=3.0,
                is_up=True,
                speed_mbps=866,
            )
        ],
        sensors=[
            SensorReading(
                hardware_name="NVIDIA RTX 4050 Laptop",
                hardware_type="gpu_nvidia",
                sensor_name="GPU Fan Speed (NVML)",
                sensor_type="fan",
                value=None,
                unit="%",
                status=SensorStatus.NOT_SUPPORTED,
                source_provider="nvml",
            )
        ],
        processes=[
            ProcessSnapshot(
                pid=1234,
                ppid=4,
                create_time_utc=ts_utc,
                name="python.exe",
                exe_path=r"C:\Python\python.exe",
                username="USER",
                status="running",
                cpu_percent=1.5,
                ram_rss_bytes=35 * 1024**2,
            )
        ],
        process_events=[
            ProcessEvent(
                timestamp_utc=ts_utc,
                timestamp_ns=ts_ns,
                pid=1234,
                ppid=4,
                name="python.exe",
                event_type=ProcessEventType.CREATED,
                provenance=DataProvenance.MEASURED,
            )
        ],
    )


def test_wal_batch_write_concurrent_read_and_csv(tmp_path: Path) -> None:
    db_path = tmp_path / "monitor.db"
    db = MonitorDatabase(db_path)
    db.open()
    try:
        assert db.get_journal_mode() == "wal"

        now_ns = time.time_ns()
        session = SessionRecord(
            session_id="sess-001",
            hostname="TEST-HOST",
            os_version="Windows 11",
            cpu_model="i7-13620H",
            ram_total_bytes=8 * 1024**3,
            windows_boot_utc=format_utc_from_ns(now_ns - 60_000_000_000),
            engine_start_utc=format_utc_from_ns(now_ns),
            engine_start_ns=now_ns,
        )
        db.register_session(session)

        old_ns = now_ns - (10 * 86400 * 1_000_000_000)  # 10 days ago
        written = db.write_batch([_make_item("sess-001", old_ns), _make_item("sess-001", now_ns)])
        assert written == 2

        db.insert_user_marker(
            "sess-001",
            UserMarker(
                timestamp_utc=format_utc_from_ns(now_ns),
                timestamp_ns=now_ns,
                marker_type="fan_ramp_perceived",
                note="Ventoinha acelerou na tela de login",
            ),
        )

        # Simulate independent Dashboard read connection while Engine holds WAL connection
        reader = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        try:
            row = reader.execute("SELECT COUNT(*) FROM samples").fetchone()
            assert row[0] == 2
        finally:
            reader.close()

        # Export CSV
        csv_path = tmp_path / "export.csv"
        exported = db.export_query_to_csv(
            "SELECT sample_id, session_phase, engine_rss_mb FROM samples ORDER BY sample_id",
            (),
            csv_path,
        )
        assert exported == 2
        assert csv_path.exists()
        assert "engine_rss_mb" in csv_path.read_text(encoding="utf-8")

        # Retention cleanup (keep 7 days raw -> removes 10-day-old sample + cascades child metrics)
        deleted = db.purge_old_data(retention_days_raw=7, retention_days_events=30, now_ns=now_ns)
        assert deleted["samples"] == 1

        counts = db.get_table_counts()
        assert counts["samples"] == 1
        assert counts["cpu_metrics"] == 1
        assert counts["gpu_metrics"] == 1
        assert counts["user_markers"] == 1

        ok, msg = db.check_integrity()
        assert ok, f"SQLite integrity check failed: {msg}"
    finally:
        db.close()


def test_v1_to_v2_migration_creates_verified_backup_preserves_data_and_is_idempotent(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "legacy_v1.db"
    now_ns = time.time_ns()
    now_utc = format_utc_from_ns(now_ns)

    # Create an authentic schema v1 database populated with existing data
    raw_conn = sqlite3.connect(str(db_path))
    try:
        raw_conn.execute("PRAGMA journal_mode=WAL;")
        raw_conn.executescript(SCHEMA_SQL)
        raw_conn.execute(
            "INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('schema_version', '1')"
        )
        raw_conn.execute(
            """
            INSERT INTO sessions (
                session_id, hostname, os_version, cpu_model, ram_total_bytes,
                windows_boot_utc, engine_start_utc, engine_start_ns,
                engine_end_utc, boot_provenance, notes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "legacy-sess",
                "TUF-TEST",
                "Windows 11",
                "i7-13620H",
                8 * 1024**3,
                now_utc,
                now_utc,
                now_ns,
                now_utc,
                "measured",
                "v1 data",
            ),
        )
        raw_conn.execute(
            """
            INSERT INTO samples (
                session_id, timestamp_utc, timestamp_ns, monotonic_ns,
                session_phase, engine_rss_mb, engine_cpu_percent
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            ("legacy-sess", now_utc, now_ns, 1000, "normal", 42.0, 1.1),
        )
        raw_conn.execute(
            """
            INSERT INTO process_events (
                session_id, timestamp_utc, timestamp_ns, pid, ppid,
                name, exe_path, username, event_type, duration_ms,
                cpu_percent, ram_rss_bytes, disk_io_bytes_s, detail, provenance
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "legacy-sess",
                now_utc,
                now_ns,
                4321,
                100,
                "legacy.exe",
                r"C:\legacy.exe",
                "USER",
                "created",
                None,
                1.0,
                1024,
                0.0,
                "v1 event",
                "measured",
            ),
        )
        raw_conn.commit()
    finally:
        raw_conn.close()

    # Open with MonitorDatabase -> pre-check, backup, transactional v1->v2->v3->v4, post-check
    db = MonitorDatabase(db_path)
    db.open()
    try:
        assert db.get_schema_version() == DB_SCHEMA_VERSION
        ok, msg = db.check_integrity()
        assert ok, msg

        # Verify consistent backup was created and passes quick_check
        assert db.last_migration_backup_path is not None
        assert db.last_migration_backup_path.exists()
        assert f".pre_v{DB_SCHEMA_VERSION}_" in db.last_migration_backup_path.name
        bak_conn = sqlite3.connect(str(db.last_migration_backup_path))
        try:
            assert bak_conn.execute("PRAGMA quick_check").fetchone()[0] == "ok"
            assert (
                bak_conn.execute(
                    "SELECT value FROM schema_meta WHERE key='schema_version'"
                ).fetchone()[0]
                == "1"
            )
            assert bak_conn.execute("SELECT COUNT(*) FROM samples").fetchone()[0] == 1
        finally:
            bak_conn.close()

        # Verify 100% preservation of v1 rows
        counts = db.get_table_counts()
        assert counts["sessions"] == 1
        assert counts["samples"] == 1
        assert counts["process_events"] == 1
        assert counts["schema_migrations"] == 3

        history = db.get_migration_history()
        assert [(h["from_version"], h["to_version"], h["status"]) for h in history] == [
            (1, 2, "ok"),
            (2, 3, "ok"),
            (3, 4, "ok"),
        ]

        # Verify true idempotency when re-executing migrations directly (no duplicates, no downgrade)
        for apply_fn in (db._apply_v1_to_v2, db._apply_v2_to_v3, db._apply_v3_to_v4):
            apply_fn(db._require_conn(), "")
            assert db.get_schema_version() == DB_SCHEMA_VERSION
            assert db.get_table_counts()["schema_migrations"] == 3
            assert [
                (h["from_version"], h["to_version"], h["status"])
                for h in db.get_migration_history()
            ] == [
                (1, 2, "ok"),
                (2, 3, "ok"),
                (3, 4, "ok"),
            ]

        ok2, msg2 = db.check_integrity()
        assert ok2, msg2
        assert db.get_table_counts()["samples"] == 1
    finally:
        db.close()

    # Reopening an already-migrated v4 DB must not create a second backup
    db2 = MonitorDatabase(db_path)
    db2.open()
    try:
        assert db2.get_schema_version() == DB_SCHEMA_VERSION
        assert db2.last_migration_backup_path is None
    finally:
        db2.close()


def test_v2_to_v3_migration_backup_dedup_post_clear_collision_and_reopen(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "legacy_v2.db"
    t1_ns = 1795900000123456700
    t1_utc = format_utc_from_ns(t1_ns)
    t2_ns = t1_ns + 3_600_000_000_000  # +1 hour (after a simulated Event Log clear)
    t2_utc = format_utc_from_ns(t2_ns)

    # Build an authentic schema v2 database (old 3-column UNIQUE index without timestamp_ns)
    raw = sqlite3.connect(str(db_path))
    try:
        raw.execute("PRAGMA journal_mode=WAL;")
        raw.executescript(SCHEMA_SQL)
        raw.execute("INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('schema_version', '1')")
        raw.commit()
        MonitorDatabase._apply_v1_to_v2(raw, "")
        raw.execute(
            """
            INSERT INTO sessions (
                session_id, hostname, os_version, cpu_model, ram_total_bytes,
                windows_boot_utc, engine_start_utc, engine_start_ns,
                engine_end_utc, boot_provenance, notes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "sess-v2-orig",
                "TUF-HOST",
                "Windows 11",
                "i7-13620H",
                8 * 1024**3,
                t1_utc,
                t1_utc,
                t1_ns,
                t1_utc,
                "measured",
                "v2 data",
            ),
        )
        raw.execute(
            """
            INSERT INTO system_events (
                session_id, timestamp_utc, timestamp_ns, channel, provider_name,
                event_id, event_record_id, category, level, description, raw_excerpt, provenance
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "sess-v2-orig",
                t1_utc,
                t1_ns,
                "System",
                "Microsoft-Windows-Kernel-General",
                12,
                100,
                "boot",
                "INFO",
                "Boot before log clear",
                "{}",
                "event_log_reconstructed",
            ),
        )
        raw.commit()
    finally:
        raw.close()

    # Open with MonitorDatabase -> creates verified WAL backup and migrates v2 -> v3 -> v4
    db = MonitorDatabase(db_path)
    db.open()
    try:
        assert db.get_schema_version() == DB_SCHEMA_VERSION
        ok, msg = db.check_integrity()
        assert ok, msg

        # Backup exists, passes quick_check, and preserves pre-migration v2 state
        assert db.last_migration_backup_path is not None
        assert db.last_migration_backup_path.exists()
        assert f".pre_v{DB_SCHEMA_VERSION}_" in db.last_migration_backup_path.name
        bak = sqlite3.connect(str(db.last_migration_backup_path))
        try:
            assert bak.execute("PRAGMA quick_check").fetchone()[0] == "ok"
            assert (
                bak.execute(
                    "SELECT value FROM schema_meta WHERE key='schema_version'"
                ).fetchone()[0]
                == "2"
            )
            assert bak.execute("SELECT COUNT(*) FROM system_events").fetchone()[0] == 1
        finally:
            bak.close()

        # Verify updated UNIQUE index definition includes timestamp_ns
        idx_sql = db._require_conn().execute(
            "SELECT sql FROM sqlite_master WHERE type='index' AND name='uq_system_events_dedup'"
        ).fetchone()[0]
        assert "timestamp_ns" in idx_sql

        # 1. Exact duplicate (same channel, provider, record_id, timestamp_ns) is deduplicated
        dup_event = SystemEventRecord(
            timestamp_utc=t1_utc,
            timestamp_ns=t1_ns,
            channel="System",
            provider_name="Microsoft-Windows-Kernel-General",
            event_id=12,
            event_record_id=100,
            category="boot",
            description="Duplicate read of original boot",
        )
        assert db.insert_system_events("sess-v2-orig", [dup_event]) == 0

        # 2. Same channel, provider, and recycled record_id=100, but NEW timestamp_ns -> accepted!
        post_clear_event = SystemEventRecord(
            timestamp_utc=t2_utc,
            timestamp_ns=t2_ns,
            channel="System",
            provider_name="Microsoft-Windows-Kernel-General",
            event_id=12,
            event_record_id=100,
            category="boot",
            description="New boot after Event Log clear recycled RecordID 100",
        )
        assert db.insert_system_events("sess-v2-orig", [post_clear_event]) == 1
        # Re-inserting the new event is deduplicated again
        assert db.insert_system_events("sess-v2-orig", [post_clear_event]) == 0

        assert db.get_table_counts()["system_events"] == 2
        assert db.get_table_counts()["sessions"] == 1
    finally:
        db.close()

    # Reopen already-migrated v4 DB: no redundant backup, integrity ok, data preserved
    db_reopen = MonitorDatabase(db_path)
    db_reopen.open()
    try:
        assert db_reopen.get_schema_version() == DB_SCHEMA_VERSION
        assert db_reopen.last_migration_backup_path is None
        assert db_reopen.check_integrity() == (True, "ok")
        assert db_reopen.get_table_counts()["system_events"] == 2
    finally:
        db_reopen.close()


def test_v2_system_events_deduplication_etw_stats_and_pid_reuse_keys(tmp_path: Path) -> None:
    db = MonitorDatabase(tmp_path / "v2_features.db")
    db.open()
    try:
        now_ns = time.time_ns()
        now_utc = format_utc_from_ns(now_ns)
        db.register_session(
            SessionRecord(
                session_id="sess-v2",
                hostname="TUF-TEST",
                os_version="Windows 11",
                cpu_model="i7-13620H",
                ram_total_bytes=8 * 1024**3,
                windows_boot_utc=now_utc,
                engine_start_utc=now_utc,
                engine_start_ns=now_ns,
            )
        )

        # Deduplication of system_events on (channel, provider_name, event_record_id)
        sys_events = [
            SystemEventRecord(
                timestamp_utc=now_utc,
                timestamp_ns=now_ns,
                channel="System",
                provider_name="Microsoft-Windows-Kernel-General",
                event_id=12,
                event_record_id=9001,
                category="boot",
                description="OS started",
            ),
            SystemEventRecord(
                timestamp_utc=now_utc,
                timestamp_ns=now_ns + 1000,
                channel="System",
                provider_name="Microsoft-Windows-Kernel-Power",
                event_id=41,
                event_record_id=9002,
                category="unexpected_shutdown",
                level="CRITICAL",
                description="System rebooted without cleanly shutting down first",
            ),
        ]
        assert db.insert_system_events("sess-v2", sys_events) == 2
        assert db.insert_system_events("sess-v2", sys_events) == 0  # Deduplicated!

        # Separate kernel ETW losses vs application queue drops
        db.insert_etw_stats(
            "sess-v2",
            EtwStatsRecord(
                timestamp_utc=now_utc,
                timestamp_ns=now_ns,
                session_name="WindowsSystemMonitor_KernelProcess",
                session_status="running",
                events_received=500,
                events_processed=497,
                etw_events_lost=2,
                etw_buffers_lost=1,
                app_queue_dropped=3,
                active_tracked_processes=240,
                short_lived_detected=18,
                last_event_utc=now_utc,
                last_event_ns=now_ns,
                last_activity_utc=now_utc,
                last_activity_ns=now_ns,
            ),
        )

        # PID reuse disambiguation via process_instance_key & etw_sequence
        db.insert_process_events(
            "sess-v2",
            [
                ProcessEvent(
                    timestamp_utc=now_utc,
                    timestamp_ns=now_ns,
                    pid=7777,
                    ppid=1000,
                    name="first.exe",
                    event_type=ProcessEventType.CREATED,
                    provenance=DataProvenance.ETW_EVENT,
                    process_instance_key=f"7777:{now_ns}:1",
                    session_num=1,
                    etw_sequence=1,
                ),
                ProcessEvent(
                    timestamp_utc=now_utc,
                    timestamp_ns=now_ns + 50_000_000,
                    pid=7777,
                    ppid=2000,
                    name="reused.exe",
                    event_type=ProcessEventType.CREATED,
                    provenance=DataProvenance.ETW_EVENT,
                    process_instance_key=f"7777:{now_ns + 50_000_000}:2",
                    session_num=0,
                    etw_sequence=2,
                ),
            ],
        )

        counts = db.get_table_counts()
        assert counts["system_events"] == 2
        assert counts["etw_stats"] == 1
        assert counts["process_events"] == 2

        row = db._require_conn().execute(
            "SELECT etw_events_lost, etw_buffers_lost, app_queue_dropped, session_status "
            "FROM etw_stats LIMIT 1"
        ).fetchone()
        assert tuple(row) == (2, 1, 3, "running")
    finally:
        db.close()


def _create_authentic_v3_db(db_path: Path) -> None:
    """Create a populated schema v3 database with authentic historical records."""
    t1_ns = 1795901000123456700
    t1_utc = format_utc_from_ns(t1_ns)
    t2_ns = t1_ns + 2_000_000_000
    t2_utc = format_utc_from_ns(t2_ns)

    raw = sqlite3.connect(str(db_path))
    try:
        raw.execute("PRAGMA journal_mode=WAL;")
        raw.execute("PRAGMA foreign_keys=ON;")
        raw.executescript(SCHEMA_SQL)
        raw.execute("INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('schema_version', '1')")
        raw.commit()
        MonitorDatabase._apply_v1_to_v2(raw, "")
        MonitorDatabase._apply_v2_to_v3(raw, "")

        raw.executemany(
            """
            INSERT INTO sessions (
                session_id, hostname, os_version, cpu_model, ram_total_bytes,
                windows_boot_utc, engine_start_utc, engine_start_ns,
                engine_end_utc, boot_provenance, notes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    "sess-v3-a",
                    "TUF-HOST",
                    "Windows 11",
                    "i7-13620H",
                    8 * 1024**3,
                    t1_utc,
                    t1_utc,
                    t1_ns,
                    t2_utc,
                    "measured",
                    "historical session A",
                ),
                (
                    "sess-v3-b",
                    "TUF-HOST",
                    "Windows 11",
                    "i7-13620H",
                    8 * 1024**3,
                    t1_utc,
                    t2_utc,
                    t2_ns,
                    None,
                    "measured",
                    "historical session B",
                ),
            ],
        )

        raw.executemany(
            """
            INSERT INTO samples (
                sample_id, session_id, timestamp_utc, timestamp_ns, monotonic_ns,
                session_phase, engine_rss_mb, engine_cpu_percent
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (1, "sess-v3-a", t1_utc, t1_ns, 1000, "normal", 29.4, 0.3),
                (2, "sess-v3-b", t2_utc, t2_ns, 3000, "idle", 30.1, 0.2),
            ],
        )

        raw.executemany(
            """
            INSERT INTO gpu_metrics (
                sample_id, timestamp_ns, gpu_index, name, driver_version,
                status, util_gpu_percent, util_mem_percent,
                vram_total_bytes, vram_used_bytes, temp_c, power_w,
                power_limit_w, clock_graphics_mhz, clock_memory_mhz,
                fan_percent, fan_status, active_processes_json, provenance
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    1,
                    t1_ns,
                    0,
                    "NVIDIA GeForce RTX 4050 Laptop GPU",
                    "621.40",
                    "available",
                    22.0,
                    8.0,
                    6 * 1024**3,
                    412 * 1024**2,
                    51.0,
                    18.5,
                    140.0,
                    1605.0,
                    7000.0,
                    None,
                    "not_supported",
                    "[]",
                    "measured",
                ),
                (
                    2,
                    t2_ns,
                    0,
                    "NVIDIA GeForce RTX 4050 Laptop GPU",
                    "621.40",
                    "available",
                    None,
                    None,
                    6 * 1024**3,
                    64 * 1024**2,
                    43.0,
                    590.006,
                    140.0,
                    210.0,
                    405.0,
                    None,
                    "not_supported",
                    "[]",
                    "measured",
                ),
            ],
        )

        raw.executemany(
            """
            INSERT INTO process_snapshots (
                sample_id, timestamp_ns, pid, ppid, create_time_utc,
                name, exe_path, username, status, cpu_percent,
                ram_rss_bytes, ram_vms_bytes, disk_read_bytes_s,
                disk_write_bytes_s, gpu_vram_bytes, gpu_util_percent,
                net_connections, uptime_seconds, is_active, provenance
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    1,
                    t1_ns,
                    4096,
                    1000,
                    t1_utc,
                    "python.exe",
                    r"C:\Python\python.exe",
                    "USER",
                    "running",
                    3.2,
                    42 * 1024**2,
                    64 * 1024**2,
                    0.0,
                    512.0,
                    None,
                    None,
                    1,
                    120.0,
                    1,
                    "measured",
                ),
                (
                    2,
                    t2_ns,
                    8192,
                    1000,
                    t2_utc,
                    "dwm.exe",
                    r"C:\Windows\System32\dwm.exe",
                    "DWM-1",
                    "running",
                    1.1,
                    85 * 1024**2,
                    110 * 1024**2,
                    0.0,
                    0.0,
                    128 * 1024**2,
                    2.5,
                    0,
                    600.0,
                    1,
                    "measured",
                ),
            ],
        )

        raw.executemany(
            """
            INSERT INTO sensor_readings (
                sample_id, timestamp_ns, hardware_name, hardware_type,
                sensor_name, sensor_type, value, unit, status,
                source_provider, provenance, detail
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    1,
                    t1_ns,
                    "NVIDIA GeForce RTX 4050 Laptop GPU",
                    "GpuNvidia",
                    "GPU Core",
                    "Temperature",
                    51.0,
                    "C",
                    "available",
                    "nvml",
                    "measured",
                    "",
                ),
                (
                    2,
                    t2_ns,
                    "NVIDIA GeForce RTX 4050 Laptop GPU",
                    "GpuNvidia",
                    "GPU Package Power",
                    "Power",
                    590.006,
                    "W",
                    "available",
                    "nvml",
                    "measured",
                    "",
                ),
            ],
        )

        raw.executemany(
            """
            INSERT INTO system_events (
                session_id, timestamp_utc, timestamp_ns, channel, provider_name,
                event_id, event_record_id, category, level, description, raw_excerpt, provenance
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    "sess-v3-a",
                    t1_utc,
                    t1_ns,
                    "System",
                    "Microsoft-Windows-Kernel-General",
                    12,
                    501,
                    "boot",
                    "INFO",
                    "Historical boot event",
                    "{}",
                    "event_log_reconstructed",
                ),
                (
                    "sess-v3-b",
                    t2_utc,
                    t2_ns,
                    "System",
                    "Microsoft-Windows-Kernel-Power",
                    107,
                    502,
                    "resume",
                    "INFO",
                    "Historical resume event",
                    "{}",
                    "event_log_reconstructed",
                ),
            ],
        )
        raw.commit()
    finally:
        raw.close()


def test_v3_to_v4_migration_preserves_all_historical_rows_and_null_new_columns(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "legacy_v3.db"
    _create_authentic_v3_db(db_path)

    # Snapshot every historical row across all populated tables before migration
    snapshot_tables = (
        "sessions",
        "samples",
        "gpu_metrics",
        "process_snapshots",
        "sensor_readings",
        "system_events",
    )
    pre_rows: dict[str, list[dict[str, object]]] = {}
    pre_conn = sqlite3.connect(str(db_path))
    pre_conn.row_factory = sqlite3.Row
    try:
        assert (
            pre_conn.execute(
                "SELECT value FROM schema_meta WHERE key='schema_version'"
            ).fetchone()[0]
            == "3"
        )
        for tbl in snapshot_tables:
            pre_rows[tbl] = [dict(r) for r in pre_conn.execute(f"SELECT * FROM {tbl}").fetchall()]
    finally:
        pre_conn.close()

    # Open with MonitorDatabase -> creates verified pre-v4 backup and migrates v3 -> v4
    db = MonitorDatabase(db_path)
    db.open()
    try:
        assert db.get_schema_version() == DB_SCHEMA_VERSION == 4
        assert db.check_integrity() == (True, "ok")

        # Verify online backup exists, matches naming convention, passes quick_check, and is v3
        assert db.last_migration_backup_path is not None
        assert db.last_migration_backup_path.exists()
        assert ".pre_v4_" in db.last_migration_backup_path.name
        bak = sqlite3.connect(str(db.last_migration_backup_path))
        try:
            assert bak.execute("PRAGMA quick_check").fetchone()[0] == "ok"
            assert (
                bak.execute(
                    "SELECT value FROM schema_meta WHERE key='schema_version'"
                ).fetchone()[0]
                == "3"
            )
            assert bak.execute("SELECT COUNT(*) FROM gpu_metrics").fetchone()[0] == 2
        finally:
            bak.close()

        conn = db._require_conn()

        # Verify schema_migrations audit trail records 3 -> 4
        history = db.get_migration_history()
        assert [(h["from_version"], h["to_version"], h["status"]) for h in history] == [
            (1, 2, "ok"),
            (2, 3, "ok"),
            (3, 4, "ok"),
        ]
        assert history[-1]["backup_path"] == str(db.last_migration_backup_path)

        # Verify all 15 gpu_metrics v4 columns, 1 process_snapshots v4 column, and index exist
        gpu_cols = {
            str(r[1]): r[4] for r in conn.execute("PRAGMA table_info(gpu_metrics)").fetchall()
        }
        for col_name, _ in GPU_METRICS_V4_COLUMNS:
            assert col_name in gpu_cols
            assert gpu_cols[col_name] == "NULL"

        proc_cols = {
            str(r[1]): r[4] for r in conn.execute("PRAGMA table_info(process_snapshots)").fetchall()
        }
        for col_name, _ in PROCESS_SNAPSHOTS_V4_COLUMNS:
            assert col_name in proc_cols
            assert proc_cols[col_name] == "NULL"

        idx_sql = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='index' AND name='idx_gpu_sample_luid'"
        ).fetchone()
        assert idx_sql is not None
        assert "sample_id" in idx_sql[0] and "adapter_luid" in idx_sql[0]

        # Row-by-row exact preservation check across ALL tables
        for tbl in ("sessions", "samples", "sensor_readings", "system_events"):
            post_rows = [dict(r) for r in conn.execute(f"SELECT * FROM {tbl}").fetchall()]
            assert post_rows == pre_rows[tbl], f"Historical drift in {tbl}"

        post_gpu_rows = [dict(r) for r in conn.execute("SELECT * FROM gpu_metrics").fetchall()]
        assert len(post_gpu_rows) == len(pre_rows["gpu_metrics"]) == 2
        v4_gpu_col_names = [col for col, _ in GPU_METRICS_V4_COLUMNS]
        for pre_r, post_r in zip(pre_rows["gpu_metrics"], post_gpu_rows, strict=True):
            for old_col, old_val in pre_r.items():
                assert post_r[old_col] == old_val
            for new_col in v4_gpu_col_names:
                assert post_r[new_col] is None

        # Explicitly verify historical 590.006 W anomaly row was untouched and not reconstructed
        anom_row = post_gpu_rows[1]
        assert anom_row["power_w"] == 590.006
        assert anom_row["util_gpu_percent"] is None
        assert anom_row["raw_power_mw"] is None
        assert anom_row["power_status"] is None
        assert anom_row["power_anomaly_reason"] is None

        post_proc_rows = [
            dict(r) for r in conn.execute("SELECT * FROM process_snapshots").fetchall()
        ]
        assert len(post_proc_rows) == len(pre_rows["process_snapshots"]) == 2
        for pre_r, post_r in zip(pre_rows["process_snapshots"], post_proc_rows, strict=True):
            for old_col, old_val in pre_r.items():
                assert post_r[old_col] == old_val
            assert post_r["gpu_usage_by_adapter_json"] is None
    finally:
        db.close()

    # Reopening an already-v4 DB must be idempotent: zero new backups, zero duplicate migrations
    backups_dir = db_path.parent / "backups"
    backup_count_before = len(list(backups_dir.glob("*.bak.db")))
    db2 = MonitorDatabase(db_path)
    db2.open()
    try:
        assert db2.get_schema_version() == DB_SCHEMA_VERSION == 4
        assert db2.last_migration_backup_path is None
        assert len(list(backups_dir.glob("*.bak.db"))) == backup_count_before
        assert len(db2.get_migration_history()) == 3
        assert db2.check_integrity() == (True, "ok")
    finally:
        db2.close()


def test_v3_to_v4_rollback_on_post_ddl_failure_and_future_schema_rejection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "rollback_v3.db"
    _create_authentic_v3_db(db_path)

    v4_gpu_names = {col for col, _ in GPU_METRICS_V4_COLUMNS}
    v4_proc_names = {col for col, _ in PROCESS_SNAPSHOTS_V4_COLUMNS}
    ddl_observed_before_failure = False

    def _fail_after_ddl(
        conn: sqlite3.Connection,
        _now_utc: str,
        _backup_path_str: str,
    ) -> None:
        nonlocal ddl_observed_before_failure
        gpu_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(gpu_metrics)").fetchall()}
        proc_cols = {
            str(r[1]) for r in conn.execute("PRAGMA table_info(process_snapshots)").fetchall()
        }
        idx = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='index' AND name='idx_gpu_sample_luid'"
        ).fetchone()
        assert v4_gpu_names.issubset(gpu_cols)
        assert v4_proc_names.issubset(proc_cols)
        assert idx is not None
        ddl_observed_before_failure = True
        raise sqlite3.OperationalError("simulated post-DDL failure inside v3->v4 transaction")

    monkeypatch.setattr(MonitorDatabase, "_finalize_v3_to_v4_metadata", staticmethod(_fail_after_ddl))

    db_failed = MonitorDatabase(db_path)
    with pytest.raises(sqlite3.OperationalError, match="simulated post-DDL failure"):
        db_failed.open()

    assert ddl_observed_before_failure is True

    # Verify full transactional DDL rollback: schema still v3, ZERO v4 columns/index, intact data
    check_conn = sqlite3.connect(str(db_path))
    try:
        assert check_conn.execute("PRAGMA quick_check").fetchone()[0] == "ok"
        assert (
            check_conn.execute(
                "SELECT value FROM schema_meta WHERE key='schema_version'"
            ).fetchone()[0]
            == "3"
        )
        gpu_cols_after = {
            str(r[1]) for r in check_conn.execute("PRAGMA table_info(gpu_metrics)").fetchall()
        }
        proc_cols_after = {
            str(r[1])
            for r in check_conn.execute("PRAGMA table_info(process_snapshots)").fetchall()
        }
        assert gpu_cols_after.isdisjoint(v4_gpu_names)
        assert proc_cols_after.isdisjoint(v4_proc_names)
        assert (
            check_conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND name='idx_gpu_sample_luid'"
            ).fetchone()
            is None
        )
        migs = check_conn.execute(
            "SELECT from_version, to_version FROM schema_migrations ORDER BY id"
        ).fetchall()
        assert migs == [(1, 2), (2, 3)]
        assert check_conn.execute("SELECT COUNT(*) FROM gpu_metrics").fetchone()[0] == 2
        assert (
            check_conn.execute(
                "SELECT power_w FROM gpu_metrics WHERE sample_id = 2"
            ).fetchone()[0]
            == 590.006
        )
    finally:
        check_conn.close()

    # Recovery after transient error: unpatch and reopen cleanly to v4
    monkeypatch.undo()
    db_recovered = MonitorDatabase(db_path)
    db_recovered.open()
    try:
        assert db_recovered.get_schema_version() == DB_SCHEMA_VERSION == 4
        assert db_recovered.check_integrity() == (True, "ok")
        assert db_recovered.get_table_counts()["gpu_metrics"] == 2
    finally:
        db_recovered.close()

    # Future schema rejection (v5 > supported v4)
    future_db = tmp_path / "future_v5.db"
    f_conn = sqlite3.connect(str(future_db))
    try:
        f_conn.executescript(SCHEMA_SQL)
        f_conn.execute(
            "INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('schema_version', '5')"
        )
        f_conn.commit()
    finally:
        f_conn.close()

    with pytest.raises(RuntimeError, match="schema v5 is newer than supported v4"):
        MonitorDatabase(future_db).open()


def test_v4_dual_gpu_and_process_adapter_breakdown_persistence(tmp_path: Path) -> None:
    # Verify SensorStatus untouched and PowerMetricStatus exposes all 6 unambiguous states
    assert [s.value for s in SensorStatus] == [
        "available",
        "unavailable",
        "not_supported",
        "read_error",
    ]
    assert [s.value for s in PowerMetricStatus] == [
        "available",
        "skipped",
        "unavailable",
        "not_supported",
        "error",
        "anomaly",
    ]

    db = MonitorDatabase(tmp_path / "dual_gpu_v4.db")
    db.open()
    try:
        assert db.get_schema_version() == DB_SCHEMA_VERSION == 4
        t1_ns = time.time_ns()
        t1_utc = format_utc_from_ns(t1_ns)
        t2_ns = t1_ns + 1_000_000_000
        t2_utc = format_utc_from_ns(t2_ns)

        db.register_session(
            SessionRecord(
                session_id="sess-dual-v4",
                hostname="TUF-HYBRID",
                os_version="Windows 11",
                cpu_model="i7-13620H",
                ram_total_bytes=8 * 1024**3,
                windows_boot_utc=t1_utc,
                engine_start_utc=t1_utc,
                engine_start_ns=t1_ns,
            )
        )

        igpu_engines = json.dumps({"3D": 6.4, "Copy": 0.2}, separators=(",", ":"))
        dgpu_engines = json.dumps({"3D": 18.5, "VideoDecode": 0.0}, separators=(",", ":"))
        proc_gpu_breakdown = json.dumps(
            {
                "0x00000000:0x00010A4C": {"3D": 4.1, "vram_bytes": 64 * 1024**2},
                "0x00000000:0x00011C84": {"3D": 18.5, "vram_bytes": 512 * 1024**2},
            },
            separators=(",", ":"),
        )

        # Sample 1: Hybrid dual-GPU (Intel iGPU + NVIDIA dGPU with preserved 590006 mW anomaly)
        base_cpu = CpuSample(
            total_percent=8.0,
            per_core_percent=[6.0, 10.0],
            freq_current_mhz=2200.0,
            freq_max_mhz=4900.0,
        )
        base_ram = RamSample(
            total_bytes=8 * 1024**3,
            available_bytes=3 * 1024**3,
            used_bytes=5 * 1024**3,
            percent=62.5,
        )
        dual_item = TelemetryBatchItem(
            session_id="sess-dual-v4",
            timestamp_utc=t1_utc,
            timestamp_ns=t1_ns,
            monotonic_ns=time.monotonic_ns(),
            session_phase=SessionPhase.NORMAL,
            engine_rss_mb=33.0,
            engine_cpu_percent=0.5,
            cpu=base_cpu,
            ram=base_ram,
            gpus=[
                GpuSample(
                    gpu_index=0,
                    name="Intel(R) UHD Graphics",
                    driver_version="32.0.101.6737",
                    status=SensorStatus.AVAILABLE,
                    util_gpu_percent=6.4,
                    vram_total_bytes=128 * 1024**2,
                    vram_used_bytes=96 * 1024**2,
                    power_w=None,
                    adapter_luid="0x00000000:0x00010A4C",
                    vendor_id=0x8086,
                    device_id=0xA7A0,
                    gpu_role="igpu",
                    runtime_state="ACTIVE",
                    pnp_power_state="D0",
                    pnp_power_semantics="last_reported_pnp_state",
                    shared_mem_used_bytes=420 * 1024**2,
                    shared_mem_total_bytes=3950 * 1024**2,
                    engines_json=igpu_engines,
                    raw_power_mw=None,
                    power_status=PowerMetricStatus.NOT_SUPPORTED,
                    power_anomaly_reason=None,
                    nvml_authorized=False,
                    pstate=None,
                ),
                GpuSample(
                    gpu_index=1,
                    name="NVIDIA GeForce RTX 4050 Laptop GPU",
                    driver_version="621.40",
                    status=SensorStatus.AVAILABLE,
                    util_gpu_percent=18.5,
                    util_mem_percent=4.0,
                    vram_total_bytes=6 * 1024**3,
                    vram_used_bytes=512 * 1024**2,
                    temp_c=52.0,
                    power_w=None,
                    power_limit_w=140.0,
                    adapter_luid="0x00000000:0x00011C84",
                    vendor_id=0x10DE,
                    device_id=0x28A1,
                    gpu_role="dgpu",
                    runtime_state="ACTIVE",
                    pnp_power_state="D0",
                    pnp_power_semantics="last_reported_pnp_state",
                    shared_mem_used_bytes=32 * 1024**2,
                    shared_mem_total_bytes=3950 * 1024**2,
                    engines_json=dgpu_engines,
                    raw_power_mw=590006,
                    power_status=PowerMetricStatus.ANOMALY,
                    power_anomaly_reason="nvml_power_exceeds_plausible_envelope_590006mw",
                    nvml_authorized=True,
                    pstate=8,
                ),
            ],
            processes=[
                ProcessSnapshot(
                    pid=4242,
                    ppid=1000,
                    create_time_utc=t1_utc,
                    name="render_app.exe",
                    exe_path=r"C:\Apps\render_app.exe",
                    username="USER",
                    status="running",
                    cpu_percent=11.0,
                    ram_rss_bytes=256 * 1024**2,
                    gpu_vram_bytes=576 * 1024**2,
                    gpu_util_percent=18.5,
                    gpu_usage_by_adapter_json=proc_gpu_breakdown,
                )
            ],
        )

        # Sample 2: Legacy constructor call (no v4 kwargs) -> all v4 columns remain NULL
        legacy_gpu = GpuSample(
            gpu_index=0,
            name="Legacy Adapter",
            driver_version="1.0",
            status=SensorStatus.UNAVAILABLE,
        )
        legacy_proc = ProcessSnapshot(
            pid=1111,
            ppid=4,
            create_time_utc=t2_utc,
            name="legacy_proc.exe",
            exe_path=None,
            username=None,
            status="running",
            cpu_percent=0.5,
            ram_rss_bytes=16 * 1024**2,
        )
        assert legacy_gpu.adapter_luid is None
        assert legacy_gpu.power_status is None
        assert legacy_proc.gpu_usage_by_adapter_json is None

        legacy_item = TelemetryBatchItem(
            session_id="sess-dual-v4",
            timestamp_utc=t2_utc,
            timestamp_ns=t2_ns,
            monotonic_ns=time.monotonic_ns(),
            session_phase=SessionPhase.IDLE,
            engine_rss_mb=33.0,
            engine_cpu_percent=0.1,
            cpu=base_cpu,
            ram=base_ram,
            gpus=[legacy_gpu],
            processes=[legacy_proc],
        )

        assert db.write_batch([dual_item, legacy_item]) == 2

        conn = db._require_conn()
        gpu_rows = [
            dict(r)
            for r in conn.execute("SELECT * FROM gpu_metrics ORDER BY sample_id, gpu_index").fetchall()
        ]
        assert len(gpu_rows) == 3

        igpu_row, dgpu_row, legacy_row = gpu_rows
        assert igpu_row["gpu_index"] == 0
        assert igpu_row["adapter_luid"] == "0x00000000:0x00010A4C"
        assert igpu_row["vendor_id"] == 0x8086
        assert igpu_row["device_id"] == 0xA7A0
        assert igpu_row["gpu_role"] == "igpu"
        assert igpu_row["runtime_state"] == "ACTIVE"
        assert igpu_row["pnp_power_state"] == "D0"
        assert igpu_row["pnp_power_semantics"] == "last_reported_pnp_state"
        assert igpu_row["shared_mem_used_bytes"] == 420 * 1024**2
        assert igpu_row["shared_mem_total_bytes"] == 3950 * 1024**2
        assert igpu_row["engines_json"] == igpu_engines
        assert igpu_row["raw_power_mw"] is None
        assert igpu_row["power_w"] is None
        assert igpu_row["power_status"] == "not_supported"
        assert igpu_row["power_anomaly_reason"] is None
        assert igpu_row["nvml_authorized"] == 0
        assert igpu_row["pstate"] is None

        assert dgpu_row["gpu_index"] == 1
        assert dgpu_row["adapter_luid"] == "0x00000000:0x00011C84"
        assert dgpu_row["vendor_id"] == 0x10DE
        assert dgpu_row["device_id"] == 0x28A1
        assert dgpu_row["gpu_role"] == "dgpu"
        assert dgpu_row["runtime_state"] == "ACTIVE"
        assert dgpu_row["pnp_power_state"] == "D0"
        assert dgpu_row["pnp_power_semantics"] == "last_reported_pnp_state"
        assert dgpu_row["shared_mem_used_bytes"] == 32 * 1024**2
        assert dgpu_row["shared_mem_total_bytes"] == 3950 * 1024**2
        assert dgpu_row["engines_json"] == dgpu_engines
        assert dgpu_row["raw_power_mw"] == 590006
        assert dgpu_row["power_w"] is None
        assert dgpu_row["power_status"] == "anomaly"
        assert dgpu_row["power_anomaly_reason"] == "nvml_power_exceeds_plausible_envelope_590006mw"
        assert dgpu_row["nvml_authorized"] == 1
        assert dgpu_row["pstate"] == 8

        for col_name, _ in GPU_METRICS_V4_COLUMNS:
            assert legacy_row[col_name] is None

        proc_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT pid, gpu_usage_by_adapter_json FROM process_snapshots ORDER BY sample_id"
            ).fetchall()
        ]
        assert proc_rows == [
            {"pid": 4242, "gpu_usage_by_adapter_json": proc_gpu_breakdown},
            {"pid": 1111, "gpu_usage_by_adapter_json": None},
        ]
    finally:
        db.close()


def test_backup_same_second_and_same_timestamp_never_collides_or_overwrites(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "collision_test.db"
    db = MonitorDatabase(db_path)
    db.open()
    try:
        conn = db._require_conn()

        # Freeze timestamp to exact same microsecond -> forces worst-case same-second collision
        frozen_stamp = "20261129_231000_123456"
        monkeypatch.setattr(MonitorDatabase, "_utc_backup_stamp", staticmethod(lambda: frozen_stamp))

        bak1 = db._create_unique_pre_migration_backup(conn)
        bak1_sha = hashlib.sha256(bak1.read_bytes()).hexdigest()

        # Direct _create_online_backup must refuse to overwrite an existing destination
        with pytest.raises(FileExistsError, match="Refusing to overwrite existing backup"):
            MonitorDatabase._create_online_backup(conn, bak1)
        assert hashlib.sha256(bak1.read_bytes()).hexdigest() == bak1_sha

        # Second unique backup with identical timestamp must pick collision-safe suffix
        bak2 = db._create_unique_pre_migration_backup(conn)
        assert bak2 != bak1
        assert bak1.exists() and bak2.exists()
        assert bak2.name.endswith(f"_{frozen_stamp}_001.bak.db")
        assert hashlib.sha256(bak1.read_bytes()).hexdigest() == bak1_sha

        for bak in (bak1, bak2):
            c = sqlite3.connect(str(bak))
            try:
                assert c.execute("PRAGMA quick_check").fetchone()[0] == "ok"
            finally:
                c.close()

        # No leftover temporary files
        backups_dir = db_path.parent / "backups"
        assert sorted(p.name for p in backups_dir.iterdir()) == sorted([bak1.name, bak2.name])
    finally:
        db.close()


def test_backup_failure_during_copy_and_quick_check_cleans_temp_and_preserves_main_db(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "backup_fail_v3.db"
    _create_authentic_v3_db(db_path)
    backups_dir = db_path.parent / "backups"

    # Case A: Failure partway through online backup copy (after writing partial data to dest)
    def _failing_backup_copy(
        _source_conn: sqlite3.Connection,
        dest_conn: sqlite3.Connection,
    ) -> None:
        dest_conn.execute("CREATE TABLE partial_trash (x INTEGER)")
        dest_conn.commit()
        raise OSError("simulated disk full during backup copy")

    monkeypatch.setattr(MonitorDatabase, "_run_backup_copy", staticmethod(_failing_backup_copy))
    db_fail_copy = MonitorDatabase(db_path)
    with pytest.raises(OSError, match="simulated disk full"):
        db_fail_copy.open()
    assert db_fail_copy.last_migration_backup_path is None
    assert list(backups_dir.iterdir()) == []

    # Main DB remained strictly at v3 with all historical rows intact
    c = sqlite3.connect(str(db_path))
    try:
        assert c.execute("PRAGMA quick_check").fetchone()[0] == "ok"
        assert (
            c.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()[0]
            == "3"
        )
        assert c.execute("SELECT COUNT(*) FROM gpu_metrics").fetchone()[0] == 2
    finally:
        c.close()

    # Case B: Failure during backup PRAGMA quick_check verification
    monkeypatch.undo()

    def _failing_quick_check(_dest_conn: sqlite3.Connection) -> None:
        raise RuntimeError("Backup integrity check failed: malformed")

    monkeypatch.setattr(
        MonitorDatabase, "_verify_backup_integrity", staticmethod(_failing_quick_check)
    )
    db_fail_qc = MonitorDatabase(db_path)
    with pytest.raises(RuntimeError, match="Backup integrity check failed: malformed"):
        db_fail_qc.open()
    assert db_fail_qc.last_migration_backup_path is None
    assert list(backups_dir.iterdir()) == []

    c2 = sqlite3.connect(str(db_path))
    try:
        assert c2.execute("PRAGMA quick_check").fetchone()[0] == "ok"
        assert (
            c2.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()[0]
            == "3"
        )
        assert c2.execute("SELECT COUNT(*) FROM gpu_metrics").fetchone()[0] == 2
    finally:
        c2.close()

    # Case C: Recovery after removing transient backup failure
    monkeypatch.undo()
    db_ok = MonitorDatabase(db_path)
    db_ok.open()
    try:
        assert db_ok.get_schema_version() == DB_SCHEMA_VERSION == 4
        assert db_ok.last_migration_backup_path is not None
        assert db_ok.last_migration_backup_path.exists()
        assert db_ok.check_integrity() == (True, "ok")
        assert db_ok.get_table_counts()["gpu_metrics"] == 2
    finally:
        db_ok.close()


def test_preexisting_unversioned_or_invalid_schema_db_refused_without_modification(
    tmp_path: Path,
) -> None:
    # Case A: Foreign SQLite database (no schema_meta table, DELETE journal mode)
    foreign_db = tmp_path / "foreign_app.db"
    raw = sqlite3.connect(str(foreign_db))
    try:
        raw.execute("CREATE TABLE foreign_app_data (id INTEGER PRIMARY KEY, payload TEXT)")
        raw.execute("INSERT INTO foreign_app_data VALUES (1, 'do-not-touch')")
        raw.commit()
    finally:
        raw.close()

    pre_sha = hashlib.sha256(foreign_db.read_bytes()).hexdigest()
    with pytest.raises(RuntimeError, match="no valid schema_version"):
        MonitorDatabase(foreign_db).open()

    # File must be byte-for-byte identical (not even WAL header mutation or SCHEMA_SQL)
    assert hashlib.sha256(foreign_db.read_bytes()).hexdigest() == pre_sha
    assert not Path(f"{foreign_db}-wal").exists()
    check = sqlite3.connect(str(foreign_db))
    try:
        tables = {
            str(r[0])
            for r in check.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        assert tables == {"foreign_app_data"}
        assert check.execute("SELECT payload FROM foreign_app_data WHERE id = 1").fetchone()[0] == (
            "do-not-touch"
        )
    finally:
        check.close()

    # Case B: Preexisting DB with non-numeric schema_version
    bad_ver_db = tmp_path / "bad_ver.db"
    raw2 = sqlite3.connect(str(bad_ver_db))
    try:
        raw2.execute("CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        raw2.execute("INSERT INTO schema_meta VALUES ('schema_version', 'corrupt')")
        raw2.commit()
    finally:
        raw2.close()
    bad_sha = hashlib.sha256(bad_ver_db.read_bytes()).hexdigest()
    with pytest.raises(RuntimeError, match="no valid schema_version"):
        MonitorDatabase(bad_ver_db).open()
    assert hashlib.sha256(bad_ver_db.read_bytes()).hexdigest() == bad_sha

    # Case C: Preexisting DB with schema_version = '0'
    zero_ver_db = tmp_path / "zero_ver.db"
    raw3 = sqlite3.connect(str(zero_ver_db))
    try:
        raw3.execute("CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        raw3.execute("INSERT INTO schema_meta VALUES ('schema_version', '0')")
        raw3.commit()
    finally:
        raw3.close()
    zero_sha = hashlib.sha256(zero_ver_db.read_bytes()).hexdigest()
    with pytest.raises(RuntimeError, match="no valid schema_version"):
        MonitorDatabase(zero_ver_db).open()
    assert hashlib.sha256(zero_ver_db.read_bytes()).hexdigest() == zero_sha


def test_v1_to_v4_intermediate_failure_and_retry_preserves_original_v1_backup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "chain_fail_v1.db"
    t1_ns = 1795902000123456700
    t1_utc = format_utc_from_ns(t1_ns)

    # Build authentic v1 DB with sessions, samples, gpu_metrics (590.006 W), and process_snapshots
    raw = sqlite3.connect(str(db_path))
    try:
        raw.execute("PRAGMA journal_mode=WAL;")
        raw.executescript(SCHEMA_SQL)
        raw.execute("INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('schema_version', '1')")
        raw.execute(
            """
            INSERT INTO sessions (
                session_id, hostname, os_version, cpu_model, ram_total_bytes,
                windows_boot_utc, engine_start_utc, engine_start_ns,
                engine_end_utc, boot_provenance, notes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "sess-v1-chain",
                "TUF-HOST",
                "Windows 11",
                "i7-13620H",
                8 * 1024**3,
                t1_utc,
                t1_utc,
                t1_ns,
                t1_utc,
                "measured",
                "v1 chain data",
            ),
        )
        raw.execute(
            """
            INSERT INTO samples (
                sample_id, session_id, timestamp_utc, timestamp_ns, monotonic_ns,
                session_phase, engine_rss_mb, engine_cpu_percent
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (1, "sess-v1-chain", t1_utc, t1_ns, 500, "idle", 28.0, 0.2),
        )
        raw.execute(
            """
            INSERT INTO gpu_metrics (
                sample_id, timestamp_ns, gpu_index, name, driver_version,
                status, util_gpu_percent, util_mem_percent,
                vram_total_bytes, vram_used_bytes, temp_c, power_w,
                power_limit_w, clock_graphics_mhz, clock_memory_mhz,
                fan_percent, fan_status, active_processes_json, provenance
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                1,
                t1_ns,
                0,
                "NVIDIA GeForce RTX 4050 Laptop GPU",
                "621.40",
                "available",
                None,
                None,
                6 * 1024**3,
                64 * 1024**2,
                42.0,
                590.006,
                140.0,
                210.0,
                405.0,
                None,
                "not_supported",
                "[]",
                "measured",
            ),
        )
        raw.execute(
            """
            INSERT INTO process_snapshots (
                sample_id, timestamp_ns, pid, ppid, create_time_utc,
                name, exe_path, username, status, cpu_percent,
                ram_rss_bytes, ram_vms_bytes, disk_read_bytes_s,
                disk_write_bytes_s, gpu_vram_bytes, gpu_util_percent,
                net_connections, uptime_seconds, is_active, provenance
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                1,
                t1_ns,
                2222,
                1000,
                t1_utc,
                "app.exe",
                r"C:\app.exe",
                "USER",
                "running",
                1.5,
                32 * 1024**2,
                48 * 1024**2,
                0.0,
                0.0,
                None,
                None,
                0,
                30.0,
                1,
                "measured",
            ),
        )
        raw.commit()
    finally:
        raw.close()

    # Freeze backup timestamp to prove retry in same second/microsecond never overwrites original v1 backup
    frozen_stamp = "20261129_231500_654321"
    monkeypatch.setattr(MonitorDatabase, "_utc_backup_stamp", staticmethod(lambda: frozen_stamp))

    def _fail_v4_step(
        _conn: sqlite3.Connection,
        _now_utc: str,
        _backup_path_str: str,
    ) -> None:
        raise sqlite3.OperationalError("simulated failure on final v3->v4 hop")

    monkeypatch.setattr(MonitorDatabase, "_finalize_v3_to_v4_metadata", staticmethod(_fail_v4_step))

    db_first = MonitorDatabase(db_path)
    with pytest.raises(sqlite3.OperationalError, match="simulated failure on final v3->v4 hop"):
        db_first.open()

    orig_v1_backup = db_first.last_migration_backup_path
    assert orig_v1_backup is not None and orig_v1_backup.exists()
    orig_v1_backup_sha = hashlib.sha256(orig_v1_backup.read_bytes()).hexdigest()

    # Verify original backup preserves schema v1 cleanly
    b1 = sqlite3.connect(str(orig_v1_backup))
    try:
        assert b1.execute("PRAGMA quick_check").fetchone()[0] == "ok"
        assert (
            b1.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()[0]
            == "1"
        )
        assert b1.execute("SELECT power_w FROM gpu_metrics").fetchone()[0] == 590.006
    finally:
        b1.close()

    # Main DB stopped cleanly at v3 (v1->v2 and v2->v3 committed; v3->v4 rolled back completely)
    mid = sqlite3.connect(str(db_path))
    try:
        assert (
            mid.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()[0]
            == "3"
        )
        gcols_mid = {str(r[1]) for r in mid.execute("PRAGMA table_info(gpu_metrics)").fetchall()}
        assert gcols_mid.isdisjoint({col for col, _ in GPU_METRICS_V4_COLUMNS})
    finally:
        mid.close()

    # Retry with the SAME frozen timestamp after removing failure -> must create distinct 2nd backup
    monkeypatch.undo()
    monkeypatch.setattr(MonitorDatabase, "_utc_backup_stamp", staticmethod(lambda: frozen_stamp))

    db_retry = MonitorDatabase(db_path)
    db_retry.open()
    try:
        assert db_retry.get_schema_version() == DB_SCHEMA_VERSION == 4
        assert db_retry.check_integrity() == (True, "ok")

        second_backup = db_retry.last_migration_backup_path
        assert second_backup is not None and second_backup.exists()
        assert second_backup != orig_v1_backup
        assert second_backup.name.endswith(f"_{frozen_stamp}_001.bak.db")

        # Original v1 backup MUST remain byte-for-byte untouched!
        assert hashlib.sha256(orig_v1_backup.read_bytes()).hexdigest() == orig_v1_backup_sha

        b2 = sqlite3.connect(str(second_backup))
        try:
            assert b2.execute("PRAGMA quick_check").fetchone()[0] == "ok"
            assert (
                b2.execute(
                    "SELECT value FROM schema_meta WHERE key='schema_version'"
                ).fetchone()[0]
                == "3"
            )
        finally:
            b2.close()

        # Verify zero duplicate migration entries and full historical preservation
        history = db_retry.get_migration_history()
        assert [(h["from_version"], h["to_version"], h["status"]) for h in history] == [
            (1, 2, "ok"),
            (2, 3, "ok"),
            (3, 4, "ok"),
        ]
        conn = db_retry._require_conn()
        gpu_row = dict(conn.execute("SELECT * FROM gpu_metrics").fetchone())
        assert gpu_row["power_w"] == 590.006
        for col_name, _ in GPU_METRICS_V4_COLUMNS:
            assert gpu_row[col_name] is None
        proc_row = dict(conn.execute("SELECT * FROM process_snapshots").fetchone())
        assert proc_row["pid"] == 2222
        assert proc_row["gpu_usage_by_adapter_json"] is None
    finally:
        db_retry.close()


def test_v4_all_six_power_statuses_zero_vs_null_and_invalid_validation(tmp_path: Path) -> None:
    db = MonitorDatabase(tmp_path / "power_validation_v4.db")
    db.open()
    try:
        t0_ns = time.time_ns()
        t0_utc = format_utc_from_ns(t0_ns)
        db.register_session(
            SessionRecord(
                session_id="sess-pwr-val",
                hostname="TUF-TEST",
                os_version="Windows 11",
                cpu_model="i7-13620H",
                ram_total_bytes=8 * 1024**3,
                windows_boot_utc=t0_utc,
                engine_start_utc=t0_utc,
                engine_start_ns=t0_ns,
            )
        )

        base_cpu = CpuSample(
            total_percent=5.0,
            per_core_percent=[5.0],
            freq_current_mhz=2000.0,
            freq_max_mhz=4900.0,
        )
        base_ram = RamSample(
            total_bytes=8 * 1024**3,
            available_bytes=4 * 1024**3,
            used_bytes=4 * 1024**3,
            percent=50.0,
        )

        # Persist all 6 PowerMetricStatus states (mix of Enum and valid str) + 0 vs None values
        all_states: list[tuple[PowerMetricStatus | str | None, int | None, bool | None, int | None]] = [
            (PowerMetricStatus.AVAILABLE, 0, True, 0),
            (PowerMetricStatus.SKIPPED, None, False, None),
            (PowerMetricStatus.UNAVAILABLE, None, None, None),
            ("not_supported", None, False, None),
            ("error", 0, True, 0),
            (PowerMetricStatus.ANOMALY, 590006, True, 8),
            (None, None, None, None),
        ]

        items: list[TelemetryBatchItem] = []
        for idx, (pwr_st, raw_mw, nvml_auth, pstate_val) in enumerate(all_states):
            ts_ns = t0_ns + idx * 1_000_000_000
            items.append(
                TelemetryBatchItem(
                    session_id="sess-pwr-val",
                    timestamp_utc=format_utc_from_ns(ts_ns),
                    timestamp_ns=ts_ns,
                    monotonic_ns=time.monotonic_ns(),
                    session_phase=SessionPhase.NORMAL,
                    engine_rss_mb=30.0,
                    engine_cpu_percent=0.1,
                    cpu=base_cpu,
                    ram=base_ram,
                    gpus=[
                        GpuSample(
                            gpu_index=0,
                            name="Test GPU",
                            driver_version="621.40",
                            status=SensorStatus.AVAILABLE,
                            power_w=0.0 if raw_mw == 0 else None,
                            vendor_id=0 if idx == 0 else 0x10DE,
                            device_id=0 if idx == 0 else 0x28A1,
                            shared_mem_used_bytes=0 if idx == 0 else None,
                            shared_mem_total_bytes=0 if idx == 0 else None,
                            raw_power_mw=raw_mw,
                            power_status=pwr_st,
                            nvml_authorized=nvml_auth,
                            pstate=pstate_val,
                        )
                    ],
                )
            )

        assert db.write_batch(items) == len(all_states)

        conn = db._require_conn()
        rows = [
            dict(r)
            for r in conn.execute(
                "SELECT vendor_id, device_id, shared_mem_used_bytes, shared_mem_total_bytes, "
                "power_w, raw_power_mw, power_status, nvml_authorized, pstate "
                "FROM gpu_metrics ORDER BY sample_id"
            ).fetchall()
        ]
        assert len(rows) == 7

        # Verify all 6 enum states + None persisted accurately
        assert [r["power_status"] for r in rows] == [
            "available",
            "skipped",
            "unavailable",
            "not_supported",
            "error",
            "anomaly",
            None,
        ]
        # Verify legitimate 0 values are strictly 0 (not coerced to NULL)
        assert rows[0]["vendor_id"] == 0
        assert rows[0]["device_id"] == 0
        assert rows[0]["shared_mem_used_bytes"] == 0
        assert rows[0]["shared_mem_total_bytes"] == 0
        assert rows[0]["power_w"] == 0.0
        assert rows[0]["raw_power_mw"] == 0
        assert rows[0]["pstate"] == 0
        assert rows[0]["nvml_authorized"] == 1
        # Verify False -> 0 and None -> None
        assert rows[1]["nvml_authorized"] == 0
        assert rows[2]["nvml_authorized"] is None
        assert rows[2]["raw_power_mw"] is None
        assert rows[2]["pstate"] is None

        # Invalid power_status must raise ValueError and roll back cleanly (no silent coercion)
        for bad_status in ("invalid_state", "", "AVAILABLE", 123):
            bad_item = TelemetryBatchItem(
                session_id="sess-pwr-val",
                timestamp_utc=format_utc_from_ns(t0_ns + 99_000_000_000),
                timestamp_ns=t0_ns + 99_000_000_000,
                monotonic_ns=time.monotonic_ns(),
                session_phase=SessionPhase.NORMAL,
                engine_rss_mb=30.0,
                engine_cpu_percent=0.1,
                cpu=base_cpu,
                ram=base_ram,
                gpus=[
                    GpuSample(
                        gpu_index=0,
                        name="Bad Status GPU",
                        driver_version="621.40",
                        status=SensorStatus.AVAILABLE,
                        power_status=bad_status,  # type: ignore[arg-type]
                    )
                ],
            )
            with pytest.raises(ValueError, match="Invalid power_status"):
                db.write_batch([bad_item])

        # Invalid nvml_authorized non-bool values must raise ValueError and roll back cleanly
        for bad_auth in (2, -1, "true"):
            bad_auth_item = TelemetryBatchItem(
                session_id="sess-pwr-val",
                timestamp_utc=format_utc_from_ns(t0_ns + 100_000_000_000),
                timestamp_ns=t0_ns + 100_000_000_000,
                monotonic_ns=time.monotonic_ns(),
                session_phase=SessionPhase.NORMAL,
                engine_rss_mb=30.0,
                engine_cpu_percent=0.1,
                cpu=base_cpu,
                ram=base_ram,
                gpus=[
                    GpuSample(
                        gpu_index=0,
                        name="Bad Auth GPU",
                        driver_version="621.40",
                        status=SensorStatus.AVAILABLE,
                        nvml_authorized=bad_auth,  # type: ignore[arg-type]
                    )
                ],
            )
            with pytest.raises(ValueError, match="nvml_authorized must be bool or None"):
                db.write_batch([bad_auth_item])

        # Count must still be exactly 7 (all invalid writes rolled back cleanly)
        assert db.get_table_counts()["samples"] == 7
        assert db.get_table_counts()["gpu_metrics"] == 7
    finally:
        db.close()

