"""Tests for SQLite WAL persistence, concurrency, retention, and CSV export."""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path

from engine.database import SCHEMA_SQL, MonitorDatabase, format_utc_from_ns
from shared.constants import DataProvenance, ProcessEventType, SensorStatus, SessionPhase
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

    # Open with MonitorDatabase -> triggers pre-check, consistent backup, transactional v1->v2->v3, post-check
    db = MonitorDatabase(db_path)
    db.open()
    try:
        assert db.get_schema_version() == 3
        ok, msg = db.check_integrity()
        assert ok, msg

        # Verify consistent backup was created and passes quick_check
        assert db.last_migration_backup_path is not None
        assert db.last_migration_backup_path.exists()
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
        assert counts["schema_migrations"] == 2

        history = db.get_migration_history()
        assert [(h["from_version"], h["to_version"], h["status"]) for h in history] == [
            (1, 2, "ok"),
            (2, 3, "ok"),
        ]

        # Verify idempotency when re-executing migrations directly
        db._apply_v1_to_v2(db._require_conn(), "")
        db._apply_v2_to_v3(db._require_conn(), "")
        ok2, msg2 = db.check_integrity()
        assert ok2, msg2
        assert db.get_table_counts()["samples"] == 1
    finally:
        db.close()

    # Reopening an already-migrated v3 DB must not create a second backup
    db2 = MonitorDatabase(db_path)
    db2.open()
    try:
        assert db2.get_schema_version() == 3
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

    # Open with MonitorDatabase -> creates verified WAL backup and migrates v2 -> v3
    db = MonitorDatabase(db_path)
    db.open()
    try:
        assert db.get_schema_version() == 3
        ok, msg = db.check_integrity()
        assert ok, msg

        # Backup exists, passes quick_check, and preserves pre-migration v2 state
        assert db.last_migration_backup_path is not None
        assert db.last_migration_backup_path.exists()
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

    # Reopen already-migrated v3 DB: no redundant backup, integrity ok, data preserved
    db_reopen = MonitorDatabase(db_path)
    db_reopen.open()
    try:
        assert db_reopen.get_schema_version() == 3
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

