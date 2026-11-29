"""Controlled Stage 4.4 real-time ETW validation script (run in an elevated PowerShell).

Validates:
- Real ETW session startup (EVENT_TRACE_REAL_TIME_MODE, non-SystemLogger)
- ProcessStart, ProcessStop, and ProcessRundown (preexisting processes)
- Short-lived test processes (~20-60 ms) correlated via process_instance_key
- Polling snapshots continuing normally alongside ETW
- Separation of kernel ETW losses vs application queue drops in etw_stats
- Clean teardown of ETW session and ProcessTrace thread
- SQLite v3 integrity after execution
"""

from __future__ import annotations

import ctypes
import json
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path

WORKSPACE = Path(__file__).resolve().parent.parent


def main() -> int:
    if str(WORKSPACE) not in sys.path:
        sys.path.insert(0, str(WORKSPACE))

    from engine.config import load_config
    from engine.etw_process_monitor import (
        DEFAULT_ETW_SESSION_NAME,
        ERROR_WMI_INSTANCE_NOT_FOUND,
        WSM_ETW_SESSION_GUID,
        Win32EtwProcessBackend,
    )
    from engine.logging_setup import setup_logging
    from engine.main import MonitorEngine

    is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
    print(f"[ETW Validation] Admin={is_admin} | Session={DEFAULT_ETW_SESSION_NAME}")
    if not is_admin:
        print(
            "[ETW Validation] WARNING: Not running as Administrator. "
            "StartTraceW may return ERROR_ACCESS_DENIED unless user is in Performance Log Users."
        )

    cfg = load_config(base_dir=WORKSPACE)
    setup_logging(
        log_dir=cfg.resolved_log_dir,
        level=cfg.logging.level,
        max_file_size_mb=cfg.logging.max_file_size_mb,
        backup_count=cfg.logging.backup_count,
        console=True,
    )
    engine = MonitorEngine(config=cfg)
    session_id = engine.session_id

    engine_thread = threading.Thread(
        target=engine.run,
        kwargs={"max_duration_seconds": 12.0},
        name="wsm-etw-validation-engine",
    )
    engine_thread.start()

    # Wait for Engine + ETW session + ProcessRundown
    time.sleep(3.2)
    etw_running = engine.etw_monitor.is_running
    etw_status_mid = engine.etw_monitor.status

    spawned: list[dict[str, object]] = []
    test_cmds = [
        ("cmd_exit", ["cmd.exe", "/c", "exit", "0"]),
        ("whoami", ["whoami.exe"]),
        ("py_30ms", [sys.executable, "-c", "import time; time.sleep(0.03)"]),
    ]
    for label, cmd in test_cmds:
        t0 = time.perf_counter()
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=0x08000000,
        )
        proc.wait(timeout=5)
        wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        spawned.append(
            {
                "label": label,
                "pid": proc.pid,
                "returncode": proc.returncode,
                "wall_ms": wall_ms,
            }
        )
        time.sleep(0.35)

    engine_thread.join(timeout=25.0)

    final_stats = engine.etw_monitor.build_stats_record()
    backend = engine.etw_monitor._backend
    consumer_t = getattr(backend, "_consumer_thread", None)
    thread_alive = bool(consumer_t is not None and consumer_t.is_alive())

    probe = Win32EtwProcessBackend(session_name=DEFAULT_ETW_SESSION_NAME)
    exists_after, guid_after, query_rc_after = probe._query_existing_session_guid()

    # Query SQLite directly for recorded evidence
    conn = sqlite3.connect(str(cfg.resolved_db_path))
    conn.row_factory = sqlite3.Row
    try:
        quick_check = conn.execute("PRAGMA quick_check").fetchone()[0]
        fk_violations = len(conn.execute("PRAGMA foreign_key_check").fetchall())
        samples_n = conn.execute(
            "SELECT COUNT(*) FROM samples WHERE session_id = ?", (session_id,)
        ).fetchone()[0]
        polling_snaps_n = conn.execute(
            """
            SELECT COUNT(*) FROM process_snapshots ps
            JOIN samples s ON ps.sample_id = s.sample_id
            WHERE s.session_id = ?
            """,
            (session_id,),
        ).fetchone()[0]
        etw_counts = {
            r["event_type"]: r["n"]
            for r in conn.execute(
                """
                SELECT event_type, COUNT(*) AS n
                FROM process_events
                WHERE session_id = ? AND provenance = 'etw_event'
                GROUP BY event_type
                """,
                (session_id,),
            ).fetchall()
        }
        spawned_pids = [int(x["pid"]) for x in spawned]
        placeholders = ",".join("?" for _ in spawned_pids)
        test_proc_events = [
            dict(r)
            for r in conn.execute(
                f"""
                SELECT timestamp_utc, pid, ppid, name, event_type, duration_ms,
                       exit_code, process_instance_key, session_num, etw_sequence,
                       is_preexisting, provenance, detail
                FROM process_events
                WHERE session_id = ? AND pid IN ({placeholders})
                ORDER BY id ASC
                """,
                (session_id, *spawned_pids),
            ).fetchall()
        ]
        preexisting_stops = [
            dict(r)
            for r in conn.execute(
                """
                SELECT timestamp_utc, pid, ppid, name, event_type, duration_ms,
                       process_instance_key, etw_sequence, is_preexisting
                FROM process_events
                WHERE session_id = ? AND is_preexisting = 1
                LIMIT 5
                """,
                (session_id,),
            ).fetchall()
        ]
        etw_stats_rows = [
            dict(r)
            for r in conn.execute(
                """
                SELECT timestamp_utc, session_status, events_received, events_processed,
                       etw_events_lost, etw_buffers_lost, app_queue_dropped,
                       active_tracked_processes, short_lived_detected,
                       last_event_utc, last_activity_utc, detail
                FROM etw_stats
                WHERE session_id = ?
                ORDER BY id ASC
                """,
                (session_id,),
            ).fetchall()
        ]
        overhead = dict(
            conn.execute(
                """
                SELECT ROUND(AVG(engine_rss_mb), 2) AS avg_rss_mb,
                       ROUND(MAX(engine_rss_mb), 2) AS max_rss_mb,
                       ROUND(AVG(engine_cpu_percent), 2) AS avg_cpu_pct
                FROM samples WHERE session_id = ?
                """,
                (session_id,),
            ).fetchone()
        )
    finally:
        conn.close()

    report = {
        "is_admin": is_admin,
        "session_id": session_id,
        "etw_session_name": DEFAULT_ETW_SESSION_NAME,
        "etw_owner_guid": WSM_ETW_SESSION_GUID,
        "etw_running_during_test": etw_running,
        "etw_status_during_test": etw_status_mid,
        "rundown_received": engine.etw_monitor.correlator.rundown_received,
        "final_stats": {
            "events_received": final_stats.events_received,
            "events_processed": final_stats.events_processed,
            "etw_events_lost": final_stats.etw_events_lost,
            "etw_buffers_lost": final_stats.etw_buffers_lost,
            "app_queue_dropped": final_stats.app_queue_dropped,
            "short_lived_detected": final_stats.short_lived_detected,
            "active_tracked_processes": final_stats.active_tracked_processes,
            "detail": final_stats.detail,
        },
        "clean_teardown": {
            "consumer_thread_alive_after_stop": thread_alive,
            "orphan_session_exists_after_stop": exists_after,
            "orphan_session_guid_after_stop": guid_after,
            "query_rc_after_stop": query_rc_after,
            "verified_removed": (not exists_after)
            and (query_rc_after == ERROR_WMI_INSTANCE_NOT_FOUND),
        },
        "sqlite_verification": {
            "quick_check": quick_check,
            "foreign_key_violations": fk_violations,
            "samples_recorded": samples_n,
            "polling_process_snapshots_recorded": polling_snaps_n,
            "etw_event_counts_by_type": etw_counts,
            "overhead": overhead,
        },
        "spawned_short_procs": spawned,
        "matched_test_proc_events": test_proc_events,
        "preexisting_process_stops_sample": preexisting_stops,
        "etw_stats_rows": etw_stats_rows,
    }

    out_path = WORKSPACE / "logs" / "etw_validation_stage44.json"
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\n[ETW Validation] Report saved to: {out_path}")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
