"""Automated isolated tests for Stage 4.5 stability soak harness (tmp_path only)."""

from __future__ import annotations

import json
import time
from pathlib import Path

from engine.config import load_config
from engine.database import MonitorDatabase, format_utc_from_ns
from scripts.soak_test_stage45 import (
    STATUS_FAIL,
    STATUS_INCOMPLETE,
    STATUS_INCONCLUSIVE,
    STATUS_PASS,
    TERMINATION_COMPLETED,
    TERMINATION_EARLY,
    TERMINATION_ERROR,
    TERMINATION_INTERRUPTED,
    CategoryEvaluation,
    MetricEvaluation,
    SoakCheckpoint,
    SoakConfig,
    _AsyncConsolePrinter,
    _disable_windows_quick_edit,
    aggregate_category_status,
    aggregate_overall_status,
    analyze_snapshot_coverage,
    apply_retention_protection,
    build_consistency_audit,
    correlate_spawned_short_procs,
    evaluate_execution_completeness,
    evaluate_soak_categories,
    resolve_storage_drive_available_readings,
    run_soak_test,
    summarize_memory_profile,
    summarize_resource_profile,
    summarize_tracking_trend,
)
from shared.models import SessionRecord


def _mk_ckpt(
    idx: int,
    elapsed_s: float,
    rss_mb: float,
    handles: int = 400,
    threads: int = 8,
    active_procs: int = 260,
    os_procs: int = 250,
    etw_status: str = "running",
) -> SoakCheckpoint:
    return SoakCheckpoint(
        index=idx,
        timestamp_utc="2026-11-29T12:00:00.000Z",
        elapsed_s=elapsed_s,
        rss_mb=rss_mb,
        vms_mb=rss_mb * 2.0,
        cpu_pct=0.9,
        num_handles=handles,
        num_threads=threads,
        etw_status=etw_status,
        events_received=idx * 20,
        events_processed=idx * 20,
        etw_events_lost=0,
        etw_buffers_lost=0,
        app_queue_dropped=0,
        raw_queue_depth=2,
        active_tracked_processes=active_procs,
        os_process_count=os_procs,
        active_minus_os_diff=active_procs - os_procs,
        short_lived_detected=idx,
        samples_collected=idx * 30,
        samples_flushed=idx * 30,
        engine_buffer_depth=1,
        db_size_kb=2500.0 + idx * 100.0,
        wal_size_kb=128.0,
        shm_size_kb=32.0,
    )


def test_retention_protection_is_in_memory_only(tmp_path: Path) -> None:
    cfg_file = tmp_path / "settings.json"
    original_content = json.dumps(
        {
            "storage": {
                "retention_days_raw": 7,
                "retention_days_events": 30,
                "retention_cleanup_interval_minutes": 60,
            }
        }
    )
    cfg_file.write_text(original_content, encoding="utf-8")

    cfg = load_config(config_path=cfg_file, base_dir=tmp_path)
    guard = apply_retention_protection(cfg, duration_seconds=3600.0)

    assert guard["retention_cleanup_interval_minutes"] >= 180
    assert guard["retention_days_raw"] >= 3650
    assert guard["retention_days_events"] >= 3650
    # Disk settings.json MUST remain untouched
    assert cfg_file.read_text(encoding="utf-8") == original_content


def test_memory_profile_and_tracking_trend_observational() -> None:
    # 20 checkpoints over 60 minutes with slight stable RSS variation
    ckpts = [
        _mk_ckpt(
            idx=i + 1,
            elapsed_s=(i + 1) * 180.0,
            rss_mb=46.0 + (0.2 if i % 2 == 0 else -0.1),
            active_procs=320,  # +70 instantaneous diff vs os_procs=250
            os_procs=250,
        )
        for i in range(20)
    ]

    mem = summarize_memory_profile(ckpts)
    assert mem["initial_mb"] == 46.2
    assert mem["post_warmup_mb"] is not None
    assert mem["avg_mb"] is not None
    assert mem["max_mb"] == 46.2
    assert mem["final_mb"] == 45.9
    assert abs(mem["drift_mb"]) < 1.0
    assert mem["trend_mb_per_hour"] is not None

    trend = summarize_tracking_trend(ckpts)
    assert trend["min_diff"] == 70
    assert trend["max_diff"] == 70
    assert trend["final_diff"] == 70
    assert trend["trend_diff_per_hour"] == 0.0

    # Even with +70 instantaneous active-vs-os diff, ETW category MUST NOT fail on that alone
    pre = {"sessions": 2, "samples": 100}
    post = {"sessions": 3, "samples": 1900}
    cats = evaluate_soak_categories(
        duration_target_s=3600.0,
        elapsed_actual_s=3600.0,
        checkpoints=ckpts,
        pre_counts=pre,
        post_counts=post,
        sqlite_stats={
            "quick_check": "ok",
            "foreign_key_violations": 0,
            "samples_collected": 1800,
            "samples_flushed": 1800,
            "steady_avg_cpu_pct": 1.1,
            "samples_with_process_snapshots": 1800,
            "session_error_logs": 0,
            "available_readings_by_provider": {"asus_atkacpi": 1800, "nvml": 1800, "windows_pdh": 1800},
            "nvme_available_by_sensor": {
                "SSD Temperature (PhysicalDrive0)": 1800,
                "SSD Temperature (PhysicalDrive1)": 1800,
            },
            "db_growth_kb": 20480.0,
            "post_close_wal_kb": 0.0,
        },
        etw_final={
            "status_during_run": "running",
            "was_running_continuously": True,
            "rundown_received": 270,
            "events_received": 500,
            "events_processed": 500,
            "etw_events_lost": 0,
            "etw_buffers_lost": 0,
            "app_queue_dropped": 0,
            "short_lived_detected": 110,
        },
        teardown={"consumer_thread_alive_after_stop": False, "verified_removed": True},
        spawned_short_procs=[{"pid": 1000 + i} for i in range(10)],
        matched_short_procs={"spawned_total": 10, "correlated_both": 10, "capture_rate_pct": 100.0},
    )
    assert set(cats.keys()) == {"etw", "monitor_engine", "sensors", "sqlite"}
    assert cats["etw"].status == STATUS_PASS
    assert cats["monitor_engine"].status == STATUS_PASS
    assert cats["sensors"].status == STATUS_PASS
    assert cats["sqlite"].status == STATUS_PASS


def test_independent_category_failures_and_historical_deletion_detection() -> None:
    ckpts = [_mk_ckpt(i + 1, (i + 1) * 60.0, 50.0) for i in range(6)]
    cats = evaluate_soak_categories(
        duration_target_s=3600.0,
        elapsed_actual_s=3600.0,
        checkpoints=ckpts,
        pre_counts={"sessions": 5, "samples": 200},
        post_counts={"sessions": 5, "samples": 150},  # Simulated deletion (-50 rows!)
        sqlite_stats={
            "quick_check": "ok",
            "foreign_key_violations": 0,
            "samples_collected": 1800,
            "samples_flushed": 1800,
            "steady_avg_cpu_pct": 0.8,
            "samples_with_process_snapshots": 1800,
            "session_error_logs": 0,
            "available_readings_by_provider": {"nvml": 100},
            "nvme_available_by_sensor": {},
            "db_growth_kb": 1024.0,
            "post_close_wal_kb": 0.0,
        },
        etw_final={
            "status_during_run": "running",
            "was_running_continuously": True,
            "events_received": 100,
            "events_processed": 100,
            "etw_events_lost": 3,  # Kernel loss -> ETW fails independently
            "etw_buffers_lost": 0,
            "app_queue_dropped": 0,
        },
        teardown={"consumer_thread_alive_after_stop": False, "verified_removed": True},
        spawned_short_procs=[],
        matched_short_procs={"spawned_total": 0, "correlated_both": 0, "capture_rate_pct": None},
    )
    assert cats["etw"].status == STATUS_FAIL
    assert cats["sqlite"].status == STATUS_FAIL
    assert cats["monitor_engine"].status == STATUS_PASS
    assert cats["sensors"].status == STATUS_INCONCLUSIVE

    etw_by_name = {m.metric: m.status for m in cats["etw"].metrics}
    assert etw_by_name["etw_events_lost"] == STATUS_FAIL
    assert etw_by_name["app_queue_dropped"] == STATUS_PASS

    sql_by_name = {m.metric: m.status for m in cats["sqlite"].metrics}
    assert sql_by_name["preexisting_history_preserved"] == STATUS_FAIL


def test_soak_harness_end_to_end_in_isolated_tmp_path_preserves_old_records(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "data" / "soak_isolated.db"
    cfg_path = tmp_path / "config" / "settings.json"
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(
        json.dumps(
            {
                "engine": {
                    "sample_interval_seconds": 1.0,
                    "process_sample_interval_seconds": 1.0,
                    "flush_interval_seconds": 2.0,
                    "enable_gpu": True,
                    "enable_sensors": True,
                    "enable_event_log": False,
                    "enable_etw": True,
                },
                "storage": {
                    "database_path": str(db_path),
                    "retention_days_raw": 1,
                    "retention_days_events": 1,
                    "retention_cleanup_interval_minutes": 5,
                },
                "logging": {"log_dir": str(tmp_path / "logs")},
            }
        ),
        encoding="utf-8",
    )

    # Pre-seed an old 15-day-old session + sample that MUST survive the soak test untouched
    old_ns = time.time_ns() - (15 * 86400 * 1_000_000_000)
    old_utc = format_utc_from_ns(old_ns)
    seed_db = MonitorDatabase(db_path)
    seed_db.open()
    seed_db.register_session(
        SessionRecord(
            session_id="historical-15d-old",
            hostname="HIST-HOST",
            os_version="Windows 11",
            cpu_model="i7",
            ram_total_bytes=8 * 1024**3,
            windows_boot_utc=old_utc,
            engine_start_utc=old_utc,
            engine_start_ns=old_ns,
            engine_end_utc=old_utc,
        )
    )
    seed_db.insert_engine_log("historical-15d-old", old_utc, old_ns, "INFO", "seed", "old log")
    seed_db.close()

    progress_file = tmp_path / "logs" / "progress.jsonl"
    report_file = tmp_path / "logs" / "report.json"

    report = run_soak_test(
        SoakConfig(
            duration_seconds=5.0,
            checkpoint_interval_seconds=1.5,
            spawn_interval_seconds=2.0,
            burst_minutes=(),
            base_dir=tmp_path,
            config_path=cfg_path,
            db_path_override=db_path,
            progress_jsonl_path=progress_file,
            report_json_path=report_file,
            console_summary_every_n_checkpoints=0,
            spawn_short_processes=True,
        )
    )

    assert progress_file.exists()
    assert report_file.exists()
    progress_lines = [ln for ln in progress_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(progress_lines) >= 2

    assert set(report["categories"].keys()) == {"etw", "monitor_engine", "sensors", "sqlite"}
    sql_summary = report["categories"]["sqlite"]["summary"]
    assert sql_summary["pre_table_counts"]["sessions"] == 1
    assert sql_summary["post_table_counts"]["sessions"] == 2
    assert sql_summary["delta_table_counts"]["sessions"] == 1
    assert sql_summary["pre_table_counts"]["engine_logs"] == 1
    assert sql_summary["delta_table_counts"]["engine_logs"] >= 2
    # Every table delta >= 0 -> historical 15-day-old records 100% preserved
    assert all(v >= 0 for v in sql_summary["delta_table_counts"].values())
    assert report["categories"]["sqlite"]["summary"]["post_close_wal_kb"] <= 512.0

    # Memory profile and handles profile contain all required fields
    mem_prof = report["categories"]["monitor_engine"]["summary"]["memory_profile"]
    for key in (
        "initial_mb",
        "post_warmup_mb",
        "avg_mb",
        "max_mb",
        "final_mb",
        "drift_mb",
        "trend_mb_per_hour",
    ):
        assert key in mem_prof

    assert "handles_profile" in report["categories"]["monitor_engine"]["summary"]
    assert "consistency_audit" in report
    assert report["consistency_audit"]["sqlite_vs_engine"]["samples_exact_match"] is True
    assert report["started_utc"] and report["started_local"]
    assert report["finished_utc"] and report["finished_local"]
    assert report["termination_reason"] == TERMINATION_COMPLETED
    assert report["engine_duration_seconds"] >= 4.75
    assert report["execution"]["status"] == STATUS_PASS


def test_handles_post_warmup_reference_preserves_startup_growth_and_detects_real_leak() -> None:
    # Replicates exact smoke-test handle curve: 256 during startup -> 341..338 steady state
    smoke_ckpts = [
        _mk_ckpt(1, 2.6, 70.2, handles=256, threads=9),
        _mk_ckpt(2, 32.6, 32.7, handles=341, threads=11),
        _mk_ckpt(3, 62.8, 30.9, handles=342, threads=8),
        _mk_ckpt(4, 93.1, 32.5, handles=342, threads=8),
        _mk_ckpt(5, 123.2, 32.1, handles=338, threads=7),
    ]
    smoke_ckpts[0].samples_collected = 0
    smoke_ckpts[1].samples_collected = 15

    prof = summarize_resource_profile(smoke_ckpts, "num_handles")
    assert prof["initial"] == 256
    assert prof["post_warmup_index"] == 2
    assert prof["post_warmup_baseline"] == 341
    assert prof["startup_growth"] == 85
    assert prof["final"] == 338
    assert prof["max_absolute"] == 342
    assert prof["max_post_warmup"] == 342
    assert prof["total_delta_from_initial"] == 82
    assert prof["drift_post_warmup"] == -3

    # Real post-warmup leak (+65 handles > +50) MUST still fail
    leak_ckpts = [
        _mk_ckpt(1, 2.5, 50.0, handles=256),
        _mk_ckpt(2, 32.5, 50.0, handles=340),
        _mk_ckpt(3, 62.5, 50.0, handles=365),
        _mk_ckpt(4, 92.5, 50.0, handles=390),
        _mk_ckpt(5, 122.5, 50.0, handles=405),
    ]
    leak_ckpts[0].samples_collected = 0
    leak_prof = summarize_resource_profile(leak_ckpts, "num_handles")
    assert leak_prof["drift_post_warmup"] == 65

    cats = evaluate_soak_categories(
        duration_target_s=120.0,
        elapsed_actual_s=124.0,
        checkpoints=leak_ckpts,
        pre_counts={"sessions": 0, "samples": 0},
        post_counts={"sessions": 1, "samples": 60},
        sqlite_stats={
            "quick_check": "ok",
            "foreign_key_violations": 0,
            "samples_collected": 60,
            "samples_flushed": 60,
            "steady_avg_cpu_pct": 0.2,
            "samples_with_process_snapshots": 60,
            "session_error_logs": 0,
            "available_readings_by_provider": {"nvml": 60},
            "nvme_available_by_sensor": {},
            "db_growth_kb": 500.0,
            "post_close_wal_kb": 0.0,
        },
        etw_final={"status_during_run": "running", "was_running_continuously": True},
        teardown={"consumer_thread_alive_after_stop": False, "verified_removed": True},
        spawned_short_procs=[],
        matched_short_procs={"spawned_total": 0, "correlated_both": 0, "capture_rate_pct": None},
    )
    eng_metrics = {m.metric: m for m in cats["monitor_engine"].metrics}
    assert eng_metrics["handles_drift"].value == 65
    assert eng_metrics["handles_drift"].status == STATUS_FAIL
    assert cats["monitor_engine"].status == STATUS_FAIL

    # Fewer than 4 checkpoints -> INCONCLUSIVA (no post-warmup window)
    short_prof = summarize_resource_profile(smoke_ckpts[:3], "num_handles")
    assert short_prof["drift_post_warmup"] is None

    # 20+ checkpoints (full soak) selects index >= 4 (5th checkpoint)
    full_ckpts = [_mk_ckpt(i + 1, (i + 1) * 60.0, 45.0, handles=300 + i) for i in range(20)]
    full_prof = summarize_resource_profile(full_ckpts, "num_handles")
    assert full_prof["post_warmup_index"] == 5
    assert full_prof["post_warmup_baseline"] == 304
    assert full_prof["drift_post_warmup"] == 15


def test_snapshot_coverage_separates_sub_interval_deadline_from_real_gaps() -> None:
    # 60 scheduled ticks at 2.0 s intervals (all 30 snaps) + 61st truncated deadline tick (+1.518 s, 0 snaps)
    base_ns = 1_000_000_000_000
    rows = [
        {"sample_id": i + 1, "monotonic_ns": base_ns + i * 2_000_000_000, "snap_cnt": 30}
        for i in range(60)
    ]
    rows.append(
        {"sample_id": 61, "monotonic_ns": base_ns + 59 * 2_000_000_000 + 1_518_000_000, "snap_cnt": 0}
    )

    cov = analyze_snapshot_coverage(rows, process_sample_interval_seconds=2.0)
    assert cov["total_samples"] == 61
    assert cov["raw_samples_with_snapshots"] == 60
    assert cov["raw_coverage_pct"] == 98.36
    assert cov["eligible_samples"] == 60
    assert cov["eligible_with_snapshots"] == 60
    assert cov["eligible_coverage_pct"] == 100.0
    assert cov["sub_interval_skipped_count"] == 1
    assert cov["sub_interval_skipped_samples"][0]["sample_id"] == 61
    assert cov["missing_at_startup_count"] == 0
    assert cov["missing_steady_state_count"] == 0

    # Real steady-state collection failure on a scheduled 2.0 s tick MUST reduce eligible coverage
    rows_steady_gap = [dict(r) for r in rows[:60]]
    rows_steady_gap[25]["snap_cnt"] = 0
    cov_gap = analyze_snapshot_coverage(rows_steady_gap, process_sample_interval_seconds=2.0)
    assert cov_gap["eligible_samples"] == 60
    assert cov_gap["eligible_with_snapshots"] == 59
    assert cov_gap["eligible_coverage_pct"] == 98.33
    assert cov_gap["missing_steady_state_count"] == 1
    assert cov_gap["missing_steady_state_sample_ids"] == [26]
    assert cov_gap["missing_at_startup_count"] == 0

    # Startup omission on sample #1 is distinguished from steady-state omission
    rows_startup_gap = [dict(r) for r in rows[:60]]
    rows_startup_gap[0]["snap_cnt"] = 0
    cov_start = analyze_snapshot_coverage(rows_startup_gap, process_sample_interval_seconds=2.0)
    assert cov_start["missing_at_startup_count"] == 1
    assert cov_start["missing_at_startup_sample_ids"] == [1]
    assert cov_start["missing_steady_state_count"] == 0
    assert cov_start["eligible_coverage_pct"] == 98.33


def test_etw_short_lived_correlation_filters_pid_reuse_and_exposes_inconsistency() -> None:
    # Exact replica of smoke-test PID 29276 collision: unrelated git.exe 30s earlier + spawned cmd.exe
    t_git = 1_795_955_140_785_000_000
    t_c1 = 1_795_955_170_145_000_000
    harness_pid = 29448

    spawned = [
        {
            "pid": 29276,
            "parent_pid": harness_pid,
            "expected_name": "cmd.exe",
            "spawn_start_ns": t_c1 - 5_000_000,
            "spawn_end_ns": t_c1 + 50_000_000,
        },
        {
            "pid": 12104,
            "parent_pid": harness_pid,
            "expected_name": "whoami.exe",
            "spawn_start_ns": t_c1 + 40_000_000,
            "spawn_end_ns": t_c1 + 80_000_000,
        },
    ]
    etw_rows = [
        # Unrelated host process reusing PID 29276 thirty seconds earlier
        {
            "pid": 29276,
            "ppid": 17964,
            "name": "git.exe",
            "timestamp_ns": t_git,
            "process_instance_key": "29276:git:5901",
            "event_type": "created",
            "provenance": "etw_event",
        },
        {
            "pid": 29276,
            "ppid": 17964,
            "name": "git.exe",
            "timestamp_ns": t_git + 14_000_000,
            "process_instance_key": "29276:git:5901",
            "event_type": "terminated",
            "provenance": "etw_event",
        },
        # Actual spawned cmd.exe
        {
            "pid": 29276,
            "ppid": harness_pid,
            "name": "cmd.exe",
            "timestamp_ns": t_c1,
            "process_instance_key": "29276:cmd:5946",
            "event_type": "created",
            "provenance": "etw_event",
        },
        {
            "pid": 29276,
            "ppid": harness_pid,
            "name": "cmd.exe",
            "timestamp_ns": t_c1 + 42_000_000,
            "process_instance_key": "29276:cmd:5946",
            "event_type": "terminated",
            "provenance": "etw_event",
        },
        # Actual spawned whoami.exe
        {
            "pid": 12104,
            "ppid": harness_pid,
            "name": "whoami.exe",
            "timestamp_ns": t_c1 + 45_000_000,
            "process_instance_key": "12104:whoami:5948",
            "event_type": "created",
            "provenance": "etw_event",
        },
        {
            "pid": 12104,
            "ppid": harness_pid,
            "name": "whoami.exe",
            "timestamp_ns": t_c1 + 69_000_000,
            "process_instance_key": "12104:whoami:5948",
            "event_type": "terminated",
            "provenance": "etw_event",
        },
    ]

    res = correlate_spawned_short_procs(spawned, etw_rows)
    assert res["spawned_total"] == 2
    assert res["correlated_both"] == 2
    assert res["capture_rate_pct"] == 100.0
    assert res["raw_pid_only_keys"] == 3
    assert res["pid_reuse_collisions_filtered"] == 1
    assert res["ambiguous_matches"] == 0
    assert res["inconsistent_correlation"] is False

    # Ambiguous duplicate instance matching all filters MUST be flagged (never hidden)
    ambig_rows = [
        *etw_rows,
        {
            "pid": 29276,
            "ppid": harness_pid,
            "name": "cmd.exe",
            "timestamp_ns": t_c1 + 10_000_000,
            "process_instance_key": "29276:cmd:9999",
            "event_type": "created",
            "provenance": "etw_event",
        },
        {
            "pid": 29276,
            "ppid": harness_pid,
            "name": "cmd.exe",
            "timestamp_ns": t_c1 + 20_000_000,
            "process_instance_key": "29276:cmd:9999",
            "event_type": "terminated",
            "provenance": "etw_event",
        },
    ]
    res_ambig = correlate_spawned_short_procs(spawned, ambig_rows)
    assert res_ambig["ambiguous_matches"] == 1
    assert res_ambig["inconsistent_correlation"] is True

    # And evaluate_soak_categories MUST fail if matched > spawned or inconsistent_correlation=True
    ckpts = [_mk_ckpt(i + 1, (i + 1) * 30.0, 40.0) for i in range(5)]
    cats = evaluate_soak_categories(
        duration_target_s=120.0,
        elapsed_actual_s=124.0,
        checkpoints=ckpts,
        pre_counts={"sessions": 0},
        post_counts={"sessions": 1},
        sqlite_stats={
            "quick_check": "ok",
            "foreign_key_violations": 0,
            "samples_collected": 60,
            "samples_flushed": 60,
            "steady_avg_cpu_pct": 0.2,
            "samples_with_process_snapshots": 60,
            "session_error_logs": 0,
            "available_readings_by_provider": {"nvml": 60},
            "nvme_available_by_sensor": {},
            "db_growth_kb": 500.0,
            "post_close_wal_kb": 0.0,
        },
        etw_final={"status_during_run": "running", "was_running_continuously": True},
        teardown={"consumer_thread_alive_after_stop": False, "verified_removed": True},
        spawned_short_procs=spawned,
        matched_short_procs={
            "spawned_total": 2,
            "correlated_both": 3,
            "capture_rate_pct": 150.0,
            "inconsistent_correlation": True,
        },
    )
    etw_m = {m.metric: m for m in cats["etw"].metrics}
    assert etw_m["short_lived_capture_rate_pct"].value == 150.0
    assert etw_m["short_lived_capture_rate_pct"].status == STATUS_FAIL
    assert cats["etw"].status == STATUS_FAIL


def test_category_aggregation_observational_inconclusive_does_not_block_approval() -> None:
    metrics_pass_with_obs = [
        MetricEvaluation("gating_1", 0, "== 0", STATUS_PASS),
        MetricEvaluation("gating_2", 100.0, ">= 98%", STATUS_PASS),
        MetricEvaluation(
            "obs_trend", {"diff": 0}, "observational", STATUS_INCONCLUSIVE, observational=True
        ),
    ]
    assert aggregate_category_status(metrics_pass_with_obs) == STATUS_PASS

    # Observational metric even with FAIL status cannot cause category FAIL
    metrics_obs_fail = [
        MetricEvaluation("gating_1", 0, "== 0", STATUS_PASS),
        MetricEvaluation("obs_only", 999, "observational", STATUS_FAIL, observational=True),
    ]
    assert aggregate_category_status(metrics_obs_fail) == STATUS_PASS

    # Non-observational (gating) INCONCLUSIVA MUST keep category INCONCLUSIVA
    metrics_gating_inc = [
        MetricEvaluation("gating_1", 0, "== 0", STATUS_PASS),
        MetricEvaluation("gating_2", "access_denied", "running", STATUS_INCONCLUSIVE),
    ]
    assert aggregate_category_status(metrics_gating_inc) == STATUS_INCONCLUSIVE

    # Short smoke run (120s): ETW & SQLite pass while preserving observational INCONCLUSIVA metrics
    ckpts = [_mk_ckpt(i + 1, (i + 1) * 30.0, 35.0, handles=340, threads=8) for i in range(5)]
    cats_short = evaluate_soak_categories(
        duration_target_s=120.0,
        elapsed_actual_s=124.0,
        checkpoints=ckpts,
        pre_counts={"sessions": 0, "samples": 0},
        post_counts={"sessions": 1, "samples": 61},
        sqlite_stats={
            "quick_check": "ok",
            "foreign_key_violations": 0,
            "samples_collected": 61,
            "samples_flushed": 61,
            "steady_avg_cpu_pct": 0.17,
            "samples_with_process_snapshots": 60,
            "snapshot_coverage": {
                "total_samples": 61,
                "raw_samples_with_snapshots": 60,
                "raw_coverage_pct": 98.36,
                "eligible_samples": 60,
                "eligible_with_snapshots": 60,
                "eligible_coverage_pct": 100.0,
                "sub_interval_skipped_count": 1,
                "missing_at_startup_count": 0,
                "missing_steady_state_count": 0,
            },
            "session_error_logs": 0,
            "available_readings_by_provider": {
                "asus_atkacpi": 244,
                "nvml": 305,
                "windows_pdh": 122,
            },
            "nvme_available_by_sensor": {
                "SSD Temperature (PhysicalDrive0)": 61,
                "SSD Temperature (PhysicalDrive1)": 61,
            },
            "db_growth_kb": 829.1,
            "post_close_wal_kb": 0.0,
        },
        etw_final={"status_during_run": "running", "was_running_continuously": True},
        teardown={"consumer_thread_alive_after_stop": False, "verified_removed": True},
        spawned_short_procs=[{"pid": i + 100} for i in range(6)],
        matched_short_procs={
            "spawned_total": 6,
            "correlated_both": 6,
            "capture_rate_pct": 100.0,
            "pid_reuse_collisions_filtered": 1,
            "ambiguous_matches": 0,
            "inconsistent_correlation": False,
        },
    )
    assert cats_short["etw"].status == STATUS_PASS
    assert cats_short["etw"].observational_inconclusive == ["active_vs_os_tracking_trend"]
    assert cats_short["sqlite"].status == STATUS_PASS
    assert cats_short["sqlite"].observational_inconclusive == ["disk_growth_mb_per_hour"]
    assert cats_short["monitor_engine"].status == STATUS_PASS
    assert cats_short["sensors"].status == STATUS_PASS

    # On full 60-min soak, disk_growth_mb_per_hour > 60 MB/h becomes gating and FAILS SQLite
    cats_full_bloat = evaluate_soak_categories(
        duration_target_s=3600.0,
        elapsed_actual_s=3600.0,
        checkpoints=ckpts,
        pre_counts={"sessions": 0},
        post_counts={"sessions": 1},
        sqlite_stats={
            "quick_check": "ok",
            "foreign_key_violations": 0,
            "samples_collected": 1800,
            "samples_flushed": 1800,
            "steady_avg_cpu_pct": 0.5,
            "samples_with_process_snapshots": 1800,
            "session_error_logs": 0,
            "available_readings_by_provider": {"nvml": 100},
            "nvme_available_by_sensor": {},
            "db_growth_kb": 80.0 * 1024.0,  # 80 MB/h > 60 MB/h limit
            "post_close_wal_kb": 0.0,
        },
        etw_final={"status_during_run": "running", "was_running_continuously": True},
        teardown={"consumer_thread_alive_after_stop": False, "verified_removed": True},
        spawned_short_procs=[],
        matched_short_procs={"spawned_total": 0, "correlated_both": 0, "capture_rate_pct": None},
    )
    assert cats_full_bloat["sqlite"].status == STATUS_FAIL
    sql_m = {m.metric: m for m in cats_full_bloat["sqlite"].metrics}
    assert sql_m["disk_growth_mb_per_hour"].observational is False
    assert sql_m["disk_growth_mb_per_hour"].status == STATUS_FAIL


def test_consistency_audit_reconciles_post_checkpoint_tail_and_etw_accounting() -> None:
    ckpt5 = _mk_ckpt(5, 123.2, 32.1)
    ckpt5.samples_collected = 60
    ckpt5.samples_flushed = 58
    ckpt5.engine_buffer_depth = 2
    ckpt5.events_received = 754
    ckpt5.events_processed = 754
    ckpt5.short_lived_detected = 198

    audit = build_consistency_audit(
        checkpoints=[ckpt5],
        elapsed_actual_s=124.51,
        engine_samples_collected=61,
        engine_samples_flushed=61,
        etw_final={
            "events_received": 758,
            "events_processed": 758,
            "rundown_received": 324,
            "short_lived_detected": 200,
        },
        sqlite_consistency={
            "db_session_samples": 61,
            "db_etw_created_rows": 215,
            "db_etw_terminated_rows": 219,
            "db_etw_short_lived_rows": 200,
            "db_derived_process_event_rows": 3,
            "db_etw_stats_final_received": 758,
            "db_etw_stats_final_processed": 758,
        },
    )
    tail = audit["last_checkpoint_vs_final"]
    assert tail["monotonic_non_decreasing"] is True
    assert tail["samples_collected_delta_post_checkpoint"] == 1
    assert tail["samples_flushed_delta_post_checkpoint"] == 3
    assert tail["events_received_delta_post_checkpoint"] == 4
    assert tail["short_lived_delta_post_checkpoint"] == 2

    assert audit["sqlite_vs_engine"]["samples_exact_match"] is True
    assert audit["sqlite_vs_engine"]["etw_stats_exact_match"] is True

    acct = audit["etw_event_accounting"]
    assert acct["reconciled_core_events"] == 758
    assert acct["unaccounted_delta"] == 0
    assert acct["short_lived_exact_match"] is True
    assert acct["db_total_process_event_rows"] == 637


def test_execution_completeness_rejects_early_stop_interruption_error_and_quickedit_stall() -> None:
    all_pass_cats = {
        name: CategoryEvaluation(status=STATUS_PASS)
        for name in ("etw", "monitor_engine", "sensors", "sqlite")
    }

    # 1. Exact replica of anomalous 60-min QuickEdit stall:
    #    Engine ran 3603.6s, but harness froze at ckpt #5 (243.2s) for 5528s!
    stalled_ckpts = [_mk_ckpt(i + 1, 2.6 + i * 60.15, 30.0) for i in range(5)]
    exec_stalled = evaluate_execution_completeness(
        duration_target_s=3600.0,
        engine_duration_s=3603.6,
        harness_elapsed_s=5771.4,
        checkpoint_interval_s=60.0,
        checkpoints=stalled_ckpts,
        termination_reason=TERMINATION_COMPLETED,
    )
    assert exec_stalled.status == STATUS_INCOMPLETE
    assert aggregate_overall_status(exec_stalled, all_pass_cats) == STATUS_INCOMPLETE
    stalled_by_name = {m.metric: m.status for m in exec_stalled.metrics}
    assert stalled_by_name["checkpoints_completeness"] == STATUS_INCOMPLETE
    assert stalled_by_name["harness_loop_continuity"] == STATUS_INCOMPLETE

    # 2. Early termination (243.2s out of 3600s) MUST NEVER be APROVADA
    exec_early = evaluate_execution_completeness(
        duration_target_s=3600.0,
        engine_duration_s=243.2,
        harness_elapsed_s=244.0,
        checkpoint_interval_s=60.0,
        checkpoints=stalled_ckpts,
        termination_reason=TERMINATION_COMPLETED,
    )
    assert exec_early.summary["termination_reason"] == TERMINATION_EARLY
    assert exec_early.status == STATUS_INCOMPLETE
    assert aggregate_overall_status(exec_early, all_pass_cats) == STATUS_INCOMPLETE

    # 3. Voluntary Ctrl+C interruption -> INCOMPLETA
    exec_int = evaluate_execution_completeness(
        duration_target_s=3600.0,
        engine_duration_s=1800.0,
        harness_elapsed_s=1801.0,
        checkpoint_interval_s=60.0,
        checkpoints=[_mk_ckpt(i + 1, 2.5 + i * 60.0, 30.0) for i in range(30)],
        termination_reason=TERMINATION_INTERRUPTED,
    )
    assert exec_int.status == STATUS_INCOMPLETE
    assert aggregate_overall_status(exec_int, all_pass_cats) == STATUS_INCOMPLETE

    # 4. Internal exception -> REPROVADA
    exec_err = evaluate_execution_completeness(
        duration_target_s=3600.0,
        engine_duration_s=3600.0,
        harness_elapsed_s=3601.0,
        checkpoint_interval_s=60.0,
        checkpoints=[_mk_ckpt(i + 1, 2.5 + i * 60.0, 30.0) for i in range(60)],
        termination_reason=TERMINATION_ERROR,
        internal_error="RuntimeError: boom",
    )
    assert exec_err.status == STATUS_FAIL
    assert aggregate_overall_status(exec_err, all_pass_cats) == STATUS_FAIL

    # 5. Full uninterrupted 60-minute execution with 60 checkpoints -> APROVADA
    full_ckpts = [_mk_ckpt(i + 1, 2.6 + i * 60.0, 30.0) for i in range(60)]
    exec_ok = evaluate_execution_completeness(
        duration_target_s=3600.0,
        engine_duration_s=3602.0,
        harness_elapsed_s=3604.5,
        checkpoint_interval_s=60.0,
        checkpoints=full_ckpts,
        termination_reason=TERMINATION_COMPLETED,
        spawn_cycles_executed=30,
        bursts_fired=[20, 45],
        quick_edit_disabled=True,
    )
    assert exec_ok.status == STATUS_PASS
    assert aggregate_overall_status(exec_ok, all_pass_cats) == STATUS_PASS


def test_async_console_printer_nonblocking_and_quick_edit_context_safe() -> None:
    with _disable_windows_quick_edit() as disabled:
        assert isinstance(disabled, bool)

    # Even with tiny queue, emit() must never block caller
    printer = _AsyncConsolePrinter(enabled=True, maxsize=2)
    t0 = time.monotonic()
    for i in range(20):
        printer.emit(f"[test-line {i}]")
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    printer.close(timeout=2.0)
    assert elapsed_ms < 500.0


def test_storage_temperature_label_compatibility_without_double_counting() -> None:
    """Accept legacy SSD Temperature, new Storage Temperature, and both without double-counting."""
    # Direct helper checks
    assert resolve_storage_drive_available_readings({"SSD Temperature (PhysicalDrive0)": 61}, 0) == 61
    assert (
        resolve_storage_drive_available_readings({"Storage Temperature (PhysicalDrive0)": 70}, 0) == 70
    )
    assert (
        resolve_storage_drive_available_readings(
            {
                "SSD Temperature (PhysicalDrive0)": 61,
                "Storage Temperature (PhysicalDrive0)": 61,
            },
            0,
        )
        == 61
    )
    assert (
        resolve_storage_drive_available_readings(
            {
                "SSD Temperature (PhysicalDrive1)": 25,
                "Storage Temperature (PhysicalDrive1)": 40,
            },
            1,
        )
        == 40
    )
    assert (
        resolve_storage_drive_available_readings(
            {
                "SSD Temperature (PhysicalDrive1)": 61,
                "Storage Temperature (PhysicalDrive1)": 0,
            },
            1,
        )
        == 61
    )
    assert resolve_storage_drive_available_readings({}, 0) == 0

    # End-to-end evaluate_soak_categories checks across all three modes (zero live hardware)
    ckpts = [_mk_ckpt(1, 2.0, 22.0), _mk_ckpt(2, 62.0, 22.2)]

    def _eval_with_nvme(nvme_map: dict[str, int]) -> dict[str, MetricEvaluation]:
        cats = evaluate_soak_categories(
            duration_target_s=120.0,
            elapsed_actual_s=120.0,
            checkpoints=ckpts,
            pre_counts={"sessions": 0},
            post_counts={"sessions": 1},
            sqlite_stats={
                "quick_check": "ok",
                "foreign_key_violations": 0,
                "samples_collected": 60,
                "samples_flushed": 60,
                "steady_avg_cpu_pct": 0.4,
                "samples_with_process_snapshots": 60,
                "session_error_logs": 0,
                "available_readings_by_provider": {"nvml": 60, "windows_storage_ioctl": 120},
                "nvme_available_by_sensor": nvme_map,
                "db_growth_kb": 100.0,
                "post_close_wal_kb": 0.0,
            },
            etw_final={"status_during_run": "running", "was_running_continuously": True},
            teardown={"consumer_thread_alive_after_stop": False, "verified_removed": True},
            spawned_short_procs=[],
            matched_short_procs={"spawned_total": 0, "correlated_both": 0, "capture_rate_pct": None},
        )
        return {m.metric: m for m in cats["sensors"].metrics}

    # 1. Historical SSD Temperature only
    m_legacy = _eval_with_nvme(
        {
            "SSD Temperature (PhysicalDrive0)": 60,
            "SSD Temperature (PhysicalDrive1)": 58,
        }
    )
    assert m_legacy["nvme_drive0_smart_readings"].value == 60
    assert m_legacy["nvme_drive0_smart_readings"].status == STATUS_PASS
    assert m_legacy["nvme_drive1_smart_readings"].value == 58
    assert m_legacy["nvme_drive1_smart_readings"].status == STATUS_PASS

    # 2. New Storage Temperature only
    m_new = _eval_with_nvme(
        {
            "Storage Temperature (PhysicalDrive0)": 70,
            "Storage Temperature (PhysicalDrive1)": 70,
        }
    )
    assert m_new["nvme_drive0_smart_readings"].value == 70
    assert m_new["nvme_drive0_smart_readings"].status == STATUS_PASS
    assert m_new["nvme_drive1_smart_readings"].value == 70
    assert m_new["nvme_drive1_smart_readings"].status == STATUS_PASS

    # 3. Both present simultaneously -> MUST NOT double-count (60+60 != 120; 58+58 != 116)
    m_both = _eval_with_nvme(
        {
            "SSD Temperature (PhysicalDrive0)": 60,
            "Storage Temperature (PhysicalDrive0)": 60,
            "SSD Temperature (PhysicalDrive1)": 58,
            "Storage Temperature (PhysicalDrive1)": 58,
        }
    )
    assert m_both["nvme_drive0_smart_readings"].value == 60
    assert m_both["nvme_drive0_smart_readings"].status == STATUS_PASS
    assert m_both["nvme_drive1_smart_readings"].value == 58
    assert m_both["nvme_drive1_smart_readings"].status == STATUS_PASS
