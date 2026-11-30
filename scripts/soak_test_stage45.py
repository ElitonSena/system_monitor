"""Stage 4.5 — 60-Minute Stability & Endurance Soak Test Harness for MonitorEngine.

Validates long-running stability without modifying the approved ETW backend,
without altering permanent retention settings in settings.json, and without
touching or deleting preexisting SQLite records.

Usage (elevated PowerShell for real ETW):
    .\\.venv\\Scripts\\python.exe .\\scripts\\soak_test_stage45.py --duration 3600
"""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import json
import os
import queue
import sqlite3
import subprocess
import sys
import threading
import time
import traceback
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import psutil

WORKSPACE = Path(__file__).resolve().parent.parent
if str(WORKSPACE) not in sys.path:
    sys.path.insert(0, str(WORKSPACE))

STATUS_PASS = "APROVADA"
STATUS_FAIL = "REPROVADA"
STATUS_INCONCLUSIVE = "INCONCLUSIVA"
STATUS_INCOMPLETE = "INCOMPLETA"

TERMINATION_COMPLETED = "completed"
TERMINATION_INTERRUPTED = "interrupted_by_user"
TERMINATION_ERROR = "internal_error"
TERMINATION_EARLY = "ended_early"


@dataclass(slots=True)
class SoakConfig:
    duration_seconds: float = 3600.0
    checkpoint_interval_seconds: float = 60.0
    spawn_interval_seconds: float = 120.0
    burst_minutes: tuple[int, ...] = (20, 45)
    burst_size: int = 10
    burst_spacing_seconds: float = 0.1
    base_dir: Path = WORKSPACE
    config_path: Path | None = None
    db_path_override: Path | None = None
    progress_jsonl_path: Path | None = None
    report_json_path: Path | None = None
    console_summary_every_n_checkpoints: int = 1
    spawn_short_processes: bool = True


@dataclass(slots=True)
class SoakCheckpoint:
    index: int
    timestamp_utc: str
    elapsed_s: float
    rss_mb: float
    vms_mb: float
    cpu_pct: float
    num_handles: int
    num_threads: int
    etw_status: str
    events_received: int
    events_processed: int
    etw_events_lost: int
    etw_buffers_lost: int
    app_queue_dropped: int
    raw_queue_depth: int
    active_tracked_processes: int
    os_process_count: int
    active_minus_os_diff: int
    short_lived_detected: int
    samples_collected: int
    samples_flushed: int
    engine_buffer_depth: int
    db_size_kb: float
    wal_size_kb: float
    shm_size_kb: float


@dataclass(slots=True)
class MetricEvaluation:
    metric: str
    value: Any
    limit: str
    status: str
    note: str = ""
    observational: bool = False


@dataclass(slots=True)
class CategoryEvaluation:
    status: str
    metrics: list[MetricEvaluation] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)
    observational_inconclusive: list[str] = field(default_factory=list)


def apply_retention_protection(cfg: Any, duration_seconds: float) -> dict[str, int]:
    """Protect preexisting SQLite history in-memory only (never edits settings.json)."""
    min_cleanup_minutes = max(
        int(cfg.storage.retention_cleanup_interval_minutes),
        int(duration_seconds // 60) + 120,
    )
    cfg.storage.retention_cleanup_interval_minutes = min_cleanup_minutes
    cfg.storage.retention_days_raw = max(int(cfg.storage.retention_days_raw), 3650)
    cfg.storage.retention_days_events = max(int(cfg.storage.retention_days_events), 3650)
    return {
        "retention_cleanup_interval_minutes": cfg.storage.retention_cleanup_interval_minutes,
        "retention_days_raw": cfg.storage.retention_days_raw,
        "retention_days_events": cfg.storage.retention_days_events,
    }


def compute_linear_slope_per_hour(points: list[tuple[float, float]]) -> float | None:
    """Compute OLS slope in units/hour over (elapsed_seconds, value) pairs."""
    if len(points) < 3:
        return None
    xs = [p[0] / 3600.0 for p in points]
    ys = [p[1] for p in points]
    x_mean = sum(xs) / len(xs)
    y_mean = sum(ys) / len(ys)
    denom = sum((x - x_mean) ** 2 for x in xs)
    if denom <= 1e-12:
        return 0.0
    num = sum((x - x_mean) * (y - y_mean) for x, y in zip(xs, ys, strict=True))
    return round(num / denom, 3)


def summarize_memory_profile(checkpoints: list[SoakCheckpoint]) -> dict[str, Any]:
    """Compute initial, post-warm-up, avg, max, final, drift, and slope for RSS (MB)."""
    if not checkpoints:
        return {
            "initial_mb": None,
            "post_warmup_mb": None,
            "avg_mb": None,
            "max_mb": None,
            "final_mb": None,
            "drift_mb": None,
            "trend_mb_per_hour": None,
        }

    rss_vals = [c.rss_mb for c in checkpoints]
    initial_mb = round(rss_vals[0], 2)
    avg_mb = round(sum(rss_vals) / len(rss_vals), 2)
    max_mb = round(max(rss_vals), 2)
    final_mb = round(rss_vals[-1], 2)

    # Post-warm-up window: for 60-min runs (60 pts) -> min 5..15 vs min 50..60;
    # for shorter runs -> skip first checkpoint when >= 4 checkpoints exist.
    n = len(checkpoints)
    if n >= 20:
        warmup_slice = rss_vals[4 : min(15, n // 3)]
        tail_slice = rss_vals[max(n - 10, (2 * n) // 3) :]
        trend_pts = [(c.elapsed_s, c.rss_mb) for c in checkpoints[4:]]
    elif n >= 4:
        warmup_slice = rss_vals[1 : max(2, n // 2)]
        tail_slice = rss_vals[max(2, n // 2) :]
        trend_pts = [(c.elapsed_s, c.rss_mb) for c in checkpoints[1:]]
    else:
        warmup_slice = rss_vals
        tail_slice = rss_vals
        trend_pts = [(c.elapsed_s, c.rss_mb) for c in checkpoints]

    post_warmup_mb = round(sum(warmup_slice) / len(warmup_slice), 2)
    tail_avg_mb = round(sum(tail_slice) / len(tail_slice), 2)
    drift_mb = round(tail_avg_mb - post_warmup_mb, 2)
    trend = compute_linear_slope_per_hour(trend_pts)

    return {
        "initial_mb": initial_mb,
        "post_warmup_mb": post_warmup_mb,
        "avg_mb": avg_mb,
        "max_mb": max_mb,
        "final_mb": final_mb,
        "tail_window_avg_mb": tail_avg_mb,
        "drift_mb": drift_mb,
        "trend_mb_per_hour": trend,
    }


def select_post_warmup_index(checkpoints: list[SoakCheckpoint]) -> tuple[int | None, str]:
    """Select a deterministic post-warmup checkpoint index for handle/thread drift.

    Criterion:
    - Fewer than 4 checkpoints -> None (insufficient post-warmup window -> INCONCLUSIVA).
    - 20+ checkpoints (e.g. 60-min soak at 60 s intervals) -> first checkpoint at
      index >= 4 (~5 min post-startup) with samples_collected > 0 (fallback index 4).
    - 4..19 checkpoints (e.g. smoke test) -> first checkpoint at index >= 1 with
      samples_collected > 0 (fallback index 1), skipping checkpoint #1 taken during startup.
    """
    n = len(checkpoints)
    if n < 4:
        return None, "insufficient_checkpoints(<4)"
    if n >= 20:
        for idx in range(4, n):
            if checkpoints[idx].samples_collected > 0:
                return idx, "full_soak_post_warmup(index>=4,samples_collected>0)"
        return 4, "full_soak_post_warmup(index=4)"
    for idx in range(1, n):
        if checkpoints[idx].samples_collected > 0:
            return idx, "short_run_post_warmup(index>=1,samples_collected>0)"
    return 1, "short_run_post_warmup(index=1)"


def summarize_resource_profile(
    checkpoints: list[SoakCheckpoint],
    attr: str,
) -> dict[str, Any]:
    """Summarize absolute values, startup growth, and post-warmup drift for handles/threads."""
    if not checkpoints:
        return {
            "initial": None,
            "post_warmup_index": None,
            "post_warmup_elapsed_s": None,
            "post_warmup_baseline": None,
            "startup_growth": None,
            "min_absolute": None,
            "max_absolute": None,
            "min_post_warmup": None,
            "max_post_warmup": None,
            "final": None,
            "total_delta_from_initial": None,
            "drift_post_warmup": None,
            "max_excursion_post_warmup": None,
            "trend_per_hour": None,
            "baseline_rule": "no_checkpoints",
        }

    vals = [int(getattr(c, attr)) for c in checkpoints]
    initial = vals[0]
    final = vals[-1]
    base_idx, rule = select_post_warmup_index(checkpoints)

    if base_idx is None:
        return {
            "initial": initial,
            "post_warmup_index": None,
            "post_warmup_elapsed_s": None,
            "post_warmup_baseline": None,
            "startup_growth": None,
            "min_absolute": min(vals),
            "max_absolute": max(vals),
            "min_post_warmup": None,
            "max_post_warmup": None,
            "final": final,
            "total_delta_from_initial": final - initial,
            "drift_post_warmup": None,
            "max_excursion_post_warmup": None,
            "trend_per_hour": None,
            "baseline_rule": rule,
        }

    post_slice = vals[base_idx:]
    baseline = vals[base_idx]
    trend_pts = [(c.elapsed_s, float(getattr(c, attr))) for c in checkpoints[base_idx:]]
    return {
        "initial": initial,
        "post_warmup_index": checkpoints[base_idx].index,
        "post_warmup_elapsed_s": checkpoints[base_idx].elapsed_s,
        "post_warmup_baseline": baseline,
        "startup_growth": baseline - initial,
        "min_absolute": min(vals),
        "max_absolute": max(vals),
        "min_post_warmup": min(post_slice),
        "max_post_warmup": max(post_slice),
        "final": final,
        "total_delta_from_initial": final - initial,
        "drift_post_warmup": final - baseline,
        "max_excursion_post_warmup": max(post_slice) - baseline,
        "trend_per_hour": compute_linear_slope_per_hour(trend_pts),
        "baseline_rule": rule,
    }


def summarize_tracking_trend(checkpoints: list[SoakCheckpoint]) -> dict[str, Any]:
    """Summarize active_tracked_processes vs os_process_count evolution & trend (observational)."""
    if not checkpoints:
        return {
            "samples": 0,
            "initial_diff": None,
            "final_diff": None,
            "min_diff": None,
            "max_diff": None,
            "avg_diff": None,
            "trend_diff_per_hour": None,
        }
    diffs = [c.active_minus_os_diff for c in checkpoints]
    pts = [(c.elapsed_s, float(c.active_minus_os_diff)) for c in checkpoints]
    return {
        "samples": len(diffs),
        "initial_diff": diffs[0],
        "final_diff": diffs[-1],
        "min_diff": min(diffs),
        "max_diff": max(diffs),
        "avg_diff": round(sum(diffs) / len(diffs), 2),
        "trend_diff_per_hour": compute_linear_slope_per_hour(pts),
    }


def aggregate_category_status(metrics: list[MetricEvaluation]) -> str:
    """Aggregate category status from gating (non-observational) metrics only.

    Rules:
    - Metrics with observational=True are ALWAYS preserved in the report and never hidden,
      but they never cause REPROVADA/INCOMPLETA or downgrade an APROVADA category.
    - If any gating metric is REPROVADA -> REPROVADA.
    - If any gating metric is INCOMPLETA -> INCOMPLETA.
    - If all gating metrics are APROVADA (and at least one exists) -> APROVADA.
    - Otherwise (at least one gating metric is INCONCLUSIVA, or no gating metrics) -> INCONCLUSIVA.
    """
    gating = [m for m in metrics if not m.observational]
    if not gating:
        return STATUS_INCONCLUSIVE
    statuses = [m.status for m in gating]
    if any(s == STATUS_FAIL for s in statuses):
        return STATUS_FAIL
    if any(s == STATUS_INCOMPLETE for s in statuses):
        return STATUS_INCOMPLETE
    if all(s == STATUS_PASS for s in statuses):
        return STATUS_PASS
    return STATUS_INCONCLUSIVE


def observational_inconclusive_names(metrics: list[MetricEvaluation]) -> list[str]:
    """Return names of observational metrics whose individual status is INCONCLUSIVA."""
    return [m.metric for m in metrics if m.observational and m.status == STATUS_INCONCLUSIVE]


def analyze_snapshot_coverage(
    sample_rows: list[dict[str, Any]],
    process_sample_interval_seconds: float,
) -> dict[str, Any]:
    """Evaluate process_snapshots coverage respecting TelemetryCollector's interval schedule.

    Distinguishes:
    - eligible (scheduled) samples: first sample plus any sample with
      (monotonic_ns - last_scheduled_monotonic_ns) >= process_sample_interval_seconds * 1e9.
    - sub_interval_skipped: samples whose delta since the previous scheduled poll was
      strictly below process_sample_interval_seconds (e.g., deadline truncation on final tick).
    - missing_at_startup: eligible first sample (index 0) with 0 snapshots.
    - missing_steady_state: eligible subsequent sample with 0 snapshots (real collection gap).
    """
    total = len(sample_rows)
    proc_interval_ns = int(max(0.0, process_sample_interval_seconds) * 1_000_000_000)

    raw_with_snaps = 0
    eligible_total = 0
    eligible_with_snaps = 0
    sub_interval_skipped: list[dict[str, Any]] = []
    missing_at_startup_ids: list[int] = []
    missing_steady_state_ids: list[int] = []
    last_sched_mono_ns: int | None = None

    for idx, row in enumerate(sample_rows):
        sample_id = int(row["sample_id"])
        mono_ns = int(row["monotonic_ns"])
        snap_cnt = int(row["snap_cnt"])
        if snap_cnt > 0:
            raw_with_snaps += 1

        if last_sched_mono_ns is None or (mono_ns - last_sched_mono_ns) >= proc_interval_ns:
            eligible_total += 1
            last_sched_mono_ns = mono_ns
            if snap_cnt > 0:
                eligible_with_snaps += 1
            elif idx == 0:
                missing_at_startup_ids.append(sample_id)
            else:
                missing_steady_state_ids.append(sample_id)
        else:
            delta_s = round((mono_ns - last_sched_mono_ns) / 1_000_000_000.0, 4)
            sub_interval_skipped.append(
                {
                    "sample_id": sample_id,
                    "delta_since_last_poll_s": delta_s,
                    "snap_cnt": snap_cnt,
                }
            )

    raw_cov = round((raw_with_snaps / total) * 100.0, 2) if total > 0 else 0.0
    eligible_cov = (
        round((eligible_with_snaps / eligible_total) * 100.0, 2) if eligible_total > 0 else None
    )

    return {
        "process_sample_interval_seconds": process_sample_interval_seconds,
        "total_samples": total,
        "raw_samples_with_snapshots": raw_with_snaps,
        "raw_coverage_pct": raw_cov,
        "eligible_samples": eligible_total,
        "eligible_with_snapshots": eligible_with_snaps,
        "eligible_coverage_pct": eligible_cov,
        "sub_interval_skipped_count": len(sub_interval_skipped),
        "sub_interval_skipped_samples": sub_interval_skipped[:10],
        "missing_at_startup_count": len(missing_at_startup_ids),
        "missing_at_startup_sample_ids": missing_at_startup_ids[:10],
        "missing_steady_state_count": len(missing_steady_state_ids),
        "missing_steady_state_sample_ids": missing_steady_state_ids[:10],
    }


def correlate_spawned_short_procs(
    spawned_short_procs: list[dict[str, Any]],
    etw_event_rows: list[dict[str, Any]],
    *,
    time_tolerance_ns: int = 2_000_000_000,
) -> dict[str, Any]:
    """Match each spawned synthetic process 1-to-1 to its ETW process_instance_key.

    Uses instance identity (pid + ppid + expected image name + spawn time window)
    to exclude unrelated host processes that previously/later reused the same PID.
    Never clamps capture_rate_pct artificially to 100%; exposes ambiguities explicitly.
    """
    valid_spawned = [p for p in spawned_short_procs if p.get("pid") is not None]
    spawned_total = len(valid_spawned)
    if spawned_total == 0:
        return {
            "spawned_total": 0,
            "correlated_both": 0,
            "created_only": 0,
            "terminated_only": 0,
            "unmatched": 0,
            "capture_rate_pct": None,
            "raw_pid_only_keys": 0,
            "pid_reuse_collisions_filtered": 0,
            "ambiguous_matches": 0,
            "inconsistent_correlation": False,
        }

    # Group ETW rows by unique process_instance_key
    instances: dict[str, dict[str, Any]] = {}
    for r in etw_event_rows:
        if r.get("provenance", "etw_event") != "etw_event":
            continue
        key = r.get("process_instance_key")
        if not key:
            continue
        key_str = str(key)
        inst = instances.get(key_str)
        ts_ns = int(r["timestamp_ns"]) if r.get("timestamp_ns") is not None else 0
        ev_type = str(r["event_type"])
        if inst is None:
            inst = {
                "key": key_str,
                "pid": int(r["pid"]),
                "ppid": int(r["ppid"]) if r.get("ppid") is not None else None,
                "name": str(r.get("name") or "").lower(),
                "first_ts_ns": ts_ns,
                "created_ns": ts_ns if ev_type == "created" else None,
                "terminated_ns": ts_ns if ev_type == "terminated" else None,
                "event_types": {ev_type},
            }
            instances[key_str] = inst
        else:
            inst["event_types"].add(ev_type)
            if ts_ns and (inst["first_ts_ns"] == 0 or ts_ns < inst["first_ts_ns"]):
                inst["first_ts_ns"] = ts_ns
            if ev_type == "created" and inst["created_ns"] is None:
                inst["created_ns"] = ts_ns
            if ev_type == "terminated" and inst["terminated_ns"] is None:
                inst["terminated_ns"] = ts_ns
            if not inst["name"] and r.get("name"):
                inst["name"] = str(r["name"]).lower()
            if inst["ppid"] is None and r.get("ppid") is not None:
                inst["ppid"] = int(r["ppid"])

    by_pid: dict[int, list[dict[str, Any]]] = {}
    for inst in instances.values():
        by_pid.setdefault(inst["pid"], []).append(inst)

    spawned_pids = {int(p["pid"]) for p in valid_spawned}
    raw_pid_keys = {
        inst["key"]
        for pid in spawned_pids
        for inst in by_pid.get(pid, [])
        if "created" in inst["event_types"] and "terminated" in inst["event_types"]
    }

    used_keys: set[str] = set()
    correlated_both = 0
    created_only = 0
    terminated_only = 0
    unmatched = 0
    ambiguous_matches = 0

    for sp in valid_spawned:
        pid = int(sp["pid"])
        expected_ppid = int(sp["parent_pid"]) if sp.get("parent_pid") is not None else None
        expected_name = str(sp.get("expected_name") or "").lower()
        win_start = sp.get("spawn_start_ns")
        win_end = sp.get("spawn_end_ns")
        if win_start is None and sp.get("spawned_ns") is not None:
            win_start = int(sp["spawned_ns"])
        if win_end is None and win_start is not None:
            wall_ns = int(float(sp.get("wall_ms") or 0.0) * 1_000_000)
            win_end = int(win_start) + wall_ns

        candidates: list[dict[str, Any]] = []
        for inst in by_pid.get(pid, []):
            if inst["key"] in used_keys:
                continue
            if expected_ppid is not None and inst["ppid"] is not None and inst["ppid"] != expected_ppid:
                continue
            if expected_name and inst["name"] and inst["name"] != expected_name:
                continue
            ref_ts = inst["created_ns"] if inst["created_ns"] is not None else inst["first_ts_ns"]
            if (
                win_start is not None
                and win_end is not None
                and ref_ts
                and (
                    ref_ts < (int(win_start) - time_tolerance_ns)
                    or ref_ts > (int(win_end) + time_tolerance_ns)
                )
            ):
                continue
            candidates.append(inst)

        if not candidates:
            unmatched += 1
            continue

        if len(candidates) > 1:
            ambiguous_matches += 1
            if win_start is not None:
                candidates.sort(
                    key=lambda c: abs(
                        (c["created_ns"] if c["created_ns"] is not None else c["first_ts_ns"])
                        - int(win_start)
                    )
                )

        chosen = candidates[0]
        used_keys.add(chosen["key"])
        evs = chosen["event_types"]
        if "created" in evs and "terminated" in evs:
            correlated_both += 1
        elif "created" in evs:
            created_only += 1
        elif "terminated" in evs:
            terminated_only += 1
        else:
            unmatched += 1

    filtered_collisions = len(raw_pid_keys - used_keys)
    # Never clamp artificially to 100%; expose real ratio
    capture_rate = round((correlated_both / spawned_total) * 100.0, 2)
    inconsistent = (correlated_both > spawned_total) or (ambiguous_matches > 0)

    return {
        "spawned_total": spawned_total,
        "correlated_both": correlated_both,
        "created_only": created_only,
        "terminated_only": terminated_only,
        "unmatched": unmatched,
        "capture_rate_pct": capture_rate,
        "raw_pid_only_keys": len(raw_pid_keys),
        "pid_reuse_collisions_filtered": filtered_collisions,
        "ambiguous_matches": ambiguous_matches,
        "inconsistent_correlation": inconsistent,
    }


def build_consistency_audit(
    *,
    checkpoints: list[SoakCheckpoint],
    elapsed_actual_s: float,
    engine_samples_collected: int,
    engine_samples_flushed: int,
    etw_final: dict[str, Any],
    sqlite_consistency: dict[str, Any],
) -> dict[str, Any]:
    """Reconcile last checkpoint vs post-stop final counters vs persisted SQLite rows."""
    last_ckpt = checkpoints[-1] if checkpoints else None
    final_rx = int(etw_final.get("events_received", 0))
    final_proc = int(etw_final.get("events_processed", 0))
    final_rundown = int(etw_final.get("rundown_received", 0))
    final_short = int(etw_final.get("short_lived_detected", 0))

    if last_ckpt is not None:
        samples_col_delta = engine_samples_collected - last_ckpt.samples_collected
        samples_flu_delta = engine_samples_flushed - last_ckpt.samples_flushed
        rx_delta = final_rx - last_ckpt.events_received
        proc_delta = final_proc - last_ckpt.events_processed
        short_delta = final_short - last_ckpt.short_lived_detected
        tail_s = round(max(0.0, elapsed_actual_s - last_ckpt.elapsed_s), 2)
        monotonic_ok = all(
            d >= 0
            for d in (samples_col_delta, samples_flu_delta, rx_delta, proc_delta, short_delta)
        )
        ckpt_vs_final: dict[str, Any] = {
            "last_checkpoint_index": last_ckpt.index,
            "last_checkpoint_elapsed_s": last_ckpt.elapsed_s,
            "final_elapsed_s": elapsed_actual_s,
            "tail_seconds_after_last_checkpoint": tail_s,
            "last_checkpoint_buffer_depth": last_ckpt.engine_buffer_depth,
            "samples_collected_delta_post_checkpoint": samples_col_delta,
            "samples_flushed_delta_post_checkpoint": samples_flu_delta,
            "events_received_delta_post_checkpoint": rx_delta,
            "events_processed_delta_post_checkpoint": proc_delta,
            "short_lived_delta_post_checkpoint": short_delta,
            "monotonic_non_decreasing": monotonic_ok,
            "explanation": (
                "Post-checkpoint deltas reflect ticks collected after the last periodic "
                "checkpoint, the final buffer flush, and ETW real-time buffer drain during stop()."
            ),
        }
    else:
        ckpt_vs_final = {
            "last_checkpoint_index": None,
            "monotonic_non_decreasing": True,
            "explanation": "No periodic checkpoints recorded.",
        }

    db_samples = int(sqlite_consistency.get("db_session_samples", 0))
    db_created = int(sqlite_consistency.get("db_etw_created_rows", 0))
    db_terminated = int(sqlite_consistency.get("db_etw_terminated_rows", 0))
    db_short = int(sqlite_consistency.get("db_etw_short_lived_rows", 0))
    db_derived = int(sqlite_consistency.get("db_derived_process_event_rows", 0))
    db_etw_stats_rx = sqlite_consistency.get("db_etw_stats_final_received")
    db_etw_stats_proc = sqlite_consistency.get("db_etw_stats_final_processed")

    reconciled_core = final_rundown + db_created + db_terminated
    return {
        "last_checkpoint_vs_final": ckpt_vs_final,
        "sqlite_vs_engine": {
            "engine_samples_collected": engine_samples_collected,
            "engine_samples_flushed": engine_samples_flushed,
            "db_session_samples": db_samples,
            "samples_exact_match": (
                db_samples == engine_samples_collected == engine_samples_flushed
            ),
            "db_etw_stats_final_received": db_etw_stats_rx,
            "db_etw_stats_final_processed": db_etw_stats_proc,
            "engine_etw_final_received": final_rx,
            "engine_etw_final_processed": final_proc,
            "etw_stats_exact_match": (
                db_etw_stats_rx == final_rx and db_etw_stats_proc == final_proc
            ),
        },
        "etw_event_accounting": {
            "final_events_received": final_rx,
            "final_events_processed": final_proc,
            "rundown_received": final_rundown,
            "db_etw_created_rows": db_created,
            "db_etw_terminated_rows": db_terminated,
            "db_etw_short_lived_rows": db_short,
            "db_derived_process_event_rows": db_derived,
            "db_total_process_event_rows": db_created + db_terminated + db_short + db_derived,
            "reconciled_core_events": reconciled_core,
            "unaccounted_delta": final_proc - reconciled_core,
            "short_lived_exact_match": db_short == final_short,
            "formula": (
                "events_processed == rundown_received + created + terminated "
                "(short_lived is derived per terminated <= 5s)"
            ),
        },
    }


@contextlib.contextmanager
def _disable_windows_quick_edit() -> Iterator[bool]:
    """Disable Windows Console QuickEdit Mode during soak runs, restoring it on exit.

    Prevents an accidental mouse click inside PowerShell/conhost from entering Mark/Select
    mode and blocking WriteConsoleW (print) indefinitely. Safe no-op when stdin is not a
    real Windows console (e.g., redirected pipe or pytest).
    """
    if os.name != "nt":
        yield False
        return

    std_input_handle = -10
    enable_quick_edit_mode = 0x0040
    enable_extended_flags = 0x0080

    kernel32 = ctypes.windll.kernel32
    handle = kernel32.GetStdHandle(std_input_handle)
    if not handle or handle == -1:
        yield False
        return

    orig_mode = ctypes.c_uint32(0)
    if not kernel32.GetConsoleMode(handle, ctypes.byref(orig_mode)):
        yield False
        return

    new_mode = (orig_mode.value & ~enable_quick_edit_mode) | enable_extended_flags
    changed = bool(kernel32.SetConsoleMode(handle, new_mode))
    try:
        yield changed
    finally:
        if changed:
            kernel32.SetConsoleMode(handle, orig_mode.value)


class _AsyncConsolePrinter:
    """Non-blocking, line-flushed console writer so stdout stalls never freeze the soak loop."""

    def __init__(self, *, enabled: bool = True, maxsize: int = 256) -> None:
        self.enabled = enabled
        self.dropped_lines = 0
        self._queue: queue.Queue[str | None] = queue.Queue(maxsize=maxsize)
        self._thread: threading.Thread | None = None
        if enabled:
            try:
                if hasattr(sys.stdout, "reconfigure"):
                    sys.stdout.reconfigure(line_buffering=True)
            except Exception:
                pass
            self._thread = threading.Thread(
                target=self._worker,
                name="wsm-soak-console",
                daemon=True,
            )
            self._thread.start()

    def _worker(self) -> None:
        while True:
            msg = self._queue.get()
            if msg is None:
                return
            try:
                sys.stdout.write(msg + "\n")
                sys.stdout.flush()
            except Exception:
                return

    def emit(self, msg: str) -> None:
        if not self.enabled:
            return
        try:
            self._queue.put_nowait(msg)
        except queue.Full:
            try:
                self._queue.get_nowait()
            except queue.Empty:
                pass
            self.dropped_lines += 1
            try:
                self._queue.put_nowait(msg)
            except queue.Full:
                self.dropped_lines += 1

    def close(self, timeout: float = 2.0) -> None:
        if not self.enabled or self._thread is None:
            return
        try:
            self._queue.put_nowait(None)
        except queue.Full:
            try:
                self._queue.get_nowait()
                self._queue.put_nowait(None)
            except Exception:
                pass
        self._thread.join(timeout=timeout)


def evaluate_execution_completeness(
    *,
    duration_target_s: float,
    engine_duration_s: float,
    harness_elapsed_s: float,
    checkpoint_interval_s: float,
    checkpoints: list[SoakCheckpoint],
    termination_reason: str,
    internal_error: str | None = None,
    spawn_cycles_executed: int = 0,
    bursts_fired: list[int] | None = None,
    quick_edit_disabled: bool = False,
    console_dropped_lines: int = 0,
) -> CategoryEvaluation:
    """Validate that the soak test actually ran for the full configured duration without stalling.

    Prevents early termination, user interruption, internal exceptions, or a frozen
    monitoring loop (e.g., blocked stdout/QuickEdit) from ever producing overall=APROVADA.
    """
    min_required_duration_s = round(duration_target_s * 0.95, 2)
    effective_termination = termination_reason
    if (
        effective_termination == TERMINATION_COMPLETED
        and engine_duration_s < min_required_duration_s
    ):
        effective_termination = TERMINATION_EARLY

    if effective_termination == TERMINATION_ERROR or internal_error:
        term_status = STATUS_FAIL
    elif effective_termination in (TERMINATION_INTERRUPTED, TERMINATION_EARLY):
        term_status = STATUS_INCOMPLETE
    elif effective_termination == TERMINATION_COMPLETED:
        term_status = STATUS_PASS
    else:
        term_status = STATUS_INCOMPLETE

    duration_ok = engine_duration_s >= min_required_duration_s
    duration_ratio_pct = (
        round((engine_duration_s / duration_target_s) * 100.0, 2)
        if duration_target_s > 0
        else 0.0
    )

    startup_wait_s = min(2.5, max(0.5, duration_target_s * 0.2))
    safe_interval_s = max(checkpoint_interval_s, 0.1)
    expected_ckpts = max(
        1, int(max(0.0, duration_target_s - startup_wait_s) // safe_interval_s) + 1
    )
    min_required_ckpts = max(1, int(expected_ckpts * 0.85))
    ckpt_count = len(checkpoints)
    last_ckpt_elapsed = checkpoints[-1].elapsed_s if checkpoints else 0.0

    min_last_ckpt_elapsed = (
        round(duration_target_s - max(safe_interval_s * 1.5, 10.0), 1)
        if duration_target_s >= safe_interval_s * 2.0
        else 0.0
    )
    ckpts_count_ok = ckpt_count >= min_required_ckpts
    ckpts_span_ok = (ckpt_count > 0) and (last_ckpt_elapsed >= min_last_ckpt_elapsed)
    ckpts_complete = ckpts_count_ok and ckpts_span_ok

    max_gap_s = 0.0
    for i in range(1, len(checkpoints)):
        gap = round(checkpoints[i].elapsed_s - checkpoints[i - 1].elapsed_s, 2)
        if gap > max_gap_s:
            max_gap_s = gap
    tail_after_last_ckpt_s = round(max(0.0, engine_duration_s - last_ckpt_elapsed), 2)
    harness_overrun_s = round(max(0.0, harness_elapsed_s - engine_duration_s), 2)
    max_allowed_gap_s = round(max(safe_interval_s * 3.0, 30.0), 1)
    max_allowed_tail_s = round(max(safe_interval_s * 2.0, 30.0), 1)
    loop_continuous = (
        ckpt_count > 0
        and max_gap_s <= max_allowed_gap_s
        and tail_after_last_ckpt_s <= max_allowed_tail_s
        and harness_overrun_s <= max_allowed_tail_s
    )

    metrics = [
        MetricEvaluation(
            metric="termination_status",
            value=effective_termination,
            limit=f"== '{TERMINATION_COMPLETED}' (no early stop, interruption, or internal error)",
            status=term_status,
            note=internal_error or "",
        ),
        MetricEvaluation(
            metric="duration_fulfillment",
            value=round(engine_duration_s, 2),
            limit=f">= {min_required_duration_s}s (95% of target {duration_target_s:.1f}s)",
            status=STATUS_PASS if duration_ok else STATUS_INCOMPLETE,
            note=f"ratio={duration_ratio_pct}%, harness_elapsed={harness_elapsed_s:.2f}s",
        ),
        MetricEvaluation(
            metric="checkpoints_completeness",
            value={
                "recorded": ckpt_count,
                "expected_min": min_required_ckpts,
                "last_checkpoint_elapsed_s": last_ckpt_elapsed,
                "min_last_checkpoint_elapsed_s": min_last_ckpt_elapsed,
            },
            limit=(
                f"recorded >= {min_required_ckpts} and "
                f"last_checkpoint_elapsed_s >= {min_last_ckpt_elapsed}s"
            ),
            status=STATUS_PASS if ckpts_complete else STATUS_INCOMPLETE,
            note=(
                ""
                if ckpts_complete
                else "Harness monitoring loop did not record checkpoints across full test duration"
            ),
        ),
        MetricEvaluation(
            metric="harness_loop_continuity",
            value={
                "max_checkpoint_gap_s": max_gap_s,
                "tail_after_last_ckpt_s": tail_after_last_ckpt_s,
                "harness_overrun_after_engine_s": harness_overrun_s,
            },
            limit=(
                f"max_gap <= {max_allowed_gap_s}s and "
                f"tail/overrun <= {max_allowed_tail_s}s"
            ),
            status=STATUS_PASS if loop_continuous else STATUS_INCOMPLETE,
            note=(
                ""
                if loop_continuous
                else "Detected monitoring loop stall/freeze (e.g. blocked console output)"
            ),
        ),
    ]

    return CategoryEvaluation(
        status=aggregate_category_status(metrics),
        metrics=metrics,
        observational_inconclusive=observational_inconclusive_names(metrics),
        summary={
            "termination_reason": effective_termination,
            "internal_error": internal_error,
            "duration_target_seconds": duration_target_s,
            "engine_duration_seconds": round(engine_duration_s, 2),
            "harness_elapsed_seconds": round(harness_elapsed_s, 2),
            "duration_ratio_pct": duration_ratio_pct,
            "checkpoints_recorded": ckpt_count,
            "checkpoints_expected_approx": expected_ckpts,
            "checkpoints_min_required": min_required_ckpts,
            "last_checkpoint_elapsed_s": last_ckpt_elapsed,
            "max_checkpoint_gap_s": max_gap_s,
            "tail_after_last_ckpt_s": tail_after_last_ckpt_s,
            "harness_overrun_after_engine_s": harness_overrun_s,
            "spawn_cycles_executed": spawn_cycles_executed,
            "bursts_fired": sorted(bursts_fired or []),
            "quick_edit_disabled": quick_edit_disabled,
            "console_dropped_lines": console_dropped_lines,
        },
    )


def aggregate_overall_status(
    execution: CategoryEvaluation,
    categories: dict[str, CategoryEvaluation],
) -> str:
    """Combine execution completeness + the 4 technical categories into overall_status."""
    items = [
        MetricEvaluation(metric="execution", value=execution.status, limit="", status=execution.status),
        *(
            MetricEvaluation(metric=name, value=cat.status, limit="", status=cat.status)
            for name, cat in categories.items()
        ),
    ]
    return aggregate_category_status(items)


def _file_kb(path: Path) -> float:
    try:
        return round(path.stat().st_size / 1024.0, 1) if path.exists() else 0.0
    except OSError:
        return 0.0


def _spawn_single_short_proc(label: str, cmd: list[str], cycle: str) -> dict[str, Any]:
    spawn_start_ns = time.time_ns()
    t0 = time.perf_counter()
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=0x08000000,  # CREATE_NO_WINDOW
    )
    proc.wait(timeout=10)
    wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    spawn_end_ns = time.time_ns()
    return {
        "cycle": cycle,
        "label": label,
        "pid": int(proc.pid),
        "parent_pid": int(os.getpid()),
        "expected_name": Path(cmd[0]).name.lower(),
        "returncode": int(proc.returncode),
        "wall_ms": wall_ms,
        "spawn_start_ns": spawn_start_ns,
        "spawn_end_ns": spawn_end_ns,
        "spawned_ns": spawn_start_ns,
    }


def _spawn_short_batch(cycle_label: str, python_exe: str) -> list[dict[str, Any]]:
    cmds = [
        ("cmd_exit", ["cmd.exe", "/c", "exit", "0"]),
        ("whoami", ["whoami.exe"]),
        ("py_30ms", [python_exe, "-c", "import time; time.sleep(0.03)"]),
    ]
    out: list[dict[str, Any]] = []
    for label, cmd in cmds:
        try:
            out.append(_spawn_single_short_proc(label, cmd, cycle_label))
        except Exception as exc:
            out.append({"cycle": cycle_label, "label": label, "pid": None, "error": str(exc)})
    return out


def resolve_storage_drive_available_readings(
    nvme_avail: dict[str, int],
    drive_index: int,
) -> int:
    """Resolve available temperature readings for PhysicalDriveN across new and legacy labels.

    Supports both ``Storage Temperature (PhysicalDriveN)`` and historical
    ``SSD Temperature (PhysicalDriveN)`` without double-counting when both keys
    are present simultaneously in the same summary dictionary.
    """
    new_key = f"Storage Temperature (PhysicalDrive{drive_index})"
    legacy_key = f"SSD Temperature (PhysicalDrive{drive_index})"
    has_new = new_key in nvme_avail
    has_legacy = legacy_key in nvme_avail
    if has_new and has_legacy:
        return max(int(nvme_avail[new_key]), int(nvme_avail[legacy_key]))
    if has_new:
        return int(nvme_avail[new_key])
    return int(nvme_avail.get(legacy_key, 0))


def evaluate_soak_categories(
    *,
    duration_target_s: float,
    elapsed_actual_s: float,
    checkpoints: list[SoakCheckpoint],
    pre_counts: dict[str, int],
    post_counts: dict[str, int],
    sqlite_stats: dict[str, Any],
    etw_final: dict[str, Any],
    teardown: dict[str, Any],
    spawned_short_procs: list[dict[str, Any]],
    matched_short_procs: dict[str, Any],
) -> dict[str, CategoryEvaluation]:
    """Evaluate stability across 4 independent categories: ETW, MonitorEngine, Sensors, SQLite."""
    is_full_soak = duration_target_s >= 600.0

    # --- 1. ETW category ---
    etw_metrics: list[MetricEvaluation] = []
    etw_was_running = bool(etw_final.get("was_running_continuously"))
    etw_status = str(etw_final.get("status_during_run") or "unknown")
    if etw_status == "access_denied":
        etw_metrics.append(
            MetricEvaluation(
                metric="etw_session_active",
                value=etw_status,
                limit="running continuously",
                status=STATUS_INCONCLUSIVE,
                note="StartTraceW returned access_denied (run elevated or as Performance Log Users)",
            )
        )
    else:
        etw_metrics.append(
            MetricEvaluation(
                metric="etw_session_active",
                value=etw_status,
                limit="running continuously",
                status=STATUS_PASS if etw_was_running else STATUS_FAIL,
            )
        )

    app_dropped = int(etw_final.get("app_queue_dropped", 0))
    etw_lost = int(etw_final.get("etw_events_lost", 0))
    buf_lost = int(etw_final.get("etw_buffers_lost", 0))
    max_q = max((c.raw_queue_depth for c in checkpoints), default=0)

    if etw_status == "access_denied":
        for m_name, val, lim in (
            ("app_queue_dropped", app_dropped, "== 0"),
            ("max_raw_queue_depth", max_q, "< 1024"),
            ("etw_events_lost", etw_lost, "== 0"),
            ("etw_buffers_lost", buf_lost, "== 0"),
        ):
            etw_metrics.append(
                MetricEvaluation(
                    metric=m_name,
                    value=val,
                    limit=lim,
                    status=STATUS_INCONCLUSIVE,
                    note="ETW inactive due to insufficient privileges",
                )
            )
    else:
        etw_metrics.extend(
            [
                MetricEvaluation(
                    metric="app_queue_dropped",
                    value=app_dropped,
                    limit="== 0",
                    status=STATUS_PASS if app_dropped == 0 else STATUS_FAIL,
                ),
                MetricEvaluation(
                    metric="max_raw_queue_depth",
                    value=max_q,
                    limit="< 1024",
                    status=STATUS_PASS if max_q < 1024 else STATUS_FAIL,
                ),
                MetricEvaluation(
                    metric="etw_events_lost",
                    value=etw_lost,
                    limit="== 0",
                    status=STATUS_PASS if etw_lost == 0 else STATUS_FAIL,
                ),
                MetricEvaluation(
                    metric="etw_buffers_lost",
                    value=buf_lost,
                    limit="== 0",
                    status=STATUS_PASS if buf_lost == 0 else STATUS_FAIL,
                ),
            ]
        )

    valid_spawned = [p for p in spawned_short_procs if p.get("pid") is not None]
    if etw_status == "access_denied" or not valid_spawned:
        etw_metrics.append(
            MetricEvaluation(
                metric="short_lived_capture_rate_pct",
                value=matched_short_procs.get("capture_rate_pct"),
                limit=">= 98.0% and <= 100.0% (1-to-1 instance identity match)",
                status=STATUS_INCONCLUSIVE,
                note="No elevated ETW short-lived reference batch evaluated",
            )
        )
    else:
        matched_cnt = int(matched_short_procs.get("correlated_both", 0))
        rate = float(matched_short_procs.get("capture_rate_pct") or 0.0)
        ambiguous_cnt = int(matched_short_procs.get("ambiguous_matches", 0))
        collisions_filtered = int(matched_short_procs.get("pid_reuse_collisions_filtered", 0))
        inconsistent = bool(matched_short_procs.get("inconsistent_correlation", False)) or (
            matched_cnt > len(valid_spawned)
        ) or (rate > 100.0)
        note_parts = [f"matched={matched_cnt}/{len(valid_spawned)}"]
        if collisions_filtered > 0:
            note_parts.append(f"pid_reuse_filtered={collisions_filtered}")
        if ambiguous_cnt > 0:
            note_parts.append(f"ambiguous={ambiguous_cnt}")
        if inconsistent:
            note_parts.append("INCONSISTENT_CORRELATION")
        etw_metrics.append(
            MetricEvaluation(
                metric="short_lived_capture_rate_pct",
                value=rate,
                limit=">= 98.0% and <= 100.0% (1-to-1 instance identity match)",
                status=(STATUS_PASS if (not inconsistent and 98.0 <= rate <= 100.0) else STATUS_FAIL),
                note="; ".join(note_parts),
            )
        )

    clean_td = bool(teardown.get("consumer_thread_alive_after_stop") is False) and bool(
        teardown.get("verified_removed") is True
    )
    etw_metrics.append(
        MetricEvaluation(
            metric="etw_clean_teardown",
            value=clean_td,
            limit="thread stopped & session removed (rc=4201)",
            status=(
                STATUS_INCONCLUSIVE
                if etw_status == "access_denied"
                else (STATUS_PASS if clean_td else STATUS_FAIL)
            ),
        )
    )

    tracking_trend = summarize_tracking_trend(checkpoints)
    # Observational metric ONLY — never fails on instantaneous active_tracked - os_count delta
    # and never downgrades an otherwise APROVADA category to INCONCLUSIVA.
    etw_metrics.append(
        MetricEvaluation(
            metric="active_vs_os_tracking_trend",
            value=tracking_trend,
            limit="observational (evolution & trend recorded; not an isolated fail criterion)",
            status=STATUS_INCONCLUSIVE if not is_full_soak else STATUS_PASS,
            note="Observational: preserved for drift analysis; does not block category approval",
            observational=True,
        )
    )

    etw_cat = CategoryEvaluation(
        status=aggregate_category_status(etw_metrics),
        metrics=etw_metrics,
        observational_inconclusive=observational_inconclusive_names(etw_metrics),
        summary={
            "events_received": etw_final.get("events_received", 0),
            "events_processed": etw_final.get("events_processed", 0),
            "rundown_received": etw_final.get("rundown_received", 0),
            "etw_events_lost": etw_lost,
            "etw_buffers_lost": buf_lost,
            "app_queue_dropped": app_dropped,
            "short_lived_detected": etw_final.get("short_lived_detected", 0),
            "short_lived_correlation": matched_short_procs,
            "tracking_trend": tracking_trend,
        },
    )

    # --- 2. MonitorEngine category ---
    mem_profile = summarize_memory_profile(checkpoints)
    handles_profile = summarize_resource_profile(checkpoints, "num_handles")
    threads_profile = summarize_resource_profile(checkpoints, "num_threads")
    samples_collected = int(sqlite_stats.get("samples_collected", 0))
    samples_flushed = int(sqlite_stats.get("samples_flushed", 0))
    expected_min_samples = max(1, int((duration_target_s / 2.0) * 0.90))
    steady_cpu = sqlite_stats.get("steady_avg_cpu_pct")
    error_logs = int(sqlite_stats.get("session_error_logs", 0))

    handles_drift = handles_profile["drift_post_warmup"]
    threads_drift = threads_profile["drift_post_warmup"]

    max_rss = mem_profile["max_mb"]
    rss_drift = mem_profile["drift_mb"]

    handles_note = (
        f"initial={handles_profile['initial']}, "
        f"post_warmup={handles_profile['post_warmup_baseline']} "
        f"(ckpt#{handles_profile['post_warmup_index']} @ {handles_profile['post_warmup_elapsed_s']}s), "
        f"startup_growth={handles_profile['startup_growth']}, "
        f"final={handles_profile['final']}, "
        f"max_post_warmup={handles_profile['max_post_warmup']}, "
        f"rule={handles_profile['baseline_rule']}"
    )
    threads_note = (
        f"initial={threads_profile['initial']}, "
        f"post_warmup={threads_profile['post_warmup_baseline']} "
        f"(ckpt#{threads_profile['post_warmup_index']} @ {threads_profile['post_warmup_elapsed_s']}s), "
        f"startup_growth={threads_profile['startup_growth']}, "
        f"final={threads_profile['final']}, "
        f"rule={threads_profile['baseline_rule']}"
    )

    engine_metrics = [
        MetricEvaluation(
            metric="samples_continuity",
            value=samples_collected,
            limit=f">= {expected_min_samples} (elapsed={elapsed_actual_s:.1f}s)",
            status=STATUS_PASS if samples_collected >= expected_min_samples else STATUS_FAIL,
        ),
        MetricEvaluation(
            metric="flush_completeness",
            value={"collected": samples_collected, "flushed": samples_flushed},
            limit="flushed == collected",
            status=STATUS_PASS if samples_flushed == samples_collected else STATUS_FAIL,
        ),
        MetricEvaluation(
            metric="memory_max_rss_mb",
            value=max_rss,
            limit="<= 110.0 MB",
            status=(
                STATUS_INCONCLUSIVE
                if max_rss is None
                else (STATUS_PASS if max_rss <= 110.0 else STATUS_FAIL)
            ),
        ),
        MetricEvaluation(
            metric="memory_rss_drift_mb",
            value=rss_drift,
            limit="<= +15.0 MB (post-warmup vs tail)",
            status=(
                STATUS_INCONCLUSIVE
                if (rss_drift is None or len(checkpoints) < 4)
                else (STATUS_PASS if rss_drift <= 15.0 else STATUS_FAIL)
            ),
            note=f"trend_mb_per_hour={mem_profile['trend_mb_per_hour']}",
        ),
        MetricEvaluation(
            metric="steady_avg_cpu_pct",
            value=steady_cpu,
            limit="<= 2.5%",
            status=(
                STATUS_INCONCLUSIVE
                if steady_cpu is None
                else (STATUS_PASS if float(steady_cpu) <= 2.5 else STATUS_FAIL)
            ),
        ),
        MetricEvaluation(
            metric="handles_drift",
            value=handles_drift,
            limit="<= +50 handles (post-warmup baseline vs final)",
            status=(
                STATUS_INCONCLUSIVE
                if handles_drift is None
                else (STATUS_PASS if handles_drift <= 50 else STATUS_FAIL)
            ),
            note=handles_note,
        ),
        MetricEvaluation(
            metric="threads_drift",
            value=threads_drift,
            limit="<= +2 threads (post-warmup baseline vs final)",
            status=(
                STATUS_INCONCLUSIVE
                if threads_drift is None
                else (STATUS_PASS if threads_drift <= 2 else STATUS_FAIL)
            ),
            note=threads_note,
        ),
        MetricEvaluation(
            metric="unhandled_engine_errors",
            value=error_logs,
            limit="== 0",
            status=STATUS_PASS if error_logs == 0 else STATUS_FAIL,
        ),
    ]
    engine_cat = CategoryEvaluation(
        status=aggregate_category_status(engine_metrics),
        metrics=engine_metrics,
        observational_inconclusive=observational_inconclusive_names(engine_metrics),
        summary={
            "memory_profile": mem_profile,
            "handles_profile": handles_profile,
            "threads_profile": threads_profile,
            "steady_avg_cpu_pct": steady_cpu,
            "handles_initial": handles_profile["initial"],
            "handles_post_warmup": handles_profile["post_warmup_baseline"],
            "handles_startup_growth": handles_profile["startup_growth"],
            "handles_final": handles_profile["final"],
            "handles_drift": handles_drift,
            "handles_total_delta_from_initial": handles_profile["total_delta_from_initial"],
            "threads_initial": threads_profile["initial"],
            "threads_post_warmup": threads_profile["post_warmup_baseline"],
            "threads_startup_growth": threads_profile["startup_growth"],
            "threads_final": threads_profile["final"],
            "threads_drift": threads_drift,
            "threads_total_delta_from_initial": threads_profile["total_delta_from_initial"],
        },
    )

    # --- 3. Sensors category ---
    sensor_avail: dict[str, int] = sqlite_stats.get("available_readings_by_provider", {})
    nvme_avail: dict[str, int] = sqlite_stats.get("nvme_available_by_sensor", {})
    snap_detail: dict[str, Any] | None = sqlite_stats.get("snapshot_coverage")
    samples_with_procs = int(sqlite_stats.get("samples_with_process_snapshots", 0))
    if snap_detail is not None:
        snap_cov = snap_detail.get("eligible_coverage_pct")
        snap_note = (
            f"eligible={snap_detail.get('eligible_with_snapshots', 0)}/"
            f"{snap_detail.get('eligible_samples', 0)} "
            f"(raw={snap_detail.get('raw_samples_with_snapshots', 0)}/"
            f"{snap_detail.get('total_samples', 0)}={snap_detail.get('raw_coverage_pct', 0.0)}%, "
            f"sub_interval_skipped={snap_detail.get('sub_interval_skipped_count', 0)}, "
            f"missing_startup={snap_detail.get('missing_at_startup_count', 0)}, "
            f"missing_steady={snap_detail.get('missing_steady_state_count', 0)})"
        )
    else:
        snap_cov = (
            round((samples_with_procs / samples_collected) * 100.0, 2)
            if samples_collected > 0
            else None
        )
        snap_note = f"raw={samples_with_procs}/{samples_collected}"

    drive0_smart = resolve_storage_drive_available_readings(nvme_avail, 0)
    drive1_smart = resolve_storage_drive_available_readings(nvme_avail, 1)

    sensor_metrics = [
        MetricEvaluation(
            metric="polling_process_snapshots_coverage_pct",
            value=snap_cov,
            limit=">= 99.0% (scheduled eligible samples)",
            status=(
                STATUS_INCONCLUSIVE
                if snap_cov is None
                else (STATUS_PASS if float(snap_cov) >= 99.0 else STATUS_FAIL)
            ),
            note=snap_note,
        ),
        MetricEvaluation(
            metric="asus_atkacpi_available_readings",
            value=sensor_avail.get("asus_atkacpi", 0),
            limit="> 0",
            status=STATUS_PASS if sensor_avail.get("asus_atkacpi", 0) > 0 else STATUS_INCONCLUSIVE,
            note="Requires host ASUS ATKACPI driver (unavailable in non-ASUS/restricted sandbox)",
        ),
        MetricEvaluation(
            metric="nvml_gpu_available_readings",
            value=sensor_avail.get("nvml", 0),
            limit="> 0",
            status=STATUS_PASS if sensor_avail.get("nvml", 0) > 0 else STATUS_INCONCLUSIVE,
        ),
        MetricEvaluation(
            metric="windows_pdh_derived_clock_readings",
            value=sensor_avail.get("windows_pdh", 0),
            limit="> 0",
            status=STATUS_PASS if sensor_avail.get("windows_pdh", 0) > 0 else STATUS_INCONCLUSIVE,
        ),
        MetricEvaluation(
            metric="nvme_drive0_smart_readings",
            value=drive0_smart,
            limit="> 0",
            status=STATUS_PASS if drive0_smart > 0 else STATUS_INCONCLUSIVE,
        ),
        MetricEvaluation(
            metric="nvme_drive1_smart_readings",
            value=drive1_smart,
            limit="> 0",
            status=STATUS_PASS if drive1_smart > 0 else STATUS_INCONCLUSIVE,
        ),
    ]
    sensors_cat = CategoryEvaluation(
        status=aggregate_category_status(sensor_metrics),
        metrics=sensor_metrics,
        observational_inconclusive=observational_inconclusive_names(sensor_metrics),
        summary={
            "polling_snapshots_coverage_pct": snap_cov,
            "snapshot_coverage_detail": snap_detail,
            "available_readings_by_provider": sensor_avail,
            "nvme_available_by_sensor": nvme_avail,
        },
    )

    # --- 4. SQLite category ---
    delta_counts = {t: post_counts.get(t, 0) - pre_counts.get(t, 0) for t in post_counts}
    any_deleted = any(delta < 0 for delta in delta_counts.values())
    quick_ok = sqlite_stats.get("quick_check") == "ok"
    fk_ok = int(sqlite_stats.get("foreign_key_violations", -1)) == 0
    post_wal_kb = float(sqlite_stats.get("post_close_wal_kb", 0.0))
    db_growth_kb = float(sqlite_stats.get("db_growth_kb", 0.0))
    growth_mb_per_h = (
        round((db_growth_kb / 1024.0) / max(elapsed_actual_s / 3600.0, 1e-6), 2)
        if elapsed_actual_s > 0
        else 0.0
    )

    sqlite_metrics = [
        MetricEvaluation(
            metric="sqlite_quick_check",
            value=sqlite_stats.get("quick_check"),
            limit="== 'ok'",
            status=STATUS_PASS if quick_ok else STATUS_FAIL,
        ),
        MetricEvaluation(
            metric="sqlite_foreign_key_violations",
            value=sqlite_stats.get("foreign_key_violations"),
            limit="== 0",
            status=STATUS_PASS if fk_ok else STATUS_FAIL,
        ),
        MetricEvaluation(
            metric="preexisting_history_preserved",
            value=not any_deleted,
            limit="all table deltas >= 0 (no historical rows deleted)",
            status=STATUS_PASS if not any_deleted else STATUS_FAIL,
        ),
        MetricEvaluation(
            metric="wal_size_post_close_kb",
            value=post_wal_kb,
            limit="<= 512.0 KB",
            status=STATUS_PASS if post_wal_kb <= 512.0 else STATUS_FAIL,
        ),
        MetricEvaluation(
            metric="disk_growth_mb_per_hour",
            value=growth_mb_per_h,
            limit="<= 60.0 MB/h (gating for >= 10 min runs; observational for short runs)",
            status=(
                STATUS_INCONCLUSIVE
                if not is_full_soak
                else (STATUS_PASS if growth_mb_per_h <= 60.0 else STATUS_FAIL)
            ),
            note=(
                "Observational on short runs (<600s); does not block category approval"
                if not is_full_soak
                else ""
            ),
            observational=not is_full_soak,
        ),
    ]
    sqlite_cat = CategoryEvaluation(
        status=aggregate_category_status(sqlite_metrics),
        metrics=sqlite_metrics,
        observational_inconclusive=observational_inconclusive_names(sqlite_metrics),
        summary={
            "pre_table_counts": pre_counts,
            "post_table_counts": post_counts,
            "delta_table_counts": delta_counts,
            "db_growth_kb": round(db_growth_kb, 1),
            "disk_growth_mb_per_hour": growth_mb_per_h,
            "post_close_wal_kb": post_wal_kb,
        },
    )

    return {
        "etw": etw_cat,
        "monitor_engine": engine_cat,
        "sensors": sensors_cat,
        "sqlite": sqlite_cat,
    }


def run_soak_test(soak_cfg: SoakConfig) -> dict[str, Any]:
    """Execute a controlled soak test and return the complete structured report."""
    from engine.config import load_config
    from engine.database import MonitorDatabase, format_utc_from_ns
    from engine.etw_process_monitor import (
        ERROR_WMI_INSTANCE_NOT_FOUND,
        Win32EtwProcessBackend,
    )
    from engine.logging_setup import setup_logging
    from engine.main import MonitorEngine

    is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
    cfg = load_config(config_path=soak_cfg.config_path, base_dir=soak_cfg.base_dir)
    if soak_cfg.db_path_override is not None:
        cfg.storage.database_path = str(soak_cfg.db_path_override)
        cfg.ensure_directories()

    # Protect all historical SQLite rows in-memory only (settings.json untouched)
    retention_guard = apply_retention_protection(cfg, soak_cfg.duration_seconds)

    setup_logging(
        log_dir=cfg.resolved_log_dir,
        level=cfg.logging.level,
        max_file_size_mb=cfg.logging.max_file_size_mb,
        backup_count=cfg.logging.backup_count,
        console=False,
    )

    db_path = cfg.resolved_db_path
    wal_path = Path(f"{db_path}-wal")
    shm_path = Path(f"{db_path}-shm")

    progress_path = soak_cfg.progress_jsonl_path or (
        cfg.resolved_log_dir / "soak_test_stage45_progress.jsonl"
    )
    report_path = soak_cfg.report_json_path or (
        cfg.resolved_log_dir / "soak_test_stage45_report.json"
    )
    progress_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.parent.mkdir(parents=True, exist_ok=True)

    # Capture exact pre-test table counts and DB size (preserving existing history)
    pre_db = MonitorDatabase(db_path, busy_timeout_ms=cfg.storage.sqlite_busy_timeout_ms)
    pre_db.open()
    pre_counts = pre_db.get_table_counts()
    pre_db_kb = _file_kb(db_path) + _file_kb(wal_path)
    pre_db.close()

    engine = MonitorEngine(config=cfg)
    session_id = engine.session_id
    self_proc = psutil.Process(os.getpid())
    logical_cpus = max(1, psutil.cpu_count(logical=True) or 1)
    self_proc.cpu_percent(interval=None)

    checkpoints: list[SoakCheckpoint] = []
    spawned_short_procs: list[dict[str, Any]] = []
    etw_dropped_out_of_running = False
    etw_saw_running = False
    interrupted_by_user = False
    internal_error: str | None = None
    engine_duration_s = 0.0
    bursts_fired: set[int] = set()
    spawn_cycle = 0

    started_dt_local = datetime.now().astimezone()
    started_utc = format_utc_from_ns(time.time_ns())
    expected_end_dt_local = started_dt_local + timedelta(seconds=soak_cfg.duration_seconds)

    start_mono = time.monotonic()

    def _engine_worker() -> None:
        nonlocal engine_duration_s, internal_error
        eng_t0 = time.monotonic()
        try:
            engine.run(max_duration_seconds=soak_cfg.duration_seconds)
        except BaseException as exc:
            internal_error = f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}"
        finally:
            engine_duration_s = round(time.monotonic() - eng_t0, 2)

    engine_thread = threading.Thread(
        target=_engine_worker,
        name="wsm-soak-engine",
    )

    console_enabled = soak_cfg.console_summary_every_n_checkpoints > 0
    quick_edit_disabled = False
    console_dropped_lines = 0

    with _disable_windows_quick_edit() as qe_disabled:
        quick_edit_disabled = qe_disabled
        printer = _AsyncConsolePrinter(enabled=console_enabled)
        try:
            printer.emit(
                f"[Stage 4.5 Soak] Start={started_dt_local.strftime('%Y-%m-%d %H:%M:%S %Z')} | "
                f"target={soak_cfg.duration_seconds:.0f}s | "
                f"expected_end={expected_end_dt_local.strftime('%H:%M:%S')} | "
                f"ckpt={soak_cfg.checkpoint_interval_seconds:.0f}s | "
                f"spawn={soak_cfg.spawn_interval_seconds:.0f}s | "
                f"quick_edit_disabled={quick_edit_disabled}"
            )
            engine_thread.start()

            # Wait briefly for Engine startup before taking first checkpoint
            startup_wait_s = min(2.5, max(0.5, soak_cfg.duration_seconds * 0.2))
            deadline_wait = time.monotonic() + startup_wait_s
            while time.monotonic() < deadline_wait and engine_thread.is_alive():
                time.sleep(0.1)

            next_ckpt_mono = time.monotonic()
            next_spawn_mono = start_mono + min(
                soak_cfg.spawn_interval_seconds, max(1.0, soak_cfg.duration_seconds * 0.3)
            )

            with progress_path.open("w", encoding="utf-8") as prog_fh:
                while engine_thread.is_alive():
                    now_mono = time.monotonic()
                    elapsed_s = now_mono - start_mono

                    # 1. Periodic checkpoint sampling
                    if now_mono >= next_ckpt_mono:
                        next_ckpt_mono = now_mono + soak_cfg.checkpoint_interval_seconds
                        etw_st = engine.etw_monitor.build_stats_record()
                        if etw_st.session_status == "running":
                            etw_saw_running = True
                        elif etw_saw_running:
                            etw_dropped_out_of_running = True

                        rss_mb = round(self_proc.memory_info().rss / (1024.0 * 1024.0), 2)
                        vms_mb = round(self_proc.memory_info().vms / (1024.0 * 1024.0), 2)
                        cpu_pct = round(self_proc.cpu_percent(interval=None) / logical_cpus, 2)
                        num_handles = (
                            int(self_proc.num_handles()) if hasattr(self_proc, "num_handles") else 0
                        )
                        num_threads = int(self_proc.num_threads())
                        os_procs = len(psutil.pids())

                        ckpt = SoakCheckpoint(
                            index=len(checkpoints) + 1,
                            timestamp_utc=format_utc_from_ns(time.time_ns()),
                            elapsed_s=round(elapsed_s, 1),
                            rss_mb=rss_mb,
                            vms_mb=vms_mb,
                            cpu_pct=cpu_pct,
                            num_handles=num_handles,
                            num_threads=num_threads,
                            etw_status=etw_st.session_status,
                            events_received=etw_st.events_received,
                            events_processed=etw_st.events_processed,
                            etw_events_lost=etw_st.etw_events_lost,
                            etw_buffers_lost=etw_st.etw_buffers_lost,
                            app_queue_dropped=etw_st.app_queue_dropped,
                            raw_queue_depth=engine.etw_monitor.queue_depth,
                            active_tracked_processes=etw_st.active_tracked_processes,
                            os_process_count=os_procs,
                            active_minus_os_diff=etw_st.active_tracked_processes - os_procs,
                            short_lived_detected=etw_st.short_lived_detected,
                            samples_collected=engine.samples_collected,
                            samples_flushed=engine.samples_flushed,
                            engine_buffer_depth=engine.buffer_depth,
                            db_size_kb=_file_kb(db_path),
                            wal_size_kb=_file_kb(wal_path),
                            shm_size_kb=_file_kb(shm_path),
                        )
                        checkpoints.append(ckpt)
                        prog_fh.write(json.dumps(asdict(ckpt), ensure_ascii=False) + "\n")
                        prog_fh.flush()

                        if (
                            soak_cfg.console_summary_every_n_checkpoints > 0
                            and ckpt.index % soak_cfg.console_summary_every_n_checkpoints == 0
                        ):
                            now_local_str = datetime.now().astimezone().strftime("%H:%M:%S")
                            printer.emit(
                                f"[{now_local_str} | ckpt #{ckpt.index:02d} | "
                                f"{ckpt.elapsed_s:6.1f}s/{soak_cfg.duration_seconds:.0f}s] "
                                f"samples={ckpt.samples_collected} rss={ckpt.rss_mb:.1f}MB "
                                f"cpu={ckpt.cpu_pct:.2f}% h={ckpt.num_handles} t={ckpt.num_threads} "
                                f"etw={ckpt.etw_status} rx={ckpt.events_received} "
                                f"lost={ckpt.etw_events_lost}/{ckpt.etw_buffers_lost} "
                                f"drop={ckpt.app_queue_dropped} q={ckpt.raw_queue_depth} "
                                f"wal={ckpt.wal_size_kb:.0f}KB"
                            )

                    # 2. Controlled short-lived process generation
                    if (
                        soak_cfg.spawn_short_processes
                        and now_mono >= next_spawn_mono
                        and (soak_cfg.duration_seconds - elapsed_s) >= 2.0
                    ):
                        spawn_cycle += 1
                        next_spawn_mono = now_mono + soak_cfg.spawn_interval_seconds
                        spawned_short_procs.extend(
                            _spawn_short_batch(f"cycle_{spawn_cycle}", sys.executable)
                        )

                    # 3. Controlled micro-bursts at configured minutes (e.g. min 20 & 45)
                    if soak_cfg.spawn_short_processes:
                        elapsed_min = int(elapsed_s // 60)
                        for b_min in soak_cfg.burst_minutes:
                            if (
                                b_min > 0
                                and soak_cfg.duration_seconds > (b_min * 60.0)
                                and elapsed_min >= b_min
                                and (soak_cfg.duration_seconds - elapsed_s) >= 5.0
                                and b_min not in bursts_fired
                            ):
                                bursts_fired.add(b_min)
                                for k in range(soak_cfg.burst_size):
                                    spawned_short_procs.append(
                                        _spawn_single_short_proc(
                                            f"burst_m{b_min}_{k+1}",
                                            ["cmd.exe", "/c", "exit", "0"],
                                            f"burst_min_{b_min}",
                                        )
                                    )
                                    time.sleep(soak_cfg.burst_spacing_seconds)

                    time.sleep(0.25)
        except KeyboardInterrupt:
            interrupted_by_user = True
            printer.emit("[Stage 4.5 Soak] KeyboardInterrupt received — stopping MonitorEngine cleanly...")
            engine.request_stop()
        except Exception as exc:
            internal_error = f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}"
            engine.request_stop()
        finally:
            engine_thread.join(timeout=30.0)
            console_dropped_lines = printer.dropped_lines
            printer.close(timeout=2.0)

    elapsed_actual_s = round(time.monotonic() - start_mono, 2)
    finished_dt_local = datetime.now().astimezone()
    finished_utc = format_utc_from_ns(time.time_ns())
    if engine_duration_s <= 0.0:
        engine_duration_s = elapsed_actual_s

    if internal_error:
        termination_reason = TERMINATION_ERROR
    elif interrupted_by_user:
        termination_reason = TERMINATION_INTERRUPTED
    elif engine_duration_s < (soak_cfg.duration_seconds * 0.95):
        termination_reason = TERMINATION_EARLY
    else:
        termination_reason = TERMINATION_COMPLETED

    # Verify clean ETW teardown
    final_etw = engine.etw_monitor.build_stats_record()
    backend = engine.etw_monitor._backend
    consumer_t = getattr(backend, "_consumer_thread", None)
    thread_alive = bool(consumer_t is not None and consumer_t.is_alive())

    probe = Win32EtwProcessBackend(session_name=cfg.engine.etw_session_name)
    exists_after, guid_after, query_rc_after = probe._query_existing_session_guid()
    teardown = {
        "consumer_thread_alive_after_stop": thread_alive,
        "orphan_session_exists_after_stop": exists_after,
        "orphan_session_guid_after_stop": guid_after,
        "query_rc_after_stop": query_rc_after,
        "verified_removed": (not exists_after) and (query_rc_after == ERROR_WMI_INSTANCE_NOT_FOUND),
    }

    # Inspect post-run SQLite integrity, counts, sensors, and short-lived matches
    post_db = MonitorDatabase(db_path, busy_timeout_ms=cfg.storage.sqlite_busy_timeout_ms)
    post_db.open()
    post_counts = post_db.get_table_counts()
    quick_ok, integrity_msg = post_db.check_integrity()
    post_db.close()

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        quick_check = str(conn.execute("PRAGMA quick_check").fetchone()[0])
        fk_violations = len(conn.execute("PRAGMA foreign_key_check").fetchall())
        steady_cpu_row = conn.execute(
            """
            SELECT ROUND(AVG(engine_cpu_percent), 2)
            FROM samples
            WHERE session_id = ?
              AND sample_id > (SELECT MIN(sample_id) + 1 FROM samples WHERE session_id = ?)
            """,
            (session_id, session_id),
        ).fetchone()
        steady_avg_cpu = steady_cpu_row[0] if steady_cpu_row else None
        if steady_avg_cpu is None:
            r_all = conn.execute(
                "SELECT ROUND(AVG(engine_cpu_percent), 2) FROM samples WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            steady_avg_cpu = r_all[0] if r_all else None

        sample_snap_rows = [
            dict(r)
            for r in conn.execute(
                """
                SELECT s.sample_id, s.monotonic_ns,
                       (
                           SELECT COUNT(*) FROM process_snapshots ps
                           WHERE ps.sample_id = s.sample_id
                       ) AS snap_cnt
                FROM samples s
                WHERE s.session_id = ?
                ORDER BY s.sample_id
                """,
                (session_id,),
            ).fetchall()
        ]
        snapshot_coverage = analyze_snapshot_coverage(
            sample_snap_rows,
            process_sample_interval_seconds=cfg.engine.process_sample_interval_seconds,
        )
        samples_with_procs = int(snapshot_coverage["raw_samples_with_snapshots"])
        session_error_logs = int(
            conn.execute(
                """
                SELECT COUNT(*) FROM engine_logs
                WHERE session_id = ? AND level IN ('ERROR', 'CRITICAL')
                """,
                (session_id,),
            ).fetchone()[0]
        )
        avail_by_provider = {
            str(r["source_provider"]): int(r["n"])
            for r in conn.execute(
                """
                SELECT sr.source_provider, COUNT(*) AS n
                FROM sensor_readings sr
                JOIN samples s ON sr.sample_id = s.sample_id
                WHERE s.session_id = ? AND sr.status = 'available'
                GROUP BY sr.source_provider
                """,
                (session_id,),
            ).fetchall()
        }
        nvme_by_sensor = {
            str(r["sensor_name"]): int(r["n"])
            for r in conn.execute(
                """
                SELECT sr.sensor_name, COUNT(*) AS n
                FROM sensor_readings sr
                JOIN samples s ON sr.sample_id = s.sample_id
                WHERE s.session_id = ? AND sr.hardware_type = 'storage' AND sr.status = 'available'
                GROUP BY sr.sensor_name
                """,
                (session_id,),
            ).fetchall()
        }

        # Match spawned short-lived processes 1-to-1 using full instance identity (pid+ppid+name+window)
        valid_pids = sorted({int(p["pid"]) for p in spawned_short_procs if p.get("pid") is not None})
        etw_candidate_rows: list[dict[str, Any]] = []
        if valid_pids:
            ph = ",".join("?" for _ in valid_pids)
            etw_candidate_rows = [
                dict(r)
                for r in conn.execute(
                    f"""
                    SELECT pid, ppid, name, timestamp_ns, process_instance_key, event_type, provenance
                    FROM process_events
                    WHERE session_id = ? AND provenance = 'etw_event'
                      AND pid IN ({ph}) AND process_instance_key IS NOT NULL
                    """,
                    (session_id, *valid_pids),
                ).fetchall()
            ]
        matched_short_procs = correlate_spawned_short_procs(spawned_short_procs, etw_candidate_rows)

        # Consistency reconciliation queries
        ev_counts_by_prov_type = {
            (str(r["provenance"]), str(r["event_type"])): int(r["n"])
            for r in conn.execute(
                """
                SELECT provenance, event_type, COUNT(*) AS n
                FROM process_events
                WHERE session_id = ?
                GROUP BY provenance, event_type
                """,
                (session_id,),
            ).fetchall()
        }
        etw_stats_last_row = conn.execute(
            """
            SELECT events_received, events_processed
            FROM etw_stats
            WHERE session_id = ?
            ORDER BY id DESC
            LIMIT 1
            """,
            (session_id,),
        ).fetchone()
        sqlite_consistency = {
            "db_session_samples": len(sample_snap_rows),
            "db_etw_created_rows": ev_counts_by_prov_type.get(("etw_event", "created"), 0),
            "db_etw_terminated_rows": ev_counts_by_prov_type.get(("etw_event", "terminated"), 0),
            "db_etw_short_lived_rows": ev_counts_by_prov_type.get(("etw_event", "short_lived"), 0),
            "db_derived_process_event_rows": sum(
                n for (prov, _), n in ev_counts_by_prov_type.items() if prov != "etw_event"
            ),
            "db_etw_stats_final_received": (
                int(etw_stats_last_row["events_received"]) if etw_stats_last_row else None
            ),
            "db_etw_stats_final_processed": (
                int(etw_stats_last_row["events_processed"]) if etw_stats_last_row else None
            ),
        }
    finally:
        conn.close()

    post_db_kb = _file_kb(db_path) + _file_kb(wal_path)
    post_close_wal_kb = _file_kb(wal_path)

    sqlite_stats = {
        "quick_check": quick_check,
        "integrity_ok": quick_ok,
        "integrity_msg": integrity_msg,
        "foreign_key_violations": fk_violations,
        "samples_collected": engine.samples_collected,
        "samples_flushed": engine.samples_flushed,
        "steady_avg_cpu_pct": steady_avg_cpu,
        "samples_with_process_snapshots": samples_with_procs,
        "snapshot_coverage": snapshot_coverage,
        "session_error_logs": session_error_logs,
        "available_readings_by_provider": avail_by_provider,
        "nvme_available_by_sensor": nvme_by_sensor,
        "db_growth_kb": max(0.0, post_db_kb - pre_db_kb),
        "post_close_wal_kb": post_close_wal_kb,
    }
    etw_final_dict = {
        "status_during_run": (
            "running"
            if etw_saw_running and not etw_dropped_out_of_running
            else (checkpoints[-1].etw_status if checkpoints else final_etw.session_status)
        ),
        "was_running_continuously": etw_saw_running and not etw_dropped_out_of_running,
        "rundown_received": engine.etw_monitor.correlator.rundown_received,
        "events_received": final_etw.events_received,
        "events_processed": final_etw.events_processed,
        "etw_events_lost": final_etw.etw_events_lost,
        "etw_buffers_lost": final_etw.etw_buffers_lost,
        "app_queue_dropped": final_etw.app_queue_dropped,
        "short_lived_detected": final_etw.short_lived_detected,
        "detail": final_etw.detail,
    }

    consistency_audit = build_consistency_audit(
        checkpoints=checkpoints,
        elapsed_actual_s=elapsed_actual_s,
        engine_samples_collected=engine.samples_collected,
        engine_samples_flushed=engine.samples_flushed,
        etw_final=etw_final_dict,
        sqlite_consistency=sqlite_consistency,
    )

    execution = evaluate_execution_completeness(
        duration_target_s=soak_cfg.duration_seconds,
        engine_duration_s=engine_duration_s,
        harness_elapsed_s=elapsed_actual_s,
        checkpoint_interval_s=soak_cfg.checkpoint_interval_seconds,
        checkpoints=checkpoints,
        termination_reason=termination_reason,
        internal_error=internal_error,
        spawn_cycles_executed=spawn_cycle,
        bursts_fired=sorted(bursts_fired),
        quick_edit_disabled=quick_edit_disabled,
        console_dropped_lines=console_dropped_lines,
    )

    categories = evaluate_soak_categories(
        duration_target_s=soak_cfg.duration_seconds,
        elapsed_actual_s=engine_duration_s,
        checkpoints=checkpoints,
        pre_counts=pre_counts,
        post_counts=post_counts,
        sqlite_stats=sqlite_stats,
        etw_final=etw_final_dict,
        teardown=teardown,
        spawned_short_procs=spawned_short_procs,
        matched_short_procs=matched_short_procs,
    )

    overall_status = aggregate_overall_status(execution, categories)

    report = {
        "stage": "4.5",
        "is_admin": is_admin,
        "session_id": session_id,
        "database_path": str(db_path),
        "progress_jsonl_path": str(progress_path),
        "started_utc": started_utc,
        "started_local": started_dt_local.isoformat(timespec="seconds"),
        "finished_utc": finished_utc,
        "finished_local": finished_dt_local.isoformat(timespec="seconds"),
        "duration_target_seconds": soak_cfg.duration_seconds,
        "engine_duration_seconds": engine_duration_s,
        "duration_actual_seconds": elapsed_actual_s,
        "termination_reason": termination_reason,
        "internal_error": internal_error,
        "retention_protection_in_memory": retention_guard,
        "checkpoints_recorded": len(checkpoints),
        "spawned_short_procs_summary": matched_short_procs,
        "teardown": teardown,
        "consistency_audit": consistency_audit,
        "execution": asdict(execution),
        "categories": {name: asdict(cat) for name, cat in categories.items()},
        "overall_status": overall_status,
    }

    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return report


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Stage 4.5 — 60-minute stability & endurance soak test for MonitorEngine"
    )
    parser.add_argument(
        "--duration", type=float, default=3600.0, help="Duration in seconds (default 3600)"
    )
    parser.add_argument(
        "--checkpoint-interval", type=float, default=60.0, help="Checkpoint interval in seconds"
    )
    parser.add_argument(
        "--spawn-interval", type=float, default=120.0, help="Short-lived batch interval in seconds"
    )
    parser.add_argument(
        "--console-every",
        type=int,
        default=1,
        help="Print live progress every N checkpoints (default 1 = every checkpoint; 0 disables)",
    )
    parser.add_argument("--db", type=Path, default=None, help="Optional alternate SQLite path")
    parser.add_argument("--no-spawn", action="store_true", help="Disable synthetic short-lived procs")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    cfg = SoakConfig(
        duration_seconds=args.duration,
        checkpoint_interval_seconds=args.checkpoint_interval,
        spawn_interval_seconds=args.spawn_interval,
        console_summary_every_n_checkpoints=max(0, args.console_every),
        db_path_override=args.db,
        spawn_short_processes=not args.no_spawn,
    )
    report = run_soak_test(cfg)
    print(
        f"\n[Stage 4.5 Soak] Finished={report['finished_local']} | "
        f"engine={report['engine_duration_seconds']}s/{report['duration_target_seconds']:.0f}s | "
        f"harness={report['duration_actual_seconds']}s | "
        f"ckpts={report['checkpoints_recorded']} | "
        f"termination={report['termination_reason']} | "
        f"execution={report['execution']['status']} | "
        f"overall={report['overall_status']} | "
        f"categories={ {k: v['status'] for k, v in report['categories'].items()} }",
        flush=True,
    )
    return 0 if report["overall_status"] == STATUS_PASS else 1


if __name__ == "__main__":
    raise SystemExit(main())
