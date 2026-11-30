"""Low-overhead Windows process tracker using PID + create_time identity.

Caches static metadata (exe_path, username, ppid) per process lifetime to avoid
repeated Win32 handle queries on every tick, keeping CPU and RAM usage low.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any

import psutil

from engine.database import format_utc_from_ns
from shared.constants import DataProvenance, ProcessEventType
from shared.models import ProcessEvent, ProcessSnapshot

logger = logging.getLogger("wsm.processes")

ProcessKey = tuple[int, int]  # (pid, create_time_ms)


@dataclass(slots=True)
class _TrackedProcess:
    pid: int
    ppid: int | None
    create_time_s: float | None
    create_time_utc: str | None
    name: str
    exe_path: str | None
    username: str | None
    first_seen_ns: int
    last_seen_ns: int
    last_mono_ns: int
    last_cpu_time_s: float | None
    last_cpu_percent: float
    last_read_bytes: int | None
    last_write_bytes: int | None
    last_read_rate: float = 0.0
    last_write_rate: float = 0.0
    last_io_mono_ns: int = 0
    io_denied: bool = False
    last_rss_bytes: int = 0
    baseline_rss_bytes: int = 0
    peak_rss_bytes: int = 0
    sample_count: int = 1
    last_high_usage_ns: int = 0
    last_mem_growth_ns: int = 0


class ProcessTracker:
    """Tracks active processes, per-process resource rates, and lifecycle events."""

    def __init__(
        self,
        top_n: int = 30,
        cpu_threshold_percent: float = 1.0,
        ram_threshold_mb: float = 100.0,
        io_threshold_kb_s: float = 256.0,
        high_cpu_event_percent: float = 50.0,
        enable_network_mapping: bool = True,
    ) -> None:
        self.top_n = top_n
        self.cpu_threshold_percent = cpu_threshold_percent
        self.ram_threshold_bytes = int(ram_threshold_mb * 1024 * 1024)
        self.io_threshold_bytes_s = float(io_threshold_kb_s * 1024.0)
        self.high_cpu_event_percent = high_cpu_event_percent
        self.enable_network_mapping = enable_network_mapping

        self._logical_cpus = max(1, psutil.cpu_count(logical=True) or 1)
        self._tracked: dict[ProcessKey, _TrackedProcess] = {}
        self._initialized = False
        self._net_mapping_warned = False
        self._tick_count = 0
        self._cached_net_by_pid: dict[int, int] = {}
        self._net_refresh_every = 3
        self._io_full_scan_every = 3
        self._etw_active = False

    def set_etw_active(self, active: bool) -> None:
        """Suppress redundant polling CREATED/TERMINATED/SHORT_LIVED events while ETW is active."""
        self._etw_active = bool(active)

    def _collect_net_connections_by_pid(self) -> dict[int, int]:
        if not self.enable_network_mapping:
            return {}
        counts: dict[int, int] = {}
        try:
            for conn in psutil.net_connections(kind="inet"):
                if conn.pid:
                    counts[conn.pid] = counts.get(conn.pid, 0) + 1
        except Exception as exc:
            if not self._net_mapping_warned:
                logger.warning("Network-to-PID mapping unavailable: %s", exc)
                self._net_mapping_warned = True
        return counts

    def collect(
        self,
        timestamp_utc: str,
        timestamp_ns: int,
        monotonic_ns: int,
        gpu_pid_vram: dict[int, int] | None = None,
        gpu_pid_by_adapter: dict[int, dict[str, dict[str, Any]]] | None = None,
    ) -> tuple[list[ProcessSnapshot], list[ProcessEvent]]:
        """Collect filtered process snapshots and lifecycle/behavioral events."""
        self._tick_count += 1
        gpu_pid_vram = gpu_pid_vram or {}
        gpu_pid_by_adapter = gpu_pid_by_adapter or {}
        if self._tick_count == 1 or (self._tick_count % self._net_refresh_every == 0):
            self._cached_net_by_pid = self._collect_net_connections_by_pid()
        net_by_pid = self._cached_net_by_pid
        do_full_io_scan = self._tick_count == 1 or (self._tick_count % self._io_full_scan_every == 0)

        seen_keys: set[ProcessKey] = set()
        all_snapshots: list[ProcessSnapshot] = []
        events: list[ProcessEvent] = []
        newly_created_keys: set[ProcessKey] = set()

        now_epoch_s = timestamp_ns / 1_000_000_000.0

        for proc in psutil.process_iter(
            attrs=["pid", "ppid", "name", "create_time", "memory_info", "cpu_times"]
        ):
            info = proc.info
            pid = int(info.get("pid") or 0)
            if pid == 0:
                # Windows System Idle Process (PID 0) is not a real workload process
                continue

            name = str(info.get("name") or f"pid_{pid}")
            ppid = info.get("ppid")
            status = "running"
            create_time_s = info.get("create_time")
            create_ms = int(create_time_s * 1000) if isinstance(create_time_s, (int, float)) else 0
            key: ProcessKey = (pid, create_ms)
            seen_keys.add(key)

            mem_info = info.get("memory_info")
            rss_bytes = int(mem_info.rss) if mem_info is not None else 0
            vms_bytes = int(mem_info.vms) if mem_info is not None else None

            cpu_times = info.get("cpu_times")
            cpu_time_s = (
                float(cpu_times.user) + float(cpu_times.system)
                if cpu_times is not None
                else None
            )

            tracked = self._tracked.get(key)
            cpu_pct = 0.0
            read_rate = 0.0
            write_rate = 0.0

            if tracked is None:
                exe_path: str | None = None
                username: str | None = None
                read_bytes: int | None = None
                write_bytes: int | None = None
                io_denied = False
                try:
                    exe_path = proc.exe() or None
                except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
                    pass
                try:
                    username = proc.username() or None
                except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
                    pass
                try:
                    io = proc.io_counters()
                    if io is not None:
                        read_bytes = int(io.read_bytes)
                        write_bytes = int(io.write_bytes)
                except psutil.AccessDenied:
                    io_denied = True
                except (psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
                    pass

                create_utc = (
                    format_utc_from_ns(int(create_time_s * 1_000_000_000))
                    if isinstance(create_time_s, (int, float)) and create_time_s > 0
                    else None
                )

                tracked = _TrackedProcess(
                    pid=pid,
                    ppid=int(ppid) if ppid is not None else None,
                    create_time_s=(
                        float(create_time_s) if isinstance(create_time_s, (int, float)) else None
                    ),
                    create_time_utc=create_utc,
                    name=name,
                    exe_path=exe_path,
                    username=username,
                    first_seen_ns=timestamp_ns,
                    last_seen_ns=timestamp_ns,
                    last_mono_ns=monotonic_ns,
                    last_cpu_time_s=cpu_time_s,
                    last_cpu_percent=0.0,
                    last_read_bytes=read_bytes,
                    last_write_bytes=write_bytes,
                    last_io_mono_ns=monotonic_ns if read_bytes is not None else 0,
                    io_denied=io_denied,
                    last_rss_bytes=rss_bytes,
                    baseline_rss_bytes=rss_bytes,
                    peak_rss_bytes=rss_bytes,
                )
                self._tracked[key] = tracked

                if self._initialized:
                    newly_created_keys.add(key)
                    if not self._etw_active:
                        events.append(
                            ProcessEvent(
                                timestamp_utc=timestamp_utc,
                                timestamp_ns=timestamp_ns,
                                pid=pid,
                                ppid=tracked.ppid,
                                name=name,
                                exe_path=exe_path,
                                username=username,
                                event_type=ProcessEventType.CREATED,
                                ram_rss_bytes=rss_bytes,
                                detail="Observed via process polling",
                                provenance=DataProvenance.MEASURED,
                            )
                        )
            else:
                dt_sec = (monotonic_ns - tracked.last_mono_ns) / 1_000_000_000.0
                if dt_sec > 0.0 and cpu_time_s is not None and tracked.last_cpu_time_s is not None:
                    d_cpu = max(0.0, cpu_time_s - tracked.last_cpu_time_s)
                    cpu_pct = round(
                        min(100.0, (d_cpu / (dt_sec * self._logical_cpus)) * 100.0),
                        2,
                    )

                # Query per-process disk I/O only if not AccessDenied AND (active or full scan tick)
                should_query_io = not tracked.io_denied and (
                    do_full_io_scan
                    or cpu_pct >= 0.5
                    or tracked.last_read_rate > 0.0
                    or tracked.last_write_rate > 0.0
                )
                if should_query_io:
                    try:
                        io = proc.io_counters()
                        if io is not None:
                            rb = int(io.read_bytes)
                            wb = int(io.write_bytes)
                            if (
                                tracked.last_read_bytes is not None
                                and tracked.last_write_bytes is not None
                                and tracked.last_io_mono_ns > 0
                            ):
                                io_dt = (monotonic_ns - tracked.last_io_mono_ns) / 1_000_000_000.0
                                if io_dt > 0.0:
                                    read_rate = round(max(0, rb - tracked.last_read_bytes) / io_dt, 2)
                                    write_rate = round(
                                        max(0, wb - tracked.last_write_bytes) / io_dt, 2
                                    )
                            tracked.last_read_bytes = rb
                            tracked.last_write_bytes = wb
                            tracked.last_io_mono_ns = monotonic_ns
                            tracked.last_read_rate = read_rate
                            tracked.last_write_rate = write_rate
                    except psutil.AccessDenied:
                        tracked.io_denied = True
                    except (psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
                        pass
                else:
                    read_rate = tracked.last_read_rate
                    write_rate = tracked.last_write_rate

                prev_cpu_pct = tracked.last_cpu_percent
                tracked.last_seen_ns = timestamp_ns
                tracked.last_mono_ns = monotonic_ns
                tracked.last_cpu_time_s = cpu_time_s
                tracked.last_cpu_percent = cpu_pct
                tracked.last_rss_bytes = rss_bytes
                tracked.peak_rss_bytes = max(tracked.peak_rss_bytes, rss_bytes)
                tracked.sample_count += 1

                # High sustained CPU event (30 s cooldown per process)
                cooldown_ns = 30_000_000_000
                if (
                    cpu_pct >= self.high_cpu_event_percent
                    and (timestamp_ns - tracked.last_high_usage_ns) >= cooldown_ns
                ):
                    tracked.last_high_usage_ns = timestamp_ns
                    events.append(
                        ProcessEvent(
                            timestamp_utc=timestamp_utc,
                            timestamp_ns=timestamp_ns,
                            pid=pid,
                            ppid=tracked.ppid,
                            name=tracked.name,
                            exe_path=tracked.exe_path,
                            username=tracked.username,
                            event_type=ProcessEventType.HIGH_USAGE,
                            cpu_percent=cpu_pct,
                            ram_rss_bytes=rss_bytes,
                            disk_io_bytes_s=read_rate + write_rate,
                            detail=f"CPU {cpu_pct:.1f}% >= {self.high_cpu_event_percent:.1f}%",
                            provenance=DataProvenance.MEASURED,
                        )
                    )
                elif (cpu_pct - prev_cpu_pct) >= 25.0 and cpu_pct >= 30.0:
                    events.append(
                        ProcessEvent(
                            timestamp_utc=timestamp_utc,
                            timestamp_ns=timestamp_ns,
                            pid=pid,
                            ppid=tracked.ppid,
                            name=tracked.name,
                            exe_path=tracked.exe_path,
                            username=tracked.username,
                            event_type=ProcessEventType.USAGE_SPIKE,
                            cpu_percent=cpu_pct,
                            ram_rss_bytes=rss_bytes,
                            disk_io_bytes_s=read_rate + write_rate,
                            detail=f"CPU jumped from {prev_cpu_pct:.1f}% to {cpu_pct:.1f}%",
                            provenance=DataProvenance.MEASURED,
                        )
                    )

                # Progressive memory growth detection (+100 MB and +50% over baseline, 5 min cooldown)
                mem_cooldown_ns = 300_000_000_000
                mem_delta = rss_bytes - tracked.baseline_rss_bytes
                if (
                    tracked.sample_count >= 10
                    and tracked.baseline_rss_bytes > 0
                    and mem_delta >= 100 * 1024 * 1024
                    and rss_bytes >= int(tracked.baseline_rss_bytes * 1.5)
                    and (timestamp_ns - tracked.last_mem_growth_ns) >= mem_cooldown_ns
                ):
                    tracked.last_mem_growth_ns = timestamp_ns
                    events.append(
                        ProcessEvent(
                            timestamp_utc=timestamp_utc,
                            timestamp_ns=timestamp_ns,
                            pid=pid,
                            ppid=tracked.ppid,
                            name=tracked.name,
                            exe_path=tracked.exe_path,
                            username=tracked.username,
                            event_type=ProcessEventType.MEMORY_GROWTH,
                            cpu_percent=cpu_pct,
                            ram_rss_bytes=rss_bytes,
                            detail=(
                                f"RSS grew +{mem_delta / (1024 * 1024):.1f} MB "
                                f"from baseline {tracked.baseline_rss_bytes / (1024 * 1024):.1f} MB"
                            ),
                            provenance=DataProvenance.DERIVED,
                        )
                    )

            uptime_s = (
                max(0.0, round(now_epoch_s - tracked.create_time_s, 2))
                if tracked.create_time_s is not None and tracked.create_time_s > 0
                else None
            )
            adapter_map = gpu_pid_by_adapter.get(pid)
            gpu_usage_json: str | None = None
            gpu_util: float | None = None
            gpu_vram = gpu_pid_vram.get(pid)
            if adapter_map:
                gpu_usage_json = json.dumps(adapter_map, separators=(",", ":"), sort_keys=True)
                # Never sum utilization or VRAM across distinct GPU adapters:
                # keep exact value for 1 adapter, or peak single-adapter value if >1.
                per_ad_utils = [
                    float(entry["peak_util_percent"])
                    for entry in adapter_map.values()
                    if entry.get("peak_util_percent") is not None
                ]
                if per_ad_utils:
                    gpu_util = max(per_ad_utils)
                per_ad_vram = [
                    int(entry["dedicated_vram_bytes"])
                    for entry in adapter_map.values()
                    if entry.get("dedicated_vram_bytes") is not None
                ]
                if per_ad_vram:
                    gpu_vram = max(per_ad_vram)

            all_snapshots.append(
                ProcessSnapshot(
                    pid=pid,
                    ppid=tracked.ppid,
                    create_time_utc=tracked.create_time_utc,
                    name=tracked.name,
                    exe_path=tracked.exe_path,
                    username=tracked.username,
                    status=status,
                    cpu_percent=cpu_pct,
                    ram_rss_bytes=rss_bytes,
                    ram_vms_bytes=vms_bytes,
                    disk_read_bytes_s=read_rate,
                    disk_write_bytes_s=write_rate,
                    gpu_vram_bytes=gpu_vram,
                    gpu_util_percent=gpu_util,
                    net_connections=net_by_pid.get(pid, 0),
                    uptime_seconds=uptime_s,
                    is_active=True,
                    provenance=DataProvenance.MEASURED,
                    gpu_usage_by_adapter_json=gpu_usage_json,
                )
            )

        # Detect terminated processes (polling fallback only when ETW is not active)
        if self._initialized:
            gone_keys = [k for k in self._tracked if k not in seen_keys]
            for key in gone_keys:
                gone = self._tracked.pop(key)
                if self._etw_active:
                    continue
                duration_ms: float | None = None
                if gone.create_time_s is not None and gone.create_time_s > 0:
                    duration_ms = max(0.0, round((now_epoch_s - gone.create_time_s) * 1000.0, 1))
                elif gone.first_seen_ns > 0:
                    duration_ms = max(0.0, round((timestamp_ns - gone.first_seen_ns) / 1_000_000.0, 1))

                events.append(
                    ProcessEvent(
                        timestamp_utc=timestamp_utc,
                        timestamp_ns=timestamp_ns,
                        pid=gone.pid,
                        ppid=gone.ppid,
                        name=gone.name,
                        exe_path=gone.exe_path,
                        username=gone.username,
                        event_type=ProcessEventType.TERMINATED,
                        duration_ms=duration_ms,
                        cpu_percent=gone.last_cpu_percent,
                        ram_rss_bytes=gone.peak_rss_bytes,
                        detail="Process exited between polls",
                        provenance=DataProvenance.MEASURED,
                    )
                )

                if duration_ms is not None and duration_ms <= 5000.0:
                    events.append(
                        ProcessEvent(
                            timestamp_utc=timestamp_utc,
                            timestamp_ns=timestamp_ns,
                            pid=gone.pid,
                            ppid=gone.ppid,
                            name=gone.name,
                            exe_path=gone.exe_path,
                            username=gone.username,
                            event_type=ProcessEventType.SHORT_LIVED,
                            duration_ms=duration_ms,
                            cpu_percent=gone.last_cpu_percent,
                            ram_rss_bytes=gone.peak_rss_bytes,
                            detail="Short-lived process observed via polling (<= 5 s)",
                            provenance=DataProvenance.MEASURED,
                        )
                    )
        else:
            self._initialized = True

        # Select relevant snapshots + top N to keep SQLite compact
        filtered = self._select_snapshots_for_storage(all_snapshots, newly_created_keys)
        return filtered, events

    def _select_snapshots_for_storage(
        self,
        snapshots: list[ProcessSnapshot],
        newly_created_keys: set[ProcessKey],
    ) -> list[ProcessSnapshot]:
        if len(snapshots) <= self.top_n:
            return snapshots

        newly_created_pids = {pid for pid, _ in newly_created_keys}

        # Rank by composite activity score (CPU dominates, then Disk I/O, GPU, RAM)
        ranked = sorted(
            snapshots,
            key=lambda p: (
                p.cpu_percent * 10.0
                + ((p.disk_read_bytes_s + p.disk_write_bytes_s) / (1024.0 * 1024.0)) * 5.0
                + (
                    10.0
                    if (
                        (p.gpu_vram_bytes or 0) > 0
                        or (p.gpu_util_percent or 0.0) > 0.0
                        or p.gpu_usage_by_adapter_json is not None
                    )
                    else 0.0
                )
                + (p.ram_rss_bytes / (1024.0 * 1024.0 * 100.0))
            ),
            reverse=True,
        )

        selected: list[ProcessSnapshot] = []
        selected_pids: set[int] = set()

        for snap in ranked[: self.top_n]:
            selected.append(snap)
            selected_pids.add(snap.pid)

        for snap in ranked[self.top_n :]:
            if snap.pid in selected_pids:
                continue
            io_total = snap.disk_read_bytes_s + snap.disk_write_bytes_s
            if (
                snap.cpu_percent >= self.cpu_threshold_percent
                or snap.ram_rss_bytes >= self.ram_threshold_bytes
                or io_total >= self.io_threshold_bytes_s
                or (snap.gpu_vram_bytes or 0) > 0
                or (snap.gpu_util_percent or 0.0) > 0.0
                or snap.gpu_usage_by_adapter_json is not None
                or snap.pid in newly_created_pids
            ):
                selected.append(snap)
                selected_pids.add(snap.pid)

        return selected
