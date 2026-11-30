"""Unit tests for Stage 2D-3: read-only query layer (v3/v4), IPC data provider, charts, and UI.

Uses exclusively temporary SQLite databases in tmp_path and mocked IPC snapshots.
Zero real NVML calls, zero real DB writes, and zero Windows service interactions.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
import tkinter as tk
from pathlib import Path
from typing import Any

from dashboard.app import SystemMonitorDashboardApp
from dashboard.charts import ChartSeries, compute_series_segments, compute_y_bounds
from dashboard.data_provider import DashboardDataProvider
from dashboard.formatting import (
    format_bytes,
    format_gpu_power,
    format_percent,
    format_pnp_power,
    format_temperature,
)
from dashboard.queries import TelemetryQueryService
from engine.database import SCHEMA_SQL, MonitorDatabase, format_utc_from_ns
from shared.constants import PowerMetricStatus, SensorStatus, SessionPhase
from shared.models import (
    CpuSample,
    DiskSample,
    GpuSample,
    ProcessSnapshot,
    RamSample,
    SensorReading,
    SessionRecord,
    TelemetryBatchItem,
)

INTEL_LUID = "luid_0x00000000_0x00010a4c"
NVIDIA_LUID = "luid_0x00000000_0x00011c84"


def _build_igpu_only_v4_db(db_path: Path, now_ns: int) -> None:
    db = MonitorDatabase(db_path)
    db.open()
    try:
        ts_utc = format_utc_from_ns(now_ns)
        db.register_session(
            SessionRecord(
                session_id="sess-igpu",
                hostname="ULTRABOOK-IGPU",
                os_version="Windows 11",
                cpu_model="Intel Core i5-1335U",
                ram_total_bytes=16 * 1024**3,
                windows_boot_utc=ts_utc,
                engine_start_utc=ts_utc,
                engine_start_ns=now_ns,
            )
        )
        item = TelemetryBatchItem(
            session_id="sess-igpu",
            timestamp_utc=ts_utc,
            timestamp_ns=now_ns,
            monotonic_ns=1000,
            session_phase=SessionPhase.NORMAL,
            engine_rss_mb=28.0,
            engine_cpu_percent=0.2,
            cpu=CpuSample(
                total_percent=14.0,
                per_core_percent=[14.0],
                freq_current_mhz=2100.0,
                freq_max_mhz=4600.0,
                temp_c=52.0,
                temp_status=SensorStatus.AVAILABLE,
            ),
            ram=RamSample(
                total_bytes=16 * 1024**3,
                available_bytes=8 * 1024**3,
                used_bytes=8 * 1024**3,
                percent=50.0,
            ),
            gpus=[
                GpuSample(
                    gpu_index=0,
                    name="Intel(R) Iris(R) Xe Graphics",
                    driver_version="32.0.101.6737",
                    status=SensorStatus.AVAILABLE,
                    util_gpu_percent=8.5,
                    vram_total_bytes=128 * 1024**2,
                    vram_used_bytes=64 * 1024**2,
                    temp_c=None,
                    power_w=None,
                    adapter_luid=INTEL_LUID,
                    vendor_id=0x8086,
                    device_id=0xA7A0,
                    gpu_role="igpu",
                    runtime_state="ACTIVE",
                    pnp_power_state="D0",
                    pnp_power_semantics="pnp_most_recent_reported",
                    shared_mem_used_bytes=350 * 1024**2,
                    shared_mem_total_bytes=8 * 1024**3,
                    engines_json='{"3D":8.5}',
                    raw_power_mw=None,
                    power_status=PowerMetricStatus.NOT_SUPPORTED,
                    nvml_authorized=False,
                    pstate=None,
                )
            ],
            disks=[
                DiskSample(
                    device="PhysicalDrive0",
                    read_bytes_s=512_000.0,
                    write_bytes_s=128_000.0,
                    read_count_s=10.0,
                    write_count_s=5.0,
                    busy_percent=2.5,
                )
            ],
            sensors=[
                SensorReading(
                    hardware_name="CPU",
                    hardware_type="cpu",
                    sensor_name="CPU Package",
                    sensor_type="temperature",
                    value=52.0,
                    unit="C",
                    status=SensorStatus.AVAILABLE,
                    source_provider="asus_atkacpi",
                ),
                SensorReading(
                    hardware_name="NVMe",
                    hardware_type="storage",
                    sensor_name="Storage Temperature (PhysicalDrive0)",
                    sensor_type="temperature",
                    value=39.0,
                    unit="C",
                    status=SensorStatus.AVAILABLE,
                    source_provider="windows_storage",
                ),
            ],
            processes=[
                ProcessSnapshot(
                    pid=3030,
                    ppid=1000,
                    create_time_utc=ts_utc,
                    name="browser.exe",
                    exe_path=r"C:\Program Files\Browser\browser.exe",
                    username="HOST\\secret_user",
                    status="running",
                    cpu_percent=7.5,
                    ram_rss_bytes=512 * 1024**2,
                    gpu_vram_bytes=64 * 1024**2,
                    gpu_util_percent=8.5,
                    gpu_usage_by_adapter_json=json.dumps(
                        {
                            INTEL_LUID: {
                                "gpu_role": "igpu",
                                "peak_util_percent": 8.5,
                                "dedicated_vram_bytes": 64 * 1024**2,
                            }
                        }
                    ),
                )
            ],
        )
        db.write_batch([item])
    finally:
        db.close()


def _build_hybrid_v4_db(db_path: Path, now_ns: int) -> None:
    """Populate a v4 DB with 4 time-spaced samples covering D3/SKIPPED, ACTIVE, ANOMALY, and ERROR."""
    db = MonitorDatabase(db_path)
    db.open()
    try:
        # Timestamps: -2h, -20m, -2m, now
        offsets_s = (-7200, -1200, -120, 0)
        t_start = now_ns + offsets_s[0] * 1_000_000_000
        db.register_session(
            SessionRecord(
                session_id="sess-hybrid",
                hostname="ASUS-TUF-F15",
                os_version="Windows 11",
                cpu_model="Intel Core i7-13620H",
                ram_total_bytes=8 * 1024**3,
                windows_boot_utc=format_utc_from_ns(t_start),
                engine_start_utc=format_utc_from_ns(t_start),
                engine_start_ns=t_start,
            )
        )

        # Configure the 4 NVIDIA dGPU states over time:
        # 0: D3/SUSPENDED (SKIPPED, None power/temp)
        # 1: ACTIVE under load (42.5 W, 64 C, pstate=0)
        # 2: ANOMALY (590006 mW -> power_w=None, power_status=anomaly)
        # 3: ACTIVE with legitimate 0.0 W or ERROR on power
        nv_configs: list[dict[str, Any]] = [
            {
                "runtime_state": "SUSPENDED",
                "pnp": "D3",
                "util": 0.0,
                "vram_used": 0,
                "temp": None,
                "power_w": None,
                "raw_mw": None,
                "power_status": PowerMetricStatus.SKIPPED,
                "anomaly": None,
                "nvml_auth": False,
                "pstate": None,
            },
            {
                "runtime_state": "ACTIVE",
                "pnp": "D0",
                "util": 65.0,
                "vram_used": 2 * 1024**3,
                "temp": 64.0,
                "power_w": 42.5,
                "raw_mw": 42500,
                "power_status": PowerMetricStatus.AVAILABLE,
                "anomaly": None,
                "nvml_auth": True,
                "pstate": 0,
            },
            {
                "runtime_state": "ACTIVE",
                "pnp": "D0",
                "util": 40.0,
                "vram_used": 1024**3,
                "temp": 55.0,
                "power_w": None,
                "raw_mw": 590006,
                "power_status": PowerMetricStatus.ANOMALY,
                "anomaly": "known_nvidia_optimus_590006mw_anomaly",
                "nvml_auth": True,
                "pstate": 8,
            },
            {
                "runtime_state": "ERROR",
                "pnp": "D0",
                "util": None,
                "vram_used": 512 * 1024**2,
                "temp": None,
                "power_w": None,
                "raw_mw": None,
                "power_status": PowerMetricStatus.ERROR,
                "anomaly": None,
                "nvml_auth": True,
                "pstate": None,
            },
        ]

        items: list[TelemetryBatchItem] = []
        for idx, (off_s, nv) in enumerate(zip(offsets_s, nv_configs, strict=True)):
            ts_ns = now_ns + off_s * 1_000_000_000
            ts_utc = format_utc_from_ns(ts_ns)
            items.append(
                TelemetryBatchItem(
                    session_id="sess-hybrid",
                    timestamp_utc=ts_utc,
                    timestamp_ns=ts_ns,
                    monotonic_ns=(idx + 1) * 1000,
                    session_phase=SessionPhase.NORMAL,
                    engine_rss_mb=31.0,
                    engine_cpu_percent=0.3,
                    cpu=CpuSample(
                        total_percent=10.0 + idx * 10.0,
                        per_core_percent=[10.0 + idx * 10.0],
                        freq_current_mhz=2400.0,
                        freq_max_mhz=4900.0,
                        temp_c=50.0 + idx * 4.0,
                        temp_status=SensorStatus.AVAILABLE,
                    ),
                    ram=RamSample(
                        total_bytes=8 * 1024**3,
                        available_bytes=3 * 1024**3,
                        used_bytes=5 * 1024**3,
                        percent=62.5,
                    ),
                    gpus=[
                        GpuSample(
                            gpu_index=0,
                            name="Intel(R) UHD Graphics",
                            driver_version="32.0.101.6737",
                            status=SensorStatus.AVAILABLE,
                            util_gpu_percent=5.0 + idx * 2.0,
                            vram_total_bytes=128 * 1024**2,
                            vram_used_bytes=64 * 1024**2,
                            temp_c=None,
                            power_w=None,
                            adapter_luid=INTEL_LUID,
                            vendor_id=0x8086,
                            device_id=0xA7A0,
                            gpu_role="igpu",
                            runtime_state="ACTIVE",
                            pnp_power_state="D0",
                            pnp_power_semantics="pnp_most_recent_reported",
                            shared_mem_used_bytes=300 * 1024**2,
                            shared_mem_total_bytes=4 * 1024**3,
                            engines_json=json.dumps({"3D": 5.0 + idx * 2.0}),
                            raw_power_mw=None,
                            power_status=PowerMetricStatus.NOT_SUPPORTED,
                            nvml_authorized=False,
                            pstate=None,
                        ),
                        GpuSample(
                            gpu_index=1,
                            name="NVIDIA GeForce RTX 4050 Laptop GPU",
                            driver_version="621.40",
                            status=(
                                SensorStatus.READ_ERROR
                                if nv["runtime_state"] == "ERROR"
                                else SensorStatus.AVAILABLE
                            ),
                            util_gpu_percent=nv["util"],
                            vram_total_bytes=6 * 1024**3,
                            vram_used_bytes=nv["vram_used"],
                            temp_c=nv["temp"],
                            power_w=nv["power_w"],
                            adapter_luid=NVIDIA_LUID,
                            vendor_id=0x10DE,
                            device_id=0x28A1,
                            gpu_role="dgpu",
                            runtime_state=nv["runtime_state"],
                            pnp_power_state=nv["pnp"],
                            pnp_power_semantics="pnp_most_recent_reported",
                            shared_mem_used_bytes=16 * 1024**2,
                            shared_mem_total_bytes=4 * 1024**3,
                            engines_json=(
                                json.dumps({"3D": nv["util"]}) if nv["util"] is not None else None
                            ),
                            raw_power_mw=nv["raw_mw"],
                            power_status=nv["power_status"],
                            power_anomaly_reason=nv["anomaly"],
                            nvml_authorized=nv["nvml_auth"],
                            pstate=nv["pstate"],
                        ),
                    ],
                    disks=[
                        DiskSample(
                            device="PhysicalDrive0",
                            read_bytes_s=2 * 1024**2,
                            write_bytes_s=1 * 1024**2,
                            read_count_s=40.0,
                            write_count_s=20.0,
                            busy_percent=8.0,
                        )
                    ],
                    sensors=[
                        SensorReading(
                            hardware_name="CPU",
                            hardware_type="cpu",
                            sensor_name="CPU Package",
                            sensor_type="temperature",
                            value=50.0 + idx * 4.0,
                            unit="C",
                            status=SensorStatus.AVAILABLE,
                            source_provider="asus_atkacpi",
                        ),
                        SensorReading(
                            hardware_name="NVIDIA GeForce RTX 4050 Laptop GPU",
                            hardware_type="gpu_nvidia",
                            sensor_name="GPU Core Temperature",
                            sensor_type="temperature",
                            value=nv["temp"],
                            unit="C",
                            status=(
                                SensorStatus.AVAILABLE
                                if nv["temp"] is not None
                                else SensorStatus.UNAVAILABLE
                            ),
                            source_provider="nvml",
                        ),
                    ],
                    processes=[
                        ProcessSnapshot(
                            pid=9001,
                            ppid=1000,
                            create_time_utc=ts_utc,
                            name="blender.exe",
                            exe_path=r"C:\Private\Blender\blender.exe",
                            username="TUF\\private_user",
                            status="running",
                            cpu_percent=35.0,
                            ram_rss_bytes=1200 * 1024**2,
                            disk_read_bytes_s=500_000.0,
                            disk_write_bytes_s=250_000.0,
                            gpu_vram_bytes=512 * 1024**2,
                            gpu_util_percent=65.0,
                            gpu_usage_by_adapter_json=json.dumps(
                                {
                                    INTEL_LUID: {
                                        "gpu_role": "igpu",
                                        "peak_util_percent": 11.0,
                                        "dedicated_vram_bytes": 64 * 1024**2,
                                    },
                                    NVIDIA_LUID: {
                                        "gpu_role": "dgpu",
                                        "peak_util_percent": 65.0,
                                        "dedicated_vram_bytes": 512 * 1024**2,
                                    },
                                }
                            ),
                        ),
                        ProcessSnapshot(
                            pid=9002,
                            ppid=1000,
                            create_time_utc=ts_utc,
                            name="code.exe",
                            exe_path=r"C:\Private\VSCode\code.exe",
                            username="TUF\\private_user",
                            status="running",
                            cpu_percent=12.0,
                            ram_rss_bytes=600 * 1024**2,
                            gpu_vram_bytes=32 * 1024**2,
                            gpu_util_percent=4.0,
                            gpu_usage_by_adapter_json=json.dumps(
                                {
                                    INTEL_LUID: {
                                        "gpu_role": "igpu",
                                        "peak_util_percent": 4.0,
                                        "dedicated_vram_bytes": 32 * 1024**2,
                                    }
                                }
                            ),
                        ),
                    ],
                )
            )
        db.write_batch(items)
    finally:
        db.close()


def _build_legacy_v3_db(db_path: Path, now_ns: int) -> None:
    """Create a genuine schema v3 database (no v4 columns) to test backward-compatible read-only queries."""
    ts_utc = format_utc_from_ns(now_ns)
    raw = sqlite3.connect(str(db_path))
    try:
        raw.execute("PRAGMA journal_mode=WAL;")
        raw.executescript(SCHEMA_SQL)
        raw.execute("INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('schema_version', '1')")
        raw.commit()
        MonitorDatabase._apply_v1_to_v2(raw, "")
        MonitorDatabase._apply_v2_to_v3(raw, "")
        raw.execute(
            """
            INSERT INTO sessions (
                session_id, hostname, os_version, cpu_model, ram_total_bytes,
                windows_boot_utc, engine_start_utc, engine_start_ns,
                engine_end_utc, boot_provenance, notes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "sess-v3",
                "LEGACY-V3-HOST",
                "Windows 11",
                "i7-13620H",
                8 * 1024**3,
                ts_utc,
                ts_utc,
                now_ns,
                ts_utc,
                "measured",
                "",
            ),
        )
        raw.execute(
            """
            INSERT INTO samples (
                sample_id, session_id, timestamp_utc, timestamp_ns, monotonic_ns,
                session_phase, engine_rss_mb, engine_cpu_percent
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (1, "sess-v3", ts_utc, now_ns, 500, "normal", 29.0, 0.2),
        )
        raw.execute(
            """
            INSERT INTO cpu_metrics (
                sample_id, timestamp_ns, total_percent, per_core_json,
                freq_current_mhz, freq_max_mhz, temp_c, temp_status,
                power_w, power_status, provenance
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (1, now_ns, 19.5, "[19.5]", 2500.0, 4900.0, None, "unavailable", None, "unavailable", "measured"),
        )
        raw.execute(
            """
            INSERT INTO ram_metrics (
                sample_id, timestamp_ns, total_bytes, available_bytes, used_bytes,
                percent, swap_total_bytes, swap_used_bytes, swap_percent, provenance
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (1, now_ns, 8 * 1024**3, 2 * 1024**3, 6 * 1024**3, 75.0, None, None, None, "measured"),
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
                now_ns,
                0,
                "NVIDIA GeForce RTX 4050 Laptop GPU",
                "621.40",
                "available",
                None,
                None,
                6 * 1024**3,
                100 * 1024**2,
                44.0,
                16.2,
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
                now_ns,
                7777,
                1000,
                ts_utc,
                "legacy_app.exe",
                r"C:\Legacy\legacy_app.exe",
                "USER",
                "running",
                8.0,
                200 * 1024**2,
                300 * 1024**2,
                0.0,
                0.0,
                100 * 1024**2,
                None,
                0,
                60.0,
                1,
                "measured",
            ),
        )
        raw.commit()
    finally:
        raw.close()


def test_formatting_never_fabricates_zeros_and_handles_all_power_states() -> None:
    assert format_percent(None) == "—"
    assert format_percent(0.0) == "0.0%"
    assert format_bytes(None) == "—"
    assert format_bytes(0) == "0 B"
    assert format_temperature(None, SensorStatus.NOT_SUPPORTED) == "Não suportado"
    assert format_temperature(None, SensorStatus.UNAVAILABLE) == "Indisponível"
    assert format_temperature(None, SensorStatus.READ_ERROR) == "Erro de leitura"
    assert format_temperature(0.0, SensorStatus.AVAILABLE) == "0.0 °C"

    assert format_gpu_power(0.0, PowerMetricStatus.AVAILABLE) == "0.0 W"
    assert format_gpu_power(42.5, PowerMetricStatus.AVAILABLE) == "42.5 W"
    assert format_gpu_power(None, PowerMetricStatus.SKIPPED) == "Ignorada (D3/ociosa)"
    assert format_gpu_power(None, PowerMetricStatus.NOT_SUPPORTED) == "Não suportada"
    assert format_gpu_power(None, PowerMetricStatus.UNAVAILABLE) == "Indisponível"
    assert format_gpu_power(None, PowerMetricStatus.ERROR) == "Erro de leitura"
    assert format_gpu_power(None, PowerMetricStatus.ANOMALY) == "Anomalia (descartada)"
    assert format_gpu_power(16.2, None, is_legacy_v3=True) == "16.2 W (v3)"
    assert format_pnp_power("D3", "pnp_most_recent_reported") == "D3 (último estado PnP)"


def test_query_layer_igpu_only_and_hybrid_v4_with_period_filters_and_per_adapter_processes(
    tmp_path: Path,
) -> None:
    now_ns = time.time_ns()

    # 1. iGPU-only host
    igpu_db = tmp_path / "igpu_only.db"
    _build_igpu_only_v4_db(igpu_db, now_ns)
    q_igpu = TelemetryQueryService(igpu_db)
    st_igpu = q_igpu.get_database_status()
    assert st_igpu.available is True
    assert st_igpu.schema_version == 4
    assert st_igpu.hostname == "ULTRABOOK-IGPU"

    adapters_igpu = q_igpu.get_latest_gpu_adapters()
    assert len(adapters_igpu) == 1
    assert adapters_igpu[0].adapter_luid == INTEL_LUID
    assert adapters_igpu[0].gpu_role == "igpu"
    assert adapters_igpu[0].power_status == "not_supported"
    assert adapters_igpu[0].power_w is None
    assert adapters_igpu[0].temp_c is None

    # 2. Hybrid iGPU + NVIDIA dGPU host across D3/SKIPPED, ACTIVE, ANOMALY, ERROR
    hybrid_db = tmp_path / "hybrid_v4.db"
    _build_hybrid_v4_db(hybrid_db, now_ns)
    q_hyb = TelemetryQueryService(hybrid_db)

    # Period filters: 5m returns last 2 points (-120s, 0s); 1h returns last 3; all returns all 4
    hist_5m = q_hyb.get_cpu_ram_history(period_seconds=300, anchor_to_latest=True)
    hist_1h = q_hyb.get_cpu_ram_history(period_seconds=3600, anchor_to_latest=True)
    hist_all = q_hyb.get_cpu_ram_history(period_seconds=None)
    assert len(hist_5m) == 2
    assert len(hist_1h) == 3
    assert len(hist_all) == 4

    # GPU history strictly separated by adapter_luid
    gpu_hist = q_hyb.get_gpu_history_by_adapter(period_seconds=None)
    assert set(gpu_hist.keys()) == {INTEL_LUID, NVIDIA_LUID}
    assert len(gpu_hist[INTEL_LUID]) == 4
    assert len(gpu_hist[NVIDIA_LUID]) == 4

    nv_pts = gpu_hist[NVIDIA_LUID]
    assert nv_pts[0].runtime_state == "SUSPENDED" and nv_pts[0].power_status == "skipped"
    assert nv_pts[0].power_w is None and nv_pts[0].util_gpu_percent == 0.0
    assert nv_pts[1].runtime_state == "ACTIVE" and nv_pts[1].power_w == 42.5 and nv_pts[1].pstate == 0
    assert nv_pts[2].power_status == "anomaly"
    assert nv_pts[2].raw_power_mw == 590006 and nv_pts[2].power_w is None
    assert nv_pts[3].runtime_state == "ERROR"
    assert nv_pts[3].power_status == "error" and nv_pts[3].util_gpu_percent is None

    # Temperatures preserve None gaps without converting to 0
    temps = q_hyb.get_temperature_history(period_seconds=None)
    assert "CPU Package" in temps
    assert "GPU Core Temperature" in temps
    assert [p.value_c for p in temps["GPU Core Temperature"]] == [None, 64.0, 55.0, None]

    # Top processes: separated per adapter, NEVER summed, NO PID or exe_path attributes
    procs = q_hyb.get_top_processes(limit=10, sort_by="gpu")
    assert len(procs) == 2
    blender = procs[0]
    assert blender.name == "blender.exe"
    assert not hasattr(blender, "pid")
    assert not hasattr(blender, "exe_path")
    assert not hasattr(blender, "username")
    assert blender.gpu_util_percent == 65.0  # Never summed (65 != 76)
    assert blender.gpu_vram_bytes == 512 * 1024**2  # Never summed (512 != 576)
    assert set(blender.gpu_by_adapter.keys()) == {INTEL_LUID, NVIDIA_LUID}
    assert blender.gpu_by_adapter[INTEL_LUID].peak_util_percent == 11.0
    assert blender.gpu_by_adapter[NVIDIA_LUID].peak_util_percent == 65.0

    # Filter processes by specific adapter_luid
    nv_only_procs = q_hyb.get_top_processes(limit=10, sort_by="gpu", adapter_luid=NVIDIA_LUID)
    assert [p.name for p in nv_only_procs] == ["blender.exe"]
    assert list(nv_only_procs[0].gpu_by_adapter.keys()) == [NVIDIA_LUID]


def test_query_layer_reads_historical_v3_db_strictly_read_only_without_migration(
    tmp_path: Path,
) -> None:
    now_ns = time.time_ns()
    v3_db = tmp_path / "historical_v3.db"
    _build_legacy_v3_db(v3_db, now_ns)
    pre_sha = hashlib.sha256(v3_db.read_bytes()).hexdigest()

    q = TelemetryQueryService(v3_db)
    status = q.get_database_status()
    assert status.available is True
    assert status.schema_version == 3
    assert status.hostname == "LEGACY-V3-HOST"

    gpus = q.get_latest_gpu_adapters()
    assert len(gpus) == 1
    assert gpus[0].adapter_luid is None
    assert gpus[0].adapter_key == "legacy_gpu_0"
    assert gpus[0].is_legacy_v3 is True
    assert gpus[0].power_w == 16.2
    assert gpus[0].util_gpu_percent is None

    hist = q.get_gpu_history_by_adapter(period_seconds=None)
    assert list(hist.keys()) == ["legacy_gpu_0"]
    assert hist["legacy_gpu_0"][0].is_legacy_v3 is True

    procs = q.get_top_processes(limit=5)
    assert len(procs) == 1
    assert procs[0].name == "legacy_app.exe"
    assert procs[0].gpu_by_adapter == {}

    # Strictly read-only: DB file bytes untouched and schema still v3 (no migration executed!)
    assert hashlib.sha256(v3_db.read_bytes()).hexdigest() == pre_sha


def test_data_provider_ipc_live_stale_db_only_and_unavailable_states(tmp_path: Path) -> None:
    now_ns = time.time_ns()
    hybrid_db = tmp_path / "provider_v4.db"
    _build_hybrid_v4_db(hybrid_db, now_ns)

    live_ipc_payload = {
        "schema_version": 1,
        "service_state": "running",
        "session_phase": "normal",
        "uptime_seconds": 120.5,
        "engine": {"db_schema_version": 4},
        "latest_metrics": {
            "timestamp_utc": format_utc_from_ns(now_ns),
            "cpu_percent": 21.0,
            "cpu_freq_mhz": 3100.0,
            "cpu_temp_c": 58.0,
            "cpu_temp_status": "available",
            "ram_percent": 60.0,
            "ram_used_bytes": 4800 * 1024**2,
            "ram_total_bytes": 8 * 1024**3,
            "gpus": [
                {
                    "gpu_index": 0,
                    "name": "Intel(R) UHD Graphics",
                    "status": "available",
                    "util_gpu_percent": 6.0,
                    "vram_used_bytes": 64 * 1024**2,
                    "vram_total_bytes": 128 * 1024**2,
                    "adapter_luid": INTEL_LUID,
                    "gpu_role": "igpu",
                    "runtime_state": "ACTIVE",
                    "pnp_power_state": "D0",
                    "pnp_power_semantics": "pnp_most_recent_reported",
                    "power_status": "not_supported",
                    "nvml_authorized": False,
                    "active_processes_json": '[{"pid":9999}]',  # Must be stripped by sanitizer
                },
                {
                    "gpu_index": 1,
                    "name": "NVIDIA GeForce RTX 4050 Laptop GPU",
                    "status": "available",
                    "util_gpu_percent": 0.0,
                    "temp_c": None,
                    "power_w": None,
                    "vram_used_bytes": 0,
                    "vram_total_bytes": 6 * 1024**3,
                    "adapter_luid": NVIDIA_LUID,
                    "gpu_role": "dgpu",
                    "runtime_state": "SUSPENDED",
                    "pnp_power_state": "D3",
                    "pnp_power_semantics": "pnp_most_recent_reported",
                    "power_status": "skipped",
                    "nvml_authorized": False,
                },
            ],
        },
    }

    # 1. Live IPC + DB
    prov_live = DashboardDataProvider(
        db_path=hybrid_db,
        ipc_reader=lambda _pipe: live_ipc_payload,
        now_ns_fn=lambda: now_ns + 2_000_000_000,
    )
    vm_live = prov_live.fetch(period_key="15m")
    assert vm_live.collection_state == "live"
    assert vm_live.is_stale is False
    assert vm_live.ipc_schema_version == 1
    assert len(vm_live.gpus) == 2
    assert vm_live.gpus[1].runtime_state == "SUSPENDED"
    assert vm_live.gpus[1].power_status == "skipped"
    assert vm_live.gpus[1].power_w is None

    # 2. Stale detection (60s old > 15s threshold)
    prov_stale = DashboardDataProvider(
        db_path=hybrid_db,
        ipc_reader=lambda _pipe: live_ipc_payload,
        now_ns_fn=lambda: now_ns + 60_000_000_000,
    )
    vm_stale = prov_stale.fetch(period_key="15m")
    assert vm_stale.collection_state == "stale"
    assert vm_stale.is_stale is True
    assert vm_stale.data_age_seconds is not None and vm_stale.data_age_seconds >= 59.0

    # 3. IPC unavailable -> falls back cleanly to read-only DB
    def _ipc_down(_pipe: str) -> dict[str, Any]:
        raise OSError("pipe not found")

    prov_db_only = DashboardDataProvider(
        db_path=hybrid_db,
        ipc_reader=_ipc_down,
        now_ns_fn=lambda: now_ns + 2_000_000_000,
    )
    vm_db = prov_db_only.fetch(period_key="all")
    assert vm_db.collection_state == "db_only"
    assert vm_db.ipc_connected is False
    assert len(vm_db.gpus) == 2

    # 4. Both IPC and DB unavailable -> unavailable state, zero crashes, no artificial zeros
    prov_down = DashboardDataProvider(
        db_path=tmp_path / "does_not_exist.db",
        ipc_reader=_ipc_down,
        now_ns_fn=lambda: now_ns,
    )
    vm_down = prov_down.fetch(period_key="15m")
    assert vm_down.collection_state == "unavailable"
    assert vm_down.cpu_percent is None
    assert vm_down.gpus == []


def test_chart_geometry_splits_none_gaps_and_preserves_legitimate_zero() -> None:
    series = [ChartSeries("GPU Power", "#38BDF8", [None, 0.0, 25.0, None, 40.0])]
    bounds = compute_y_bounds(series)
    assert bounds is not None
    y_min, y_max = bounds
    assert y_min == 0.0 and y_max > 40.0

    segs = compute_series_segments(
        series[0].values, width=400.0, height=200.0, y_min=y_min, y_max=y_max
    )
    # Must split into 2 segments: [0.0, 25.0] and [40.0] — NEVER connecting across None or plotting 0
    assert len(segs) == 2
    assert len(segs[0]) == 2
    assert len(segs[1]) == 1

    # All-None series -> bounds is None (renders empty notice, never 0 line)
    empty_series = [ChartSeries("iGPU Power", "#38BDF8", [None, None, None])]
    assert compute_y_bounds(empty_series) is None


def test_dashboard_ui_renders_hybrid_igpu_dgpu_refresh_and_empty_state(tmp_path: Path) -> None:
    now_ns = time.time_ns()
    hybrid_db = tmp_path / "ui_hybrid.db"
    _build_hybrid_v4_db(hybrid_db, now_ns)

    provider = DashboardDataProvider(
        db_path=hybrid_db,
        ipc_reader=lambda _p: (_ for _ in ()).throw(OSError("no pipe")),
        now_ns_fn=lambda: now_ns + 2_000_000_000,
    )

    root = tk.Tk()
    root.withdraw()
    app = SystemMonitorDashboardApp(
        root, provider, refresh_interval_ms=2000, initial_period="all", auto_refresh=False
    )
    try:
        root.update_idletasks()
        assert app.last_view_model is not None
        assert app.status_badge.cget("text") == "HISTÓRICO RO"

        # Two separate GPU cards rendered inside gpu_cards_frame
        gpu_cards = app.gpu_cards_frame.winfo_children()
        assert len(gpu_cards) == 2

        # Charts plotted with real data (including GPU power having valid point + None gaps)
        assert app.cpu_ram_chart.has_plotted_data is True
        assert app.gpu_util_chart.has_plotted_data is True
        assert app.gpu_power_chart.has_plotted_data is True
        assert app.temp_chart.has_plotted_data is True

        # Process Treeview renders process names & per-adapter GPU breakdown without PIDs or C:\ paths
        proc_items = app.proc_tree.get_children()
        assert len(proc_items) == 2
        row0_vals = app.proc_tree.item(proc_items[0], "values")
        row0_joined = " ".join(str(v) for v in row0_vals)
        assert "blender.exe" in row0_joined
        assert "9001" not in row0_joined
        assert "C:\\" not in row0_joined
        assert "iGPU" in row0_joined and "dGPU" in row0_joined

        # Change period to 5m and refresh
        app.period_combo.set("Últimos 5 min")
        app._on_period_change()
        root.update_idletasks()
        assert app.last_view_model is not None
        assert len(app.last_view_model.cpu_ram_history) == 2

        # Switch to missing DB -> renders empty/unavailable state cleanly without crashing
        app.provider = DashboardDataProvider(
            db_path=tmp_path / "missing.db",
            enable_ipc=False,
            now_ns_fn=lambda: now_ns,
        )
        app.refresh_now()
        root.update_idletasks()
        assert app.status_badge.cget("text") == "INDISPONÍVEL"
        assert app.cpu_val_lbl.cget("text") == "Indisponível"
        assert app.cpu_ram_chart.has_plotted_data is False
    finally:
        app.close()


def test_ipc_idle_card_never_inherits_stale_active_nvml_fields_from_db(tmp_path: Path) -> None:
    now_ns = time.time_ns()
    db_path = tmp_path / "stale_nvml_check.db"
    db = MonitorDatabase(db_path)
    db.open()
    try:
        ts_old = format_utc_from_ns(now_ns - 4_000_000_000)
        db.register_session(
            SessionRecord(
                session_id="sess-ipc-merge",
                hostname="HOST",
                os_version="Windows 11",
                cpu_model="i7",
                ram_total_bytes=8 * 1024**3,
                windows_boot_utc=ts_old,
                engine_start_utc=ts_old,
                engine_start_ns=now_ns - 4_000_000_000,
            )
        )
        db.write_batch(
            [
                TelemetryBatchItem(
                    session_id="sess-ipc-merge",
                    timestamp_utc=ts_old,
                    timestamp_ns=now_ns - 4_000_000_000,
                    monotonic_ns=100,
                    session_phase=SessionPhase.NORMAL,
                    engine_rss_mb=30.0,
                    engine_cpu_percent=0.2,
                    cpu=CpuSample(
                        total_percent=10.0,
                        per_core_percent=[10.0],
                        freq_current_mhz=2400.0,
                        freq_max_mhz=4900.0,
                    ),
                    ram=RamSample(
                        total_bytes=8 * 1024**3,
                        available_bytes=4 * 1024**3,
                        used_bytes=4 * 1024**3,
                        percent=50.0,
                    ),
                    gpus=[
                        GpuSample(
                            gpu_index=0,
                            name="NVIDIA GeForce RTX 4050 Laptop GPU",
                            driver_version="621.40",
                            status=SensorStatus.AVAILABLE,
                            util_gpu_percent=70.0,
                            util_mem_percent=35.0,
                            vram_total_bytes=6 * 1024**3,
                            vram_used_bytes=2 * 1024**3,
                            temp_c=65.0,
                            power_w=45.0,
                            power_limit_w=140.0,
                            adapter_luid=NVIDIA_LUID,
                            vendor_id=0x10DE,
                            device_id=0x28E1,
                            gpu_role="dgpu",
                            runtime_state="ACTIVE",
                            pnp_power_state="D0",
                            pnp_power_semantics="pnp_most_recent_reported",
                            engines_json='{"3D":70.0}',
                            raw_power_mw=45000,
                            power_status=PowerMetricStatus.AVAILABLE,
                            nvml_authorized=True,
                            pstate=0,
                        )
                    ],
                )
            ]
        )
    finally:
        db.close()

    # Live IPC reports dGPU has now transitioned to SUSPENDED / nvml_authorized=False
    ipc_payload = {
        "schema_version": 1,
        "service_state": "running",
        "session_phase": "idle",
        "uptime_seconds": 60.0,
        "latest_metrics": {
            "timestamp_utc": format_utc_from_ns(now_ns),
            "cpu_percent": 5.0,
            "ram_percent": 50.0,
            "ram_used_bytes": 4 * 1024**3,
            "ram_total_bytes": 8 * 1024**3,
            "gpus": [
                {
                    "gpu_index": 0,
                    "name": "NVIDIA GeForce RTX 4050 Laptop GPU",
                    "status": "available",
                    "util_gpu_percent": 0.0,
                    "temp_c": None,
                    "power_w": None,
                    "vram_used_bytes": 0,
                    "vram_total_bytes": 6 * 1024**3,
                    "adapter_luid": NVIDIA_LUID,
                    "gpu_role": "dgpu",
                    "runtime_state": "SUSPENDED",
                    "pnp_power_state": "D3",
                    "pnp_power_semantics": "pnp_most_recent_reported",
                    "power_status": "skipped",
                    "nvml_authorized": False,
                    "pstate": None,
                }
            ],
        },
    }
    prov = DashboardDataProvider(
        db_path=db_path,
        ipc_reader=lambda _p: ipc_payload,
        now_ns_fn=lambda: now_ns + 1_000_000_000,
    )
    vm = prov.fetch(period_key="15m")
    assert len(vm.gpus) == 1
    dgpu = vm.gpus[0]
    assert dgpu.runtime_state == "SUSPENDED"
    assert dgpu.nvml_authorized is False
    # Stale ACTIVE NVML fields from earlier DB row MUST NOT bleed into live SUSPENDED card
    assert dgpu.util_mem_percent is None
    assert dgpu.power_limit_w is None
    assert dgpu.engines is None
    # Static identity metadata (driver_version) still carries cleanly
    assert dgpu.driver_version == "621.40"


def test_chart_power_excludes_legacy_590w_anomaly_and_aligns_disjoint_timestamps() -> None:
    from dashboard.app import _align_chronological_series, _validated_chart_power_w
    from dashboard.queries import GpuHistoryPoint

    def _pt(
        ts_ns: int,
        ts_utc: str,
        power_w: float | None,
        power_status: str | None,
        *,
        is_legacy_v3: bool = False,
    ) -> GpuHistoryPoint:
        return GpuHistoryPoint(
            sample_id=1,
            timestamp_utc=ts_utc,
            timestamp_ns=ts_ns,
            adapter_key="legacy_gpu_0" if is_legacy_v3 else NVIDIA_LUID,
            adapter_luid=None if is_legacy_v3 else NVIDIA_LUID,
            gpu_index=0,
            name="RTX 4050",
            gpu_role=None if is_legacy_v3 else "dgpu",
            status="available",
            runtime_state=None if is_legacy_v3 else "ACTIVE",
            util_gpu_percent=10.0,
            temp_c=45.0,
            vram_used_bytes=0,
            vram_total_bytes=6 * 1024**3,
            shared_mem_used_bytes=0,
            shared_mem_total_bytes=4 * 1024**3,
            power_w=power_w,
            raw_power_mw=None,
            power_status=power_status,
            power_anomaly_reason=None,
            nvml_authorized=None if is_legacy_v3 else True,
            pstate=None,
            is_legacy_v3=is_legacy_v3,
        )

    # Legacy 590.006 W anomaly excluded, legitimate legacy 16.2 W kept, v4 non-available excluded
    assert _validated_chart_power_w(_pt(1, "t1", 590.006, None, is_legacy_v3=True)) is None
    assert _validated_chart_power_w(_pt(2, "t2", 16.2, None, is_legacy_v3=True)) == 16.2
    assert _validated_chart_power_w(_pt(3, "t3", 3.1, "available")) == 3.1
    assert _validated_chart_power_w(_pt(4, "t4", 3.1, "anomaly")) is None
    assert _validated_chart_power_w(_pt(5, "t5", None, "skipped")) is None

    # Chronological alignment prevents disjoint v3 (t=100,200) and v4 (t=300,400) series overlapping
    aligned, ts_labels = _align_chronological_series(
        [
            ("legacy", "#38BDF8", [(100, "T1", 16.2), (200, "T2", None)]),
            ("v4", "#22C55E", [(300, "T3", 3.0), (400, "T4", 3.2)]),
        ]
    )
    assert ts_labels == ["T1", "T2", "T3", "T4"]
    assert aligned[0].values == [16.2, None, None, None]
    assert aligned[1].values == [None, None, 3.0, 3.2]
