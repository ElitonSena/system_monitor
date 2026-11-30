"""Lightweight typed data models shared by MonitorEngine and Dashboard.

All models use slots=True to minimize memory footprint on 8 GB RAM systems.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from shared.constants import (
    AlertSeverity,
    DataProvenance,
    PowerMetricStatus,
    ProcessEventType,
    SensorStatus,
    SessionPhase,
)


@dataclass(slots=True)
class SessionRecord:
    session_id: str
    hostname: str
    os_version: str
    cpu_model: str
    ram_total_bytes: int
    windows_boot_utc: str
    engine_start_utc: str
    engine_start_ns: int
    engine_end_utc: str | None = None
    boot_provenance: DataProvenance = DataProvenance.MEASURED
    notes: str = ""


@dataclass(slots=True)
class CpuSample:
    total_percent: float
    per_core_percent: list[float]
    freq_current_mhz: float | None
    freq_max_mhz: float | None
    temp_c: float | None = None
    temp_status: SensorStatus = SensorStatus.UNAVAILABLE
    power_w: float | None = None
    power_status: SensorStatus = SensorStatus.UNAVAILABLE
    provenance: DataProvenance = DataProvenance.MEASURED


@dataclass(slots=True)
class RamSample:
    total_bytes: int
    available_bytes: int
    used_bytes: int
    percent: float
    swap_total_bytes: int | None = None
    swap_used_bytes: int | None = None
    swap_percent: float | None = None
    provenance: DataProvenance = DataProvenance.MEASURED


@dataclass(slots=True)
class GpuSample:
    gpu_index: int
    name: str
    driver_version: str
    status: SensorStatus
    util_gpu_percent: float | None = None
    util_mem_percent: float | None = None
    vram_total_bytes: int | None = None
    vram_used_bytes: int | None = None
    temp_c: float | None = None
    power_w: float | None = None
    power_limit_w: float | None = None
    clock_graphics_mhz: float | None = None
    clock_memory_mhz: float | None = None
    fan_percent: float | None = None
    fan_status: SensorStatus = SensorStatus.UNAVAILABLE
    active_processes_json: str = "[]"
    provenance: DataProvenance = DataProvenance.MEASURED
    # Hybrid GPU v4 optional metadata (adapter_luid is per-boot identity within a session)
    adapter_luid: str | None = None
    vendor_id: int | None = None
    device_id: int | None = None
    gpu_role: str | None = None
    runtime_state: str | None = None
    pnp_power_state: str | None = None
    pnp_power_semantics: str | None = None
    shared_mem_used_bytes: int | None = None
    shared_mem_total_bytes: int | None = None
    engines_json: str | None = None
    raw_power_mw: int | None = None
    power_status: PowerMetricStatus | str | None = None
    power_anomaly_reason: str | None = None
    nvml_authorized: bool | None = None
    pstate: int | None = None


@dataclass(slots=True)
class DiskSample:
    device: str
    read_bytes_s: float
    write_bytes_s: float
    read_count_s: float
    write_count_s: float
    busy_percent: float | None = None
    provenance: DataProvenance = DataProvenance.DERIVED


@dataclass(slots=True)
class NetworkSample:
    interface_name: str
    recv_bytes_s: float
    sent_bytes_s: float
    packets_recv_s: float
    packets_sent_s: float
    is_up: bool
    speed_mbps: int | None = None
    provenance: DataProvenance = DataProvenance.DERIVED


@dataclass(slots=True)
class SensorReading:
    hardware_name: str
    hardware_type: str
    sensor_name: str
    sensor_type: str
    value: float | None
    unit: str
    status: SensorStatus
    source_provider: str
    provenance: DataProvenance = DataProvenance.MEASURED
    detail: str = ""


@dataclass(slots=True)
class ProcessSnapshot:
    pid: int
    ppid: int | None
    create_time_utc: str | None
    name: str
    exe_path: str | None
    username: str | None
    status: str
    cpu_percent: float
    ram_rss_bytes: int
    ram_vms_bytes: int | None = None
    disk_read_bytes_s: float = 0.0
    disk_write_bytes_s: float = 0.0
    gpu_vram_bytes: int | None = None
    gpu_util_percent: float | None = None
    net_connections: int = 0
    uptime_seconds: float | None = None
    is_active: bool = True
    provenance: DataProvenance = DataProvenance.MEASURED
    gpu_usage_by_adapter_json: str | None = None


@dataclass(slots=True)
class ProcessEvent:
    timestamp_utc: str
    timestamp_ns: int
    pid: int
    ppid: int | None
    name: str
    event_type: ProcessEventType
    exe_path: str | None = None
    username: str | None = None
    duration_ms: float | None = None
    cpu_percent: float | None = None
    ram_rss_bytes: int | None = None
    disk_io_bytes_s: float | None = None
    detail: str = ""
    provenance: DataProvenance = DataProvenance.MEASURED
    process_instance_key: str | None = None
    session_num: int | None = None
    exit_code: int | None = None
    etw_sequence: int | None = None
    is_preexisting: bool = False


@dataclass(slots=True)
class SystemEventRecord:
    """Normalized Windows Event Log / service lifecycle event."""

    timestamp_utc: str
    timestamp_ns: int
    channel: str
    provider_name: str
    event_id: int
    event_record_id: int
    category: str
    level: str = "INFO"
    description: str = ""
    raw_excerpt: str = ""
    provenance: DataProvenance = DataProvenance.EVENT_LOG_RECONSTRUCTED


@dataclass(slots=True)
class EtwStatsRecord:
    """Periodic ETW session health and drop/loss telemetry.

    Explicitly separates kernel ETW drops (etw_events_lost, etw_buffers_lost)
    from application queue drops (app_queue_dropped).
    """

    timestamp_utc: str
    timestamp_ns: int
    session_name: str
    session_status: str
    events_received: int
    events_processed: int
    etw_events_lost: int
    etw_buffers_lost: int
    app_queue_dropped: int
    active_tracked_processes: int
    short_lived_detected: int
    last_event_utc: str | None = None
    last_event_ns: int | None = None
    last_activity_utc: str | None = None
    last_activity_ns: int | None = None
    detail: str = ""
    provenance: DataProvenance = DataProvenance.MEASURED


@dataclass(slots=True)
class StartupEvent:
    timestamp_utc: str
    timestamp_ns: int
    category: str
    source_name: str
    description: str
    status: str = "recorded"
    provenance: DataProvenance = DataProvenance.EVENT_LOG_RECONSTRUCTED


@dataclass(slots=True)
class AlertRecord:
    timestamp_utc: str
    timestamp_ns: int
    alert_type: str
    severity: AlertSeverity
    metric_name: str
    measured_value: float
    threshold_value: float
    pid: int | None = None
    process_name: str | None = None
    context_json: str = "{}"
    provenance: DataProvenance = DataProvenance.MEASURED


@dataclass(slots=True)
class UserMarker:
    timestamp_utc: str
    timestamp_ns: int
    marker_type: str
    note: str = ""
    provenance: DataProvenance = DataProvenance.USER_MARKER


@dataclass(slots=True)
class TelemetryBatchItem:
    """Single synchronized telemetry tick ready to be persisted."""

    session_id: str
    timestamp_utc: str
    timestamp_ns: int
    monotonic_ns: int
    session_phase: SessionPhase
    engine_rss_mb: float
    engine_cpu_percent: float
    cpu: CpuSample
    ram: RamSample
    gpus: list[GpuSample] = field(default_factory=list)
    disks: list[DiskSample] = field(default_factory=list)
    networks: list[NetworkSample] = field(default_factory=list)
    sensors: list[SensorReading] = field(default_factory=list)
    processes: list[ProcessSnapshot] = field(default_factory=list)
    process_events: list[ProcessEvent] = field(default_factory=list)
    alerts: list[AlertRecord] = field(default_factory=list)
