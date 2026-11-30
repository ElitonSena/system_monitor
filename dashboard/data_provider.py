"""Unified dashboard data provider combining live IPC snapshots with read-only SQLite history.

- Live status uses the existing read-only Named Pipe IPC client (``read_ipc_snapshot``).
- Historical series and process breakdowns use ``TelemetryQueryService`` (strictly ``?mode=ro``).
- Explicitly detects stale, IPC-only, DB-only, and unavailable states.
- Never writes to SQLite, never migrates databases, and never exposes PIDs or internal paths.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from dashboard.queries import (
    PERIOD_PRESETS,
    CpuRamPoint,
    DatabaseStatusInfo,
    GpuAdapterInfo,
    GpuHistoryPoint,
    ProcessUsageRow,
    StorageDeviceSummary,
    TelemetryQueryService,
    TemperaturePoint,
)
from engine.config import resolve_base_dir
from engine.ipc_server import read_ipc_snapshot, sanitize_ipc_snapshot
from shared.constants import IPC_PIPE_NAME

IpcReaderFn = Callable[[str], dict[str, Any]]


@dataclass(slots=True)
class DashboardViewModel:
    fetched_ns: int
    period_key: str
    collection_state: str  # "live" | "stale" | "db_only" | "ipc_only" | "unavailable"
    status_message: str
    is_stale: bool = False
    data_age_seconds: float | None = None
    ipc_connected: bool = False
    ipc_error: str | None = None
    ipc_schema_version: int | None = None
    service_state: str | None = None
    session_phase: str | None = None
    uptime_seconds: float | None = None
    db_status: DatabaseStatusInfo | None = None
    hostname: str | None = None
    os_version: str | None = None
    cpu_model: str | None = None
    cpu_percent: float | None = None
    cpu_freq_mhz: float | None = None
    cpu_temp_c: float | None = None
    cpu_temp_status: str | None = None
    ram_percent: float | None = None
    ram_used_bytes: int | None = None
    ram_total_bytes: int | None = None
    latest_timestamp_utc: str | None = None
    storage_devices: list[StorageDeviceSummary] = field(default_factory=list)
    gpus: list[GpuAdapterInfo] = field(default_factory=list)
    top_processes: list[ProcessUsageRow] = field(default_factory=list)
    cpu_ram_history: list[CpuRamPoint] = field(default_factory=list)
    gpu_history_by_adapter: dict[str, list[GpuHistoryPoint]] = field(default_factory=dict)
    temperature_history: dict[str, list[TemperaturePoint]] = field(default_factory=dict)


def _parse_iso_utc_to_ns(ts_utc: str | None) -> int | None:
    if not ts_utc:
        return None
    try:
        dt = datetime.fromisoformat(ts_utc.replace("Z", "+00:00"))
        return int(dt.timestamp() * 1_000_000_000)
    except ValueError:
        return None


def _default_ipc_reader(pipe_name: str) -> dict[str, Any]:
    return read_ipc_snapshot(pipe_name, timeout_ms=500)


def resolve_default_db_path(*, service_mode: bool = False) -> Path:
    """Resolve the default SQLite path read-only without creating or mutating directories."""
    base_dir = resolve_base_dir(service_mode=service_mode)
    return (base_dir / "data" / "monitor.db").resolve()


def _gpus_from_ipc(
    ipc_gpus: list[dict[str, Any]],
    db_gpus: list[GpuAdapterInfo],
    latest_ts_utc: str | None,
) -> list[GpuAdapterInfo]:
    """Build GPU cards from live IPC payload, preserving adapter_luid identity and DB metadata."""
    db_by_luid = {g.adapter_luid: g for g in db_gpus if g.adapter_luid}
    db_by_idx = {g.gpu_index: g for g in db_gpus}

    result: list[GpuAdapterInfo] = []
    for raw in ipc_gpus:
        if not isinstance(raw, dict):
            continue
        gpu_idx = int(raw.get("gpu_index", len(result)))
        luid = str(raw["adapter_luid"]) if raw.get("adapter_luid") is not None else None
        db_match = db_by_luid.get(luid) if luid else db_by_idx.get(gpu_idx)
        key = luid if luid else f"legacy_gpu_{gpu_idx}"
        is_legacy = luid is None and raw.get("power_status") is None
        runtime_st = str(raw["runtime_state"]) if raw.get("runtime_state") is not None else None
        nvml_auth = (
            bool(raw["nvml_authorized"]) if raw.get("nvml_authorized") is not None else None
        )
        can_inherit_nvml_db = bool(db_match is not None and (nvml_auth is True or is_legacy))
        can_inherit_engines_db = bool(
            db_match is not None
            and runtime_st != "SUSPENDED"
            and (
                (latest_ts_utc is not None and db_match.timestamp_utc == latest_ts_utc)
                or db_match.runtime_state == runtime_st
            )
        )

        result.append(
            GpuAdapterInfo(
                adapter_key=key,
                adapter_luid=luid,
                gpu_index=gpu_idx,
                name=str(raw.get("name") or (db_match.name if db_match else f"GPU {gpu_idx}")),
                driver_version=db_match.driver_version if db_match else "—",
                status=str(raw.get("status", "unavailable")),
                vendor_id=(
                    int(raw["vendor_id"])
                    if raw.get("vendor_id") is not None
                    else (db_match.vendor_id if db_match else None)
                ),
                device_id=(
                    int(raw["device_id"])
                    if raw.get("device_id") is not None
                    else (db_match.device_id if db_match else None)
                ),
                gpu_role=(
                    str(raw["gpu_role"])
                    if raw.get("gpu_role") is not None
                    else (db_match.gpu_role if db_match else None)
                ),
                runtime_state=runtime_st,
                pnp_power_state=(
                    str(raw["pnp_power_state"]) if raw.get("pnp_power_state") is not None else None
                ),
                pnp_power_semantics=(
                    str(raw["pnp_power_semantics"])
                    if raw.get("pnp_power_semantics") is not None
                    else None
                ),
                util_gpu_percent=(
                    float(raw["util_gpu_percent"])
                    if raw.get("util_gpu_percent") is not None
                    else None
                ),
                util_mem_percent=db_match.util_mem_percent if can_inherit_nvml_db else None,
                vram_used_bytes=(
                    int(raw["vram_used_bytes"]) if raw.get("vram_used_bytes") is not None else None
                ),
                vram_total_bytes=(
                    int(raw["vram_total_bytes"])
                    if raw.get("vram_total_bytes") is not None
                    else None
                ),
                shared_mem_used_bytes=(
                    int(raw["shared_mem_used_bytes"])
                    if raw.get("shared_mem_used_bytes") is not None
                    else None
                ),
                shared_mem_total_bytes=(
                    int(raw["shared_mem_total_bytes"])
                    if raw.get("shared_mem_total_bytes") is not None
                    else None
                ),
                temp_c=float(raw["temp_c"]) if raw.get("temp_c") is not None else None,
                power_w=float(raw["power_w"]) if raw.get("power_w") is not None else None,
                power_limit_w=db_match.power_limit_w if can_inherit_nvml_db else None,
                raw_power_mw=None,
                power_status=(
                    str(raw["power_status"]) if raw.get("power_status") is not None else None
                ),
                power_anomaly_reason=None,
                nvml_authorized=nvml_auth,
                pstate=int(raw["pstate"]) if raw.get("pstate") is not None else None,
                engines=db_match.engines if can_inherit_engines_db else None,
                timestamp_utc=latest_ts_utc,
                timestamp_ns=_parse_iso_utc_to_ns(latest_ts_utc),
                is_legacy_v3=is_legacy,
            )
        )
    return result


class DashboardDataProvider:
    """Coordinates live IPC polling and read-only SQLite historical queries for the Dashboard."""

    def __init__(
        self,
        *,
        db_path: Path | str | None = None,
        pipe_name: str = IPC_PIPE_NAME,
        ipc_reader: IpcReaderFn | None = None,
        stale_threshold_seconds: float = 15.0,
        now_ns_fn: Callable[[], int] | None = None,
        enable_ipc: bool = True,
    ) -> None:
        self.db_path = Path(db_path) if db_path is not None else resolve_default_db_path()
        self.pipe_name = pipe_name
        self._ipc_reader = ipc_reader or _default_ipc_reader
        self._enable_ipc = enable_ipc
        self.stale_threshold_seconds = max(2.0, float(stale_threshold_seconds))
        self._now_ns = now_ns_fn or time.time_ns
        self.queries = TelemetryQueryService(self.db_path)

    def fetch(
        self,
        *,
        period_key: str = "15m",
        process_sort_by: str = "cpu",
        process_adapter_luid: str | None = None,
        process_limit: int = 15,
        max_points: int = 240,
    ) -> DashboardViewModel:
        now_ns = int(self._now_ns())
        period_seconds = PERIOD_PRESETS.get(period_key, PERIOD_PRESETS["15m"])

        # 1. Read-only live IPC snapshot (optional; degrades gracefully if engine/pipe absent)
        ipc_snap: dict[str, Any] | None = None
        ipc_error: str | None = None
        if self._enable_ipc:
            try:
                raw_ipc = self._ipc_reader(self.pipe_name)
                ipc_snap = sanitize_ipc_snapshot(raw_ipc)
            except Exception as exc:
                ipc_error = f"{type(exc).__name__}: {exc}"

        # 2. Read-only SQLite status and historical data
        db_status = self.queries.get_database_status()
        cpu_ram_hist: list[CpuRamPoint] = []
        gpu_hist: dict[str, list[GpuHistoryPoint]] = {}
        temp_hist: dict[str, list[TemperaturePoint]] = {}
        db_gpus: list[GpuAdapterInfo] = []
        storage: list[StorageDeviceSummary] = []
        top_procs: list[ProcessUsageRow] = []

        if db_status.available:
            try:
                cpu_ram_hist = self.queries.get_cpu_ram_history(
                    period_seconds=period_seconds,
                    anchor_to_latest=True,
                    max_points=max_points,
                )
                gpu_hist = self.queries.get_gpu_history_by_adapter(
                    period_seconds=period_seconds,
                    anchor_to_latest=True,
                    max_points=max_points,
                )
                temp_hist = self.queries.get_temperature_history(
                    period_seconds=period_seconds,
                    anchor_to_latest=True,
                    max_points=max_points,
                )
                db_gpus = self.queries.get_latest_gpu_adapters()
                storage = self.queries.get_storage_summary()
                top_procs = self.queries.get_top_processes(
                    limit=process_limit,
                    sort_by=process_sort_by,
                    adapter_luid=process_adapter_luid,
                )
            except Exception as exc:
                db_status.available = False
                db_status.error = f"{type(exc).__name__}: {exc}"

        # 3. Merge live IPC snapshot with read-only DB state
        vm = DashboardViewModel(
            fetched_ns=now_ns,
            period_key=period_key,
            collection_state="unavailable",
            status_message="Serviço IPC e banco de dados indisponíveis",
            ipc_connected=ipc_snap is not None,
            ipc_error=ipc_error,
            db_status=db_status,
            hostname=db_status.hostname,
            os_version=db_status.os_version,
            cpu_model=db_status.cpu_model,
            ram_total_bytes=db_status.ram_total_bytes,
            storage_devices=storage,
            top_processes=top_procs,
            cpu_ram_history=cpu_ram_hist,
            gpu_history_by_adapter=gpu_hist,
            temperature_history=temp_hist,
        )

        latest_data_ns: int | None = None

        if ipc_snap is not None:
            vm.ipc_schema_version = (
                int(ipc_snap["schema_version"])
                if ipc_snap.get("schema_version") is not None
                else None
            )
            vm.service_state = (
                str(ipc_snap["service_state"]) if ipc_snap.get("service_state") else None
            )
            vm.session_phase = (
                str(ipc_snap["session_phase"]) if ipc_snap.get("session_phase") else None
            )
            vm.uptime_seconds = (
                float(ipc_snap["uptime_seconds"])
                if ipc_snap.get("uptime_seconds") is not None
                else None
            )
            lm = ipc_snap.get("latest_metrics")
            if isinstance(lm, dict):
                vm.latest_timestamp_utc = (
                    str(lm["timestamp_utc"]) if lm.get("timestamp_utc") else None
                )
                latest_data_ns = _parse_iso_utc_to_ns(vm.latest_timestamp_utc)
                vm.cpu_percent = (
                    float(lm["cpu_percent"]) if lm.get("cpu_percent") is not None else None
                )
                vm.cpu_freq_mhz = (
                    float(lm["cpu_freq_mhz"]) if lm.get("cpu_freq_mhz") is not None else None
                )
                vm.cpu_temp_c = (
                    float(lm["cpu_temp_c"]) if lm.get("cpu_temp_c") is not None else None
                )
                vm.cpu_temp_status = (
                    str(lm["cpu_temp_status"]) if lm.get("cpu_temp_status") is not None else None
                )
                vm.ram_percent = (
                    float(lm["ram_percent"]) if lm.get("ram_percent") is not None else None
                )
                vm.ram_used_bytes = (
                    int(lm["ram_used_bytes"]) if lm.get("ram_used_bytes") is not None else None
                )
                if lm.get("ram_total_bytes") is not None:
                    vm.ram_total_bytes = int(lm["ram_total_bytes"])
                if isinstance(lm.get("gpus"), list):
                    vm.gpus = _gpus_from_ipc(lm["gpus"], db_gpus, vm.latest_timestamp_utc)

        if not vm.gpus and db_gpus:
            vm.gpus = db_gpus

        if vm.cpu_percent is None and cpu_ram_hist:
            last_pt = cpu_ram_hist[-1]
            vm.cpu_percent = last_pt.cpu_percent
            vm.cpu_freq_mhz = last_pt.cpu_freq_mhz
            vm.cpu_temp_c = last_pt.cpu_temp_c
            vm.cpu_temp_status = last_pt.cpu_temp_status
            vm.ram_percent = last_pt.ram_percent
            vm.ram_used_bytes = last_pt.ram_used_bytes
            if last_pt.ram_total_bytes is not None:
                vm.ram_total_bytes = last_pt.ram_total_bytes
            if vm.latest_timestamp_utc is None:
                vm.latest_timestamp_utc = last_pt.timestamp_utc

        if latest_data_ns is None and db_status.latest_sample_ns is not None:
            latest_data_ns = db_status.latest_sample_ns
            if vm.latest_timestamp_utc is None:
                vm.latest_timestamp_utc = db_status.latest_sample_utc

        if latest_data_ns is not None:
            age_s = max(0.0, (now_ns - latest_data_ns) / 1_000_000_000.0)
            vm.data_age_seconds = round(age_s, 1)
            vm.is_stale = age_s > self.stale_threshold_seconds

        # 4. Classify overall collection state explicitly
        if vm.ipc_connected and db_status.available:
            if vm.is_stale:
                vm.collection_state = "stale"
                vm.status_message = (
                    f"Dados desatualizados (última amostra há {vm.data_age_seconds:.0f}s)"
                )
            else:
                vm.collection_state = "live"
                vm.status_message = "Tempo real (IPC) + Histórico SQLite (somente leitura)"
        elif vm.ipc_connected:
            vm.collection_state = "stale" if vm.is_stale else "ipc_only"
            vm.status_message = (
                f"IPC conectado, dados desatualizados ({vm.data_age_seconds:.0f}s)"
                if vm.is_stale
                else "Tempo real via IPC (histórico SQLite indisponível)"
            )
        elif db_status.available:
            if db_status.sample_count == 0:
                vm.collection_state = "unavailable"
                vm.status_message = "Banco conectado (somente leitura), sem amostras gravadas"
            elif vm.is_stale:
                vm.collection_state = "stale"
                vm.status_message = (
                    f"Somente histórico (IPC indisponível; última amostra há "
                    f"{vm.data_age_seconds:.0f}s)"
                )
            else:
                vm.collection_state = "db_only"
                vm.status_message = "Modo somente leitura via SQLite (IPC indisponível)"
        else:
            vm.collection_state = "unavailable"
            vm.status_message = "Monitoramento indisponível (IPC e banco inacessíveis)"

        return vm
