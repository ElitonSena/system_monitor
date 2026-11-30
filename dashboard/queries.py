"""Read-only SQLite telemetry query layer compatible with schema v3 and v4.

Design invariants:
- Strictly opens SQLite databases via URI ``?mode=ro`` (NEVER opens for writing,
  NEVER triggers schema migrations, NEVER modifies historical records).
- Separates physical GPUs by ``adapter_luid`` on schema v4 (with safe fallback
  to ``legacy_gpu_<gpu_index>`` on historical schema v3 databases).
- Keeps per-process GPU metrics strictly separated per adapter (never sums across GPUs).
- Preserves ``None`` distinctly from legitimate numeric ``0`` / ``0.0`` values.
- Omits PIDs, executable paths, and user names from UI-facing process rows.
"""

from __future__ import annotations

import json
import sqlite3
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

PERIOD_PRESETS: dict[str, int | None] = {
    "5m": 300,
    "15m": 900,
    "1h": 3600,
    "6h": 21600,
    "24h": 86400,
    "all": None,
}

_V4_GPU_OPTIONAL_COLS: tuple[str, ...] = (
    "adapter_luid",
    "vendor_id",
    "device_id",
    "gpu_role",
    "runtime_state",
    "pnp_power_state",
    "pnp_power_semantics",
    "shared_mem_used_bytes",
    "shared_mem_total_bytes",
    "engines_json",
    "raw_power_mw",
    "power_status",
    "power_anomaly_reason",
    "nvml_authorized",
    "pstate",
)


@dataclass(slots=True)
class DatabaseStatusInfo:
    available: bool
    db_path: str
    schema_version: int | None = None
    sample_count: int = 0
    latest_sample_utc: str | None = None
    latest_sample_ns: int | None = None
    session_id: str | None = None
    hostname: str | None = None
    os_version: str | None = None
    cpu_model: str | None = None
    ram_total_bytes: int | None = None
    error: str | None = None


@dataclass(slots=True)
class CpuRamPoint:
    sample_id: int
    timestamp_utc: str
    timestamp_ns: int
    cpu_percent: float | None
    cpu_freq_mhz: float | None
    cpu_temp_c: float | None
    cpu_temp_status: str | None
    ram_percent: float | None
    ram_used_bytes: int | None
    ram_total_bytes: int | None
    disk_read_bytes_s: float | None = None
    disk_write_bytes_s: float | None = None
    disk_busy_percent: float | None = None


@dataclass(slots=True)
class TemperaturePoint:
    timestamp_utc: str
    timestamp_ns: int
    hardware_name: str
    hardware_type: str
    sensor_name: str
    value_c: float | None
    status: str
    source_provider: str


@dataclass(slots=True)
class StorageDeviceSummary:
    device: str
    read_bytes_s: float | None
    write_bytes_s: float | None
    busy_percent: float | None
    temp_c: float | None = None
    temp_status: str | None = None


@dataclass(slots=True)
class GpuAdapterInfo:
    adapter_key: str
    adapter_luid: str | None
    gpu_index: int
    name: str
    driver_version: str
    status: str
    vendor_id: int | None = None
    device_id: int | None = None
    gpu_role: str | None = None
    runtime_state: str | None = None
    pnp_power_state: str | None = None
    pnp_power_semantics: str | None = None
    util_gpu_percent: float | None = None
    util_mem_percent: float | None = None
    vram_used_bytes: int | None = None
    vram_total_bytes: int | None = None
    shared_mem_used_bytes: int | None = None
    shared_mem_total_bytes: int | None = None
    temp_c: float | None = None
    power_w: float | None = None
    power_limit_w: float | None = None
    raw_power_mw: int | None = None
    power_status: str | None = None
    power_anomaly_reason: str | None = None
    nvml_authorized: bool | None = None
    pstate: int | None = None
    engines: dict[str, float] | None = None
    timestamp_utc: str | None = None
    timestamp_ns: int | None = None
    is_legacy_v3: bool = False


@dataclass(slots=True)
class GpuHistoryPoint:
    sample_id: int
    timestamp_utc: str
    timestamp_ns: int
    adapter_key: str
    adapter_luid: str | None
    gpu_index: int
    name: str
    gpu_role: str | None
    status: str
    runtime_state: str | None
    util_gpu_percent: float | None
    temp_c: float | None
    vram_used_bytes: int | None
    vram_total_bytes: int | None
    shared_mem_used_bytes: int | None
    shared_mem_total_bytes: int | None
    power_w: float | None
    raw_power_mw: int | None
    power_status: str | None
    power_anomaly_reason: str | None
    nvml_authorized: bool | None
    pstate: int | None
    is_legacy_v3: bool = False


@dataclass(slots=True)
class ProcessGpuAdapterEntry:
    adapter_luid: str
    gpu_role: str | None = None
    peak_util_percent: float | None = None
    engines: dict[str, float] = field(default_factory=dict)
    dedicated_vram_bytes: int | None = None
    shared_mem_bytes: int | None = None
    total_committed_bytes: int | None = None


@dataclass(slots=True)
class ProcessUsageRow:
    """Privacy-minimized process telemetry row (no PID, executable path, or username exposed)."""

    name: str
    cpu_percent: float
    ram_rss_bytes: int
    disk_read_bytes_s: float
    disk_write_bytes_s: float
    gpu_util_percent: float | None = None
    gpu_vram_bytes: int | None = None
    gpu_by_adapter: dict[str, ProcessGpuAdapterEntry] = field(default_factory=dict)
    is_active: bool = True


def _downsample_evenly(items: list[Any], max_points: int) -> list[Any]:
    if max_points <= 0 or len(items) <= max_points:
        return items
    if max_points == 1:
        return [items[-1]]
    last_idx = len(items) - 1
    step = last_idx / float(max_points - 1)
    indices = [round(i * step) for i in range(max_points - 1)]
    indices.append(last_idx)
    seen: set[int] = set()
    out: list[Any] = []
    for idx in indices:
        if idx not in seen:
            seen.add(idx)
            out.append(items[idx])
    return out


def _safe_json_dict(raw: str | None) -> dict[str, Any] | None:
    if not raw:
        return None
    try:
        parsed = json.loads(raw)
    except (ValueError, TypeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _parse_bool_col(val: Any) -> bool | None:
    if val is None:
        return None
    return bool(int(val))


def _resolve_adapter_key(adapter_luid: str | None, gpu_index: int) -> str:
    if adapter_luid:
        return adapter_luid
    return f"legacy_gpu_{int(gpu_index)}"


def _parse_process_gpu_breakdown(raw_json: str | None) -> dict[str, ProcessGpuAdapterEntry]:
    parsed = _safe_json_dict(raw_json)
    if not parsed:
        return {}
    result: dict[str, ProcessGpuAdapterEntry] = {}
    for luid, payload in parsed.items():
        if not isinstance(payload, dict):
            continue
        engines_raw = payload.get("engines")
        engines: dict[str, float] = {}
        if isinstance(engines_raw, dict):
            for k, v in engines_raw.items():
                if isinstance(v, (int, float)):
                    engines[str(k)] = float(v)
        result[str(luid)] = ProcessGpuAdapterEntry(
            adapter_luid=str(luid),
            gpu_role=str(payload["gpu_role"]) if payload.get("gpu_role") is not None else None,
            peak_util_percent=(
                float(payload["peak_util_percent"])
                if payload.get("peak_util_percent") is not None
                else None
            ),
            engines=engines,
            dedicated_vram_bytes=(
                int(payload["dedicated_vram_bytes"])
                if payload.get("dedicated_vram_bytes") is not None
                else None
            ),
            shared_mem_bytes=(
                int(payload["shared_mem_bytes"])
                if payload.get("shared_mem_bytes") is not None
                else None
            ),
            total_committed_bytes=(
                int(payload["total_committed_bytes"])
                if payload.get("total_committed_bytes") is not None
                else None
            ),
        )
    return result


class TelemetryQueryService:
    """Strictly read-only SQLite query facade supporting both v3 historical and v4 hybrid DBs."""

    def __init__(self, db_path: Path | str, *, busy_timeout_ms: int = 3000) -> None:
        self.db_path = Path(db_path)
        self.busy_timeout_ms = max(500, int(busy_timeout_ms))

    def _connect_ro(self) -> sqlite3.Connection:
        resolved = self.db_path.resolve()
        if not resolved.exists():
            raise FileNotFoundError(f"Database file not found: {resolved}")
        conn = sqlite3.connect(
            f"{resolved.as_uri()}?mode=ro",
            uri=True,
            timeout=self.busy_timeout_ms / 1000.0,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only = ON;")
        conn.execute(f"PRAGMA busy_timeout = {self.busy_timeout_ms};")
        return conn

    @staticmethod
    def _table_columns(conn: sqlite3.Connection, table_name: str) -> set[str]:
        rows = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
        return {str(r[1]) for r in rows}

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
    def _resolve_time_bounds(
        conn: sqlite3.Connection,
        *,
        period_seconds: int | None,
        start_ns: int | None,
        end_ns: int | None,
        reference_ns: int | None,
        anchor_to_latest: bool,
    ) -> tuple[int | None, int | None]:
        eff_end = end_ns
        eff_start = start_ns
        if eff_start is None and period_seconds is not None:
            if reference_ns is not None:
                ref = reference_ns
            elif anchor_to_latest:
                row = conn.execute("SELECT MAX(timestamp_ns) FROM samples").fetchone()
                ref = int(row[0]) if (row and row[0] is not None) else time.time_ns()
            else:
                ref = time.time_ns()
            eff_start = ref - int(period_seconds) * 1_000_000_000
            if eff_end is None:
                eff_end = ref
        return eff_start, eff_end

    def get_database_status(self) -> DatabaseStatusInfo:
        if not self.db_path.exists():
            return DatabaseStatusInfo(
                available=False,
                db_path=str(self.db_path),
                error="Banco de dados não encontrado",
            )
        try:
            conn = self._connect_ro()
        except Exception as exc:
            return DatabaseStatusInfo(
                available=False,
                db_path=str(self.db_path),
                error=f"{type(exc).__name__}: {exc}",
            )
        try:
            schema_ver = self._read_schema_version(conn)
            sample_row = conn.execute(
                "SELECT COUNT(*) AS cnt, MAX(timestamp_ns) AS max_ts FROM samples"
            ).fetchone()
            sample_count = int(sample_row["cnt"]) if sample_row else 0
            max_ts = int(sample_row["max_ts"]) if (sample_row and sample_row["max_ts"]) else None

            latest_utc: str | None = None
            latest_session_id: str | None = None
            if max_ts is not None:
                srow = conn.execute(
                    "SELECT session_id, timestamp_utc FROM samples "
                    "WHERE timestamp_ns = ? ORDER BY sample_id DESC LIMIT 1",
                    (max_ts,),
                ).fetchone()
                if srow:
                    latest_utc = str(srow["timestamp_utc"])
                    latest_session_id = str(srow["session_id"])

            sess_row = None
            if latest_session_id:
                sess_row = conn.execute(
                    "SELECT session_id, hostname, os_version, cpu_model, ram_total_bytes "
                    "FROM sessions WHERE session_id = ? LIMIT 1",
                    (latest_session_id,),
                ).fetchone()
            if sess_row is None:
                sess_row = conn.execute(
                    "SELECT session_id, hostname, os_version, cpu_model, ram_total_bytes "
                    "FROM sessions ORDER BY engine_start_ns DESC LIMIT 1"
                ).fetchone()

            return DatabaseStatusInfo(
                available=True,
                db_path=str(self.db_path),
                schema_version=schema_ver,
                sample_count=sample_count,
                latest_sample_utc=latest_utc,
                latest_sample_ns=max_ts,
                session_id=str(sess_row["session_id"]) if sess_row else None,
                hostname=str(sess_row["hostname"]) if sess_row else None,
                os_version=str(sess_row["os_version"]) if sess_row else None,
                cpu_model=str(sess_row["cpu_model"]) if sess_row else None,
                ram_total_bytes=int(sess_row["ram_total_bytes"]) if sess_row else None,
            )
        except Exception as exc:
            return DatabaseStatusInfo(
                available=False,
                db_path=str(self.db_path),
                error=f"{type(exc).__name__}: {exc}",
            )
        finally:
            conn.close()

    def get_cpu_ram_history(
        self,
        *,
        period_seconds: int | None = None,
        start_ns: int | None = None,
        end_ns: int | None = None,
        reference_ns: int | None = None,
        anchor_to_latest: bool = True,
        max_points: int = 300,
    ) -> list[CpuRamPoint]:
        conn = self._connect_ro()
        try:
            eff_start, eff_end = self._resolve_time_bounds(
                conn,
                period_seconds=period_seconds,
                start_ns=start_ns,
                end_ns=end_ns,
                reference_ns=reference_ns,
                anchor_to_latest=anchor_to_latest,
            )
            clauses: list[str] = []
            disk_clauses: list[str] = []
            disk_params: list[Any] = []
            sample_params: list[Any] = []
            if eff_start is not None:
                clauses.append("s.timestamp_ns >= ?")
                disk_clauses.append("timestamp_ns >= ?")
                disk_params.append(eff_start)
                sample_params.append(eff_start)
            if eff_end is not None:
                clauses.append("s.timestamp_ns <= ?")
                disk_clauses.append("timestamp_ns <= ?")
                disk_params.append(eff_end)
                sample_params.append(eff_end)
            where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            disk_where_sql = f"WHERE {' AND '.join(disk_clauses)}" if disk_clauses else ""
            params = [*disk_params, *sample_params]

            rows = conn.execute(
                f"""
                SELECT
                    s.sample_id,
                    s.timestamp_utc,
                    s.timestamp_ns,
                    c.total_percent AS cpu_percent,
                    c.freq_current_mhz AS cpu_freq_mhz,
                    c.temp_c AS cpu_temp_c,
                    c.temp_status AS cpu_temp_status,
                    r.percent AS ram_percent,
                    r.used_bytes AS ram_used_bytes,
                    r.total_bytes AS ram_total_bytes,
                    d.read_sum AS disk_read_bytes_s,
                    d.write_sum AS disk_write_bytes_s,
                    d.busy_max AS disk_busy_percent
                FROM samples s
                LEFT JOIN cpu_metrics c ON c.sample_id = s.sample_id
                LEFT JOIN ram_metrics r ON r.sample_id = s.sample_id
                LEFT JOIN (
                    SELECT
                        sample_id,
                        SUM(read_bytes_s) AS read_sum,
                        SUM(write_bytes_s) AS write_sum,
                        MAX(busy_percent) AS busy_max
                    FROM disk_metrics
                    {disk_where_sql}
                    GROUP BY sample_id
                ) d ON d.sample_id = s.sample_id
                {where_sql}
                ORDER BY s.timestamp_ns ASC, s.sample_id ASC
                """,
                params,
            ).fetchall()

            points = [
                CpuRamPoint(
                    sample_id=int(r["sample_id"]),
                    timestamp_utc=str(r["timestamp_utc"]),
                    timestamp_ns=int(r["timestamp_ns"]),
                    cpu_percent=float(r["cpu_percent"]) if r["cpu_percent"] is not None else None,
                    cpu_freq_mhz=(
                        float(r["cpu_freq_mhz"]) if r["cpu_freq_mhz"] is not None else None
                    ),
                    cpu_temp_c=float(r["cpu_temp_c"]) if r["cpu_temp_c"] is not None else None,
                    cpu_temp_status=(
                        str(r["cpu_temp_status"]) if r["cpu_temp_status"] is not None else None
                    ),
                    ram_percent=float(r["ram_percent"]) if r["ram_percent"] is not None else None,
                    ram_used_bytes=(
                        int(r["ram_used_bytes"]) if r["ram_used_bytes"] is not None else None
                    ),
                    ram_total_bytes=(
                        int(r["ram_total_bytes"]) if r["ram_total_bytes"] is not None else None
                    ),
                    disk_read_bytes_s=(
                        float(r["disk_read_bytes_s"])
                        if r["disk_read_bytes_s"] is not None
                        else None
                    ),
                    disk_write_bytes_s=(
                        float(r["disk_write_bytes_s"])
                        if r["disk_write_bytes_s"] is not None
                        else None
                    ),
                    disk_busy_percent=(
                        float(r["disk_busy_percent"])
                        if r["disk_busy_percent"] is not None
                        else None
                    ),
                )
                for r in rows
            ]
            return _downsample_evenly(points, max_points)
        finally:
            conn.close()

    def get_temperature_history(
        self,
        *,
        period_seconds: int | None = None,
        start_ns: int | None = None,
        end_ns: int | None = None,
        reference_ns: int | None = None,
        anchor_to_latest: bool = True,
        max_points: int = 300,
    ) -> dict[str, list[TemperaturePoint]]:
        """Query temperature history grouped by sensor label, preserving None/status gaps."""
        conn = self._connect_ro()
        try:
            eff_start, eff_end = self._resolve_time_bounds(
                conn,
                period_seconds=period_seconds,
                start_ns=start_ns,
                end_ns=end_ns,
                reference_ns=reference_ns,
                anchor_to_latest=anchor_to_latest,
            )
            clauses = ["LOWER(sr.sensor_type) = 'temperature'"]
            params: list[Any] = []
            if eff_start is not None:
                clauses.append("sr.timestamp_ns >= ?")
                params.append(eff_start)
            if eff_end is not None:
                clauses.append("sr.timestamp_ns <= ?")
                params.append(eff_end)
            where_sql = f"WHERE {' AND '.join(clauses)}"

            rows = conn.execute(
                f"""
                SELECT
                    s.timestamp_utc,
                    sr.timestamp_ns,
                    sr.hardware_name,
                    sr.hardware_type,
                    sr.sensor_name,
                    sr.value,
                    sr.status,
                    sr.source_provider
                FROM sensor_readings sr
                JOIN samples s ON s.sample_id = sr.sample_id
                {where_sql}
                ORDER BY sr.timestamp_ns ASC, sr.id ASC
                """,
                params,
            ).fetchall()

            grouped: dict[str, list[TemperaturePoint]] = {}
            for r in rows:
                label = str(r["sensor_name"])
                pt = TemperaturePoint(
                    timestamp_utc=str(r["timestamp_utc"]),
                    timestamp_ns=int(r["timestamp_ns"]),
                    hardware_name=str(r["hardware_name"]),
                    hardware_type=str(r["hardware_type"]),
                    sensor_name=label,
                    value_c=float(r["value"]) if r["value"] is not None else None,
                    status=str(r["status"]),
                    source_provider=str(r["source_provider"]),
                )
                grouped.setdefault(label, []).append(pt)

            return {k: _downsample_evenly(v, max_points) for k, v in grouped.items()}
        finally:
            conn.close()

    def get_storage_summary(self) -> list[StorageDeviceSummary]:
        """Return latest disk throughput/busy metrics combined with storage temperature readings."""
        conn = self._connect_ro()
        try:
            latest = conn.execute(
                "SELECT sample_id, timestamp_ns FROM samples "
                "ORDER BY timestamp_ns DESC, sample_id DESC LIMIT 1"
            ).fetchone()
            if latest is None:
                return []
            sid = int(latest["sample_id"])
            ts_ns = int(latest["timestamp_ns"])

            disk_rows = conn.execute(
                """
                SELECT device, read_bytes_s, write_bytes_s, busy_percent
                FROM disk_metrics
                WHERE timestamp_ns = ? AND sample_id = ?
                ORDER BY device ASC
                """,
                (ts_ns, sid),
            ).fetchall()

            temp_rows = conn.execute(
                """
                SELECT hardware_name, sensor_name, value, status
                FROM sensor_readings
                WHERE timestamp_ns = ?
                  AND sample_id = ?
                  AND LOWER(sensor_type) = 'temperature'
                  AND (LOWER(hardware_type) LIKE '%storage%' OR LOWER(sensor_name) LIKE '%storage%')
                ORDER BY id ASC
                """,
                (ts_ns, sid),
            ).fetchall()

            summaries: list[StorageDeviceSummary] = [
                StorageDeviceSummary(
                    device=str(r["device"]),
                    read_bytes_s=(
                        float(r["read_bytes_s"]) if r["read_bytes_s"] is not None else None
                    ),
                    write_bytes_s=(
                        float(r["write_bytes_s"]) if r["write_bytes_s"] is not None else None
                    ),
                    busy_percent=(
                        float(r["busy_percent"]) if r["busy_percent"] is not None else None
                    ),
                )
                for r in disk_rows
            ]

            if temp_rows:
                if len(summaries) == 1 and len(temp_rows) == 1:
                    tr = temp_rows[0]
                    summaries[0].temp_c = float(tr["value"]) if tr["value"] is not None else None
                    summaries[0].temp_status = str(tr["status"])
                else:
                    for tr in temp_rows:
                        summaries.append(
                            StorageDeviceSummary(
                                device=str(tr["sensor_name"]),
                                read_bytes_s=None,
                                write_bytes_s=None,
                                busy_percent=None,
                                temp_c=float(tr["value"]) if tr["value"] is not None else None,
                                temp_status=str(tr["status"]),
                            )
                        )
            return summaries
        finally:
            conn.close()

    def _build_gpu_select_projection(self, gpu_cols: set[str]) -> str:
        base = [
            "g.sample_id",
            "s.timestamp_utc",
            "s.timestamp_ns",
            "g.gpu_index",
            "g.name",
            "g.driver_version",
            "g.status",
            "g.util_gpu_percent",
            "g.util_mem_percent",
            "g.vram_total_bytes",
            "g.vram_used_bytes",
            "g.temp_c",
            "g.power_w",
            "g.power_limit_w",
        ]
        for col in _V4_GPU_OPTIONAL_COLS:
            if col in gpu_cols:
                base.append(f"g.{col}")
            else:
                base.append(f"NULL AS {col}")
        return ", ".join(base)

    def get_latest_gpu_adapters(self) -> list[GpuAdapterInfo]:
        """Return latest state of every physical GPU separated by adapter_luid (v4) or gpu_index (v3)."""
        conn = self._connect_ro()
        try:
            gpu_cols = self._table_columns(conn, "gpu_metrics")
            has_v4 = "adapter_luid" in gpu_cols
            projection = self._build_gpu_select_projection(gpu_cols)

            latest = conn.execute(
                """
                SELECT sample_id, timestamp_ns
                FROM gpu_metrics
                ORDER BY timestamp_ns DESC, id DESC
                LIMIT 1
                """
            ).fetchone()
            if latest is None:
                return []
            sid = int(latest["sample_id"])
            ts_ns = int(latest["timestamp_ns"])

            rows = conn.execute(
                f"""
                SELECT {projection}
                FROM gpu_metrics g
                JOIN samples s ON s.sample_id = g.sample_id
                WHERE g.timestamp_ns = ? AND g.sample_id = ?
                ORDER BY g.gpu_index ASC, g.id ASC
                """,
                (ts_ns, sid),
            ).fetchall()

            adapters: list[GpuAdapterInfo] = []
            for r in rows:
                luid = str(r["adapter_luid"]) if r["adapter_luid"] is not None else None
                gpu_idx = int(r["gpu_index"])
                engines_dict = _safe_json_dict(r["engines_json"])
                engines = (
                    {str(k): float(v) for k, v in engines_dict.items() if isinstance(v, (int, float))}
                    if engines_dict is not None
                    else None
                )
                is_legacy = (not has_v4) or (luid is None and r["power_status"] is None)
                adapters.append(
                    GpuAdapterInfo(
                        adapter_key=_resolve_adapter_key(luid, gpu_idx),
                        adapter_luid=luid,
                        gpu_index=gpu_idx,
                        name=str(r["name"]),
                        driver_version=str(r["driver_version"]),
                        status=str(r["status"]),
                        vendor_id=int(r["vendor_id"]) if r["vendor_id"] is not None else None,
                        device_id=int(r["device_id"]) if r["device_id"] is not None else None,
                        gpu_role=str(r["gpu_role"]) if r["gpu_role"] is not None else None,
                        runtime_state=(
                            str(r["runtime_state"]) if r["runtime_state"] is not None else None
                        ),
                        pnp_power_state=(
                            str(r["pnp_power_state"]) if r["pnp_power_state"] is not None else None
                        ),
                        pnp_power_semantics=(
                            str(r["pnp_power_semantics"])
                            if r["pnp_power_semantics"] is not None
                            else None
                        ),
                        util_gpu_percent=(
                            float(r["util_gpu_percent"])
                            if r["util_gpu_percent"] is not None
                            else None
                        ),
                        util_mem_percent=(
                            float(r["util_mem_percent"])
                            if r["util_mem_percent"] is not None
                            else None
                        ),
                        vram_used_bytes=(
                            int(r["vram_used_bytes"]) if r["vram_used_bytes"] is not None else None
                        ),
                        vram_total_bytes=(
                            int(r["vram_total_bytes"])
                            if r["vram_total_bytes"] is not None
                            else None
                        ),
                        shared_mem_used_bytes=(
                            int(r["shared_mem_used_bytes"])
                            if r["shared_mem_used_bytes"] is not None
                            else None
                        ),
                        shared_mem_total_bytes=(
                            int(r["shared_mem_total_bytes"])
                            if r["shared_mem_total_bytes"] is not None
                            else None
                        ),
                        temp_c=float(r["temp_c"]) if r["temp_c"] is not None else None,
                        power_w=float(r["power_w"]) if r["power_w"] is not None else None,
                        power_limit_w=(
                            float(r["power_limit_w"]) if r["power_limit_w"] is not None else None
                        ),
                        raw_power_mw=(
                            int(r["raw_power_mw"]) if r["raw_power_mw"] is not None else None
                        ),
                        power_status=(
                            str(r["power_status"]) if r["power_status"] is not None else None
                        ),
                        power_anomaly_reason=(
                            str(r["power_anomaly_reason"])
                            if r["power_anomaly_reason"] is not None
                            else None
                        ),
                        nvml_authorized=_parse_bool_col(r["nvml_authorized"]),
                        pstate=int(r["pstate"]) if r["pstate"] is not None else None,
                        engines=engines,
                        timestamp_utc=str(r["timestamp_utc"]),
                        timestamp_ns=int(r["timestamp_ns"]),
                        is_legacy_v3=is_legacy,
                    )
                )
            return adapters
        finally:
            conn.close()

    def get_gpu_history_by_adapter(
        self,
        *,
        period_seconds: int | None = None,
        start_ns: int | None = None,
        end_ns: int | None = None,
        reference_ns: int | None = None,
        anchor_to_latest: bool = True,
        adapter_luid: str | None = None,
        max_points: int = 300,
    ) -> dict[str, list[GpuHistoryPoint]]:
        """Query GPU time series strictly grouped by adapter_luid (or legacy_gpu_N on v3)."""
        conn = self._connect_ro()
        try:
            gpu_cols = self._table_columns(conn, "gpu_metrics")
            has_v4 = "adapter_luid" in gpu_cols
            projection = self._build_gpu_select_projection(gpu_cols)

            eff_start, eff_end = self._resolve_time_bounds(
                conn,
                period_seconds=period_seconds,
                start_ns=start_ns,
                end_ns=end_ns,
                reference_ns=reference_ns,
                anchor_to_latest=anchor_to_latest,
            )
            clauses: list[str] = []
            params: list[Any] = []
            if eff_start is not None:
                clauses.append("g.timestamp_ns >= ?")
                params.append(eff_start)
            if eff_end is not None:
                clauses.append("g.timestamp_ns <= ?")
                params.append(eff_end)
            if adapter_luid is not None:
                if has_v4:
                    clauses.append("g.adapter_luid = ?")
                    params.append(adapter_luid)
                else:
                    return {}
            where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

            rows = conn.execute(
                f"""
                SELECT {projection}
                FROM gpu_metrics g
                JOIN samples s ON s.sample_id = g.sample_id
                {where_sql}
                ORDER BY g.timestamp_ns ASC, g.sample_id ASC, g.gpu_index ASC
                """,
                params,
            ).fetchall()

            grouped: dict[str, list[GpuHistoryPoint]] = {}
            for r in rows:
                luid = str(r["adapter_luid"]) if r["adapter_luid"] is not None else None
                gpu_idx = int(r["gpu_index"])
                key = _resolve_adapter_key(luid, gpu_idx)
                is_legacy = (not has_v4) or (luid is None and r["power_status"] is None)
                pt = GpuHistoryPoint(
                    sample_id=int(r["sample_id"]),
                    timestamp_utc=str(r["timestamp_utc"]),
                    timestamp_ns=int(r["timestamp_ns"]),
                    adapter_key=key,
                    adapter_luid=luid,
                    gpu_index=gpu_idx,
                    name=str(r["name"]),
                    gpu_role=str(r["gpu_role"]) if r["gpu_role"] is not None else None,
                    status=str(r["status"]),
                    runtime_state=(
                        str(r["runtime_state"]) if r["runtime_state"] is not None else None
                    ),
                    util_gpu_percent=(
                        float(r["util_gpu_percent"])
                        if r["util_gpu_percent"] is not None
                        else None
                    ),
                    temp_c=float(r["temp_c"]) if r["temp_c"] is not None else None,
                    vram_used_bytes=(
                        int(r["vram_used_bytes"]) if r["vram_used_bytes"] is not None else None
                    ),
                    vram_total_bytes=(
                        int(r["vram_total_bytes"]) if r["vram_total_bytes"] is not None else None
                    ),
                    shared_mem_used_bytes=(
                        int(r["shared_mem_used_bytes"])
                        if r["shared_mem_used_bytes"] is not None
                        else None
                    ),
                    shared_mem_total_bytes=(
                        int(r["shared_mem_total_bytes"])
                        if r["shared_mem_total_bytes"] is not None
                        else None
                    ),
                    power_w=float(r["power_w"]) if r["power_w"] is not None else None,
                    raw_power_mw=int(r["raw_power_mw"]) if r["raw_power_mw"] is not None else None,
                    power_status=(
                        str(r["power_status"]) if r["power_status"] is not None else None
                    ),
                    power_anomaly_reason=(
                        str(r["power_anomaly_reason"])
                        if r["power_anomaly_reason"] is not None
                        else None
                    ),
                    nvml_authorized=_parse_bool_col(r["nvml_authorized"]),
                    pstate=int(r["pstate"]) if r["pstate"] is not None else None,
                    is_legacy_v3=is_legacy,
                )
                grouped.setdefault(key, []).append(pt)

            return {k: _downsample_evenly(v, max_points) for k, v in grouped.items()}
        finally:
            conn.close()

    def get_top_processes(
        self,
        *,
        limit: int = 15,
        sort_by: str = "cpu",
        adapter_luid: str | None = None,
    ) -> list[ProcessUsageRow]:
        """Query top resource-consuming processes from latest snapshot without exposing PIDs/paths.

        Per-adapter GPU metrics are preserved per ``adapter_luid`` and NEVER summed across GPUs.
        """
        conn = self._connect_ro()
        try:
            proc_cols = self._table_columns(conn, "process_snapshots")
            has_adapter_json = "gpu_usage_by_adapter_json" in proc_cols
            adapter_col_sql = (
                "gpu_usage_by_adapter_json"
                if has_adapter_json
                else "NULL AS gpu_usage_by_adapter_json"
            )

            latest = conn.execute(
                """
                SELECT sample_id, timestamp_ns
                FROM process_snapshots
                ORDER BY timestamp_ns DESC, id DESC
                LIMIT 1
                """
            ).fetchone()
            if latest is None:
                return []
            sid = int(latest["sample_id"])
            ts_ns = int(latest["timestamp_ns"])

            rows = conn.execute(
                f"""
                SELECT
                    name,
                    cpu_percent,
                    ram_rss_bytes,
                    disk_read_bytes_s,
                    disk_write_bytes_s,
                    gpu_vram_bytes,
                    gpu_util_percent,
                    is_active,
                    {adapter_col_sql}
                FROM process_snapshots
                WHERE timestamp_ns = ? AND sample_id = ?
                """,
                (ts_ns, sid),
            ).fetchall()

            out: list[ProcessUsageRow] = []
            for r in rows:
                by_adapter = _parse_process_gpu_breakdown(r["gpu_usage_by_adapter_json"])
                if adapter_luid is not None:
                    if adapter_luid not in by_adapter:
                        continue
                    ad_entry = by_adapter[adapter_luid]
                    gpu_util = ad_entry.peak_util_percent
                    gpu_vram = ad_entry.dedicated_vram_bytes
                    filtered_map = {adapter_luid: ad_entry}
                else:
                    gpu_util = (
                        float(r["gpu_util_percent"]) if r["gpu_util_percent"] is not None else None
                    )
                    gpu_vram = (
                        int(r["gpu_vram_bytes"]) if r["gpu_vram_bytes"] is not None else None
                    )
                    filtered_map = by_adapter

                out.append(
                    ProcessUsageRow(
                        name=str(r["name"]),
                        cpu_percent=float(r["cpu_percent"]),
                        ram_rss_bytes=int(r["ram_rss_bytes"]),
                        disk_read_bytes_s=float(r["disk_read_bytes_s"]),
                        disk_write_bytes_s=float(r["disk_write_bytes_s"]),
                        gpu_util_percent=gpu_util,
                        gpu_vram_bytes=gpu_vram,
                        gpu_by_adapter=filtered_map,
                        is_active=bool(int(r["is_active"])),
                    )
                )

            if sort_by == "ram":
                out.sort(key=lambda p: (p.ram_rss_bytes, p.cpu_percent), reverse=True)
            elif sort_by == "disk":
                out.sort(
                    key=lambda p: (p.disk_read_bytes_s + p.disk_write_bytes_s, p.cpu_percent),
                    reverse=True,
                )
            elif sort_by == "gpu":
                out.sort(
                    key=lambda p: (
                        p.gpu_util_percent if p.gpu_util_percent is not None else -1.0,
                        p.gpu_vram_bytes if p.gpu_vram_bytes is not None else -1,
                        p.cpu_percent,
                    ),
                    reverse=True,
                )
            else:
                out.sort(key=lambda p: (p.cpu_percent, p.ram_rss_bytes), reverse=True)

            return out[: max(1, int(limit))]
        finally:
            conn.close()
