"""Passive WDDM PDH GPU collector keyed by canonical Adapter LUID, engine, and PID.

Design invariants (Stage 4.7 / Etapa 2B):
- Consumes physical adapter topology from ``engine.gpu_topology`` (DXGI + PnP) and
  correlates WDDM PDH instances strictly by canonical lowercase ``adapter_luid``.
- Uses Win32 ``pdh.dll`` with ``PdhAddEnglishCounterW`` (locale-independent on PT-BR
  and non-English Windows) and ``PdhGetFormattedCounterArrayW``.
- Strictly passive (zero-wake): never calls NVML, IGCL, Level Zero, or D3D device APIs.
- Keeps Intel iGPU and NVIDIA dGPU completely isolated:
  - Per-adapter engines are preserved individually by ``(phys, eng, engtype)`` and
    by ``engine_type``; distinct engine types are NEVER summed together.
  - Per-process metrics are keyed strictly by ``(pid, adapter_luid)``.
  - Shared system memory is NEVER treated as dedicated VRAM.
  - Differentiates zero observed activity (``AVAILABLE`` + ``has_observed_activity=False``)
    from warm-up (``WARMING_UP``), missing telemetry (``NO_DATA``/``UNAVAILABLE``), and
    PDH API errors (``ERROR``).
"""

from __future__ import annotations

import ctypes
import math
import re
import time
from collections.abc import Sequence
from ctypes import wintypes
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol

from engine.gpu_topology import (
    GpuTopologySnapshot,
    PhysicalGpuAdapter,
    discover_gpu_topology,
    format_luid,
)

# Win32 PDH constants
PDH_CSTATUS_VALID_DATA = 0x00000000
PDH_CSTATUS_NEW_DATA = 0x00000001
PDH_MORE_DATA = 0x800007D2
PDH_NO_DATA = 0x800007D5
PDH_FMT_DOUBLE = 0x00000200
PDH_FMT_LARGE = 0x00000400

# Canonical English WDDM GPU counter paths (used via PdhAddEnglishCounterW)
COUNTER_GPU_ENGINE_UTIL = r"\GPU Engine(*)\Utilization Percentage"
COUNTER_ADAPTER_DEDICATED = r"\GPU Adapter Memory(*)\Dedicated Usage"
COUNTER_ADAPTER_SHARED = r"\GPU Adapter Memory(*)\Shared Usage"
COUNTER_ADAPTER_COMMITTED = r"\GPU Adapter Memory(*)\Total Committed"
COUNTER_ADAPTER_LOCAL = r"\GPU Local Adapter Memory(*)\Local Usage"
COUNTER_PROC_DEDICATED = r"\GPU Process Memory(*)\Dedicated Usage"
COUNTER_PROC_SHARED = r"\GPU Process Memory(*)\Shared Usage"
COUNTER_PROC_COMMITTED = r"\GPU Process Memory(*)\Total Committed"

ALL_WDDM_GPU_COUNTERS: tuple[tuple[str, int], ...] = (
    (COUNTER_GPU_ENGINE_UTIL, PDH_FMT_DOUBLE),
    (COUNTER_ADAPTER_DEDICATED, PDH_FMT_LARGE),
    (COUNTER_ADAPTER_SHARED, PDH_FMT_LARGE),
    (COUNTER_ADAPTER_COMMITTED, PDH_FMT_LARGE),
    (COUNTER_ADAPTER_LOCAL, PDH_FMT_LARGE),
    (COUNTER_PROC_DEDICATED, PDH_FMT_LARGE),
    (COUNTER_PROC_SHARED, PDH_FMT_LARGE),
    (COUNTER_PROC_COMMITTED, PDH_FMT_LARGE),
)

_GPU_ENGINE_RE = re.compile(
    r"^pid_(?P<pid>\d+)_luid_0x(?P<hi>[0-9A-Fa-f]+)_0x(?P<lo>[0-9A-Fa-f]+)"
    r"_phys_(?P<phys>\d+)_eng_(?P<eng>\d+)_engtype_(?P<engtype>.*)$",
    re.IGNORECASE,
)
_GPU_ADAPTER_MEM_RE = re.compile(
    r"^luid_0x(?P<hi>[0-9A-Fa-f]+)_0x(?P<lo>[0-9A-Fa-f]+)_phys_(?P<phys>\d+)"
    r"(?:_part_(?P<part>\d+))?$",
    re.IGNORECASE,
)
_GPU_PROC_MEM_RE = re.compile(
    r"^pid_(?P<pid>\d+)_luid_0x(?P<hi>[0-9A-Fa-f]+)_0x(?P<lo>[0-9A-Fa-f]+)"
    r"_phys_(?P<phys>\d+)$",
    re.IGNORECASE,
)


class PdhTelemetryStatus(StrEnum):
    """Explicit telemetry availability state distinguishing zero activity from missing data."""

    AVAILABLE = "available"
    WARMING_UP = "warming_up"
    NO_DATA = "no_data"
    UNAVAILABLE = "unavailable"
    ERROR = "error"


class _PDH_FMT_COUNTERVALUE_UNION(ctypes.Union):
    _fields_ = [
        ("longValue", ctypes.c_long),
        ("doubleValue", ctypes.c_double),
        ("largeValue", ctypes.c_longlong),
        ("AnsiStringValue", ctypes.c_char_p),
        ("WideStringValue", ctypes.c_wchar_p),
    ]


class _PDH_FMT_COUNTERVALUE(ctypes.Structure):
    _fields_ = [
        ("CStatus", wintypes.DWORD),
        ("value", _PDH_FMT_COUNTERVALUE_UNION),
    ]


class _PDH_FMT_COUNTERVALUE_ITEM_W(ctypes.Structure):
    _fields_ = [
        ("szName", wintypes.LPWSTR),
        ("FmtValue", _PDH_FMT_COUNTERVALUE),
    ]


@dataclass(slots=True)
class RawPdhCounterItem:
    """Raw formatted counter array element returned by PDH."""

    instance_name: str
    value: float | int
    cstatus: int = PDH_CSTATUS_VALID_DATA


@dataclass(slots=True)
class ParsedGpuEngineInstance:
    """Parsed identity of a ``\\GPU Engine(*)`` PDH instance."""

    raw_name: str
    pid: int
    adapter_luid: str
    phys_index: int
    engine_index: int
    engine_type: str
    raw_engine_type: str


@dataclass(slots=True)
class ParsedGpuAdapterMemoryInstance:
    """Parsed identity of a ``\\GPU Adapter Memory(*)`` or ``\\GPU Local Adapter Memory(*)`` instance."""

    raw_name: str
    adapter_luid: str
    phys_index: int
    part_index: int | None = None


@dataclass(slots=True)
class ParsedGpuProcessMemoryInstance:
    """Parsed identity of a ``\\GPU Process Memory(*)`` PDH instance."""

    raw_name: str
    pid: int
    adapter_luid: str
    phys_index: int


@dataclass(slots=True)
class GpuEngineReading:
    """Per-hardware-engine WDDM utilization reading on a single physical GPU adapter."""

    phys_index: int
    engine_index: int
    engine_type: str
    raw_engine_type: str
    utilization_percent: float
    raw_utilization_sum_percent: float
    active_pid_count: int
    sample_count: int
    invalid_sample_count: int = 0


@dataclass(slots=True)
class GpuProcessUsage:
    """Per-(PID, Adapter LUID) WDDM utilization and memory breakdown (never mixed across GPUs)."""

    pid: int
    adapter_luid: str
    engine_utilization_by_type: dict[str, float] = field(default_factory=dict)
    engine_utilization_by_node: dict[str, float] = field(default_factory=dict)
    peak_engine_utilization_percent: float | None = None
    dedicated_memory_bytes: int | None = None
    shared_memory_bytes: int | None = None
    total_committed_bytes: int | None = None
    engine_status: PdhTelemetryStatus = PdhTelemetryStatus.NO_DATA
    memory_status: PdhTelemetryStatus = PdhTelemetryStatus.NO_DATA


@dataclass(slots=True)
class GpuAdapterMemorySnapshot:
    """Per-adapter memory usage keeping dedicated VRAM strictly separate from shared RAM."""

    status: PdhTelemetryStatus
    dedicated_usage_bytes: int | None = None
    shared_usage_bytes: int | None = None
    total_committed_bytes: int | None = None
    local_usage_bytes: int | None = None
    dedicated_limit_bytes: int | None = None
    shared_limit_bytes: int | None = None
    missing_counters: list[str] = field(default_factory=list)
    invalid_counters: list[str] = field(default_factory=list)


@dataclass(slots=True)
class GpuAdapterPdhSnapshot:
    """Passive WDDM PDH snapshot for one physical GPU adapter identified by Adapter LUID.

    Aggregation note:
    - ``engines`` and ``utilization_by_engine_type`` preserve each engine type independently
      (distinct engine types are NEVER summed together).
    - ``peak_engine_utilization_percent`` follows Windows Task Manager semantics: the
      maximum utilization across individual engine types on this adapter only.
    """

    adapter_luid: str
    dxgi_index: int
    vendor_id: int
    vendor_name: str
    model_name: str
    gpu_role: str
    engine_status: PdhTelemetryStatus
    has_observed_activity: bool
    engines: list[GpuEngineReading] = field(default_factory=list)
    utilization_by_engine_type: dict[str, float] = field(default_factory=dict)
    peak_engine_utilization_percent: float | None = None
    peak_engine_type: str | None = None
    memory: GpuAdapterMemorySnapshot = field(
        default_factory=lambda: GpuAdapterMemorySnapshot(status=PdhTelemetryStatus.NO_DATA)
    )
    processes: dict[tuple[int, str], GpuProcessUsage] = field(default_factory=dict)
    valid_engine_samples: int = 0
    invalid_engine_samples: int = 0
    warnings: list[str] = field(default_factory=list)


@dataclass(slots=True)
class GpuPdhCollectionResult:
    """Complete passive WDDM PDH snapshot across all physical GPU adapters."""

    timestamp_monotonic_s: float
    collect_duration_ms: float
    is_rate_ready: bool
    adapters: dict[str, GpuAdapterPdhSnapshot] = field(default_factory=dict)
    unmatched_luids: list[str] = field(default_factory=list)
    unparsed_instances: list[str] = field(default_factory=list)
    counter_errors: dict[str, int] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


class PdhBackendProtocol(Protocol):
    """Injectable low-level PDH backend protocol for offline unit testing."""

    def open(self) -> tuple[bool, dict[str, int], list[str]]: ...

    def collect_raw(
        self,
    ) -> tuple[dict[str, list[RawPdhCounterItem]], dict[str, int], list[str]]: ...

    def close(self) -> None: ...


def is_valid_pdh_cstatus(cstatus: int) -> bool:
    """Return True iff PDH CStatus indicates valid formatted data."""
    return int(cstatus) in (PDH_CSTATUS_VALID_DATA, PDH_CSTATUS_NEW_DATA)


def _is_valid_numeric(val: float | int) -> bool:
    if isinstance(val, bool):
        return False
    if isinstance(val, float) and (math.isnan(val) or math.isinf(val)):
        return False
    return val >= 0


def parse_gpu_engine_instance(instance_name: str) -> ParsedGpuEngineInstance | None:
    """Parse ``pid_<PID>_luid_0x<HI>_0x<LO>_phys_<P>_eng_<E>_engtype_<TYPE>``."""
    m = _GPU_ENGINE_RE.match((instance_name or "").strip())
    if not m:
        return None
    hi = int(m.group("hi"), 16)
    lo = int(m.group("lo"), 16)
    raw_type = m.group("engtype").strip()
    norm_type = raw_type if raw_type else "Unnamed"
    return ParsedGpuEngineInstance(
        raw_name=instance_name,
        pid=int(m.group("pid")),
        adapter_luid=format_luid(hi, lo),
        phys_index=int(m.group("phys")),
        engine_index=int(m.group("eng")),
        engine_type=norm_type,
        raw_engine_type=raw_type,
    )


def parse_gpu_adapter_memory_instance(instance_name: str) -> ParsedGpuAdapterMemoryInstance | None:
    """Parse ``luid_0x<HI>_0x<LO>_phys_<P>[_part_<PART>]``."""
    m = _GPU_ADAPTER_MEM_RE.match((instance_name or "").strip())
    if not m:
        return None
    hi = int(m.group("hi"), 16)
    lo = int(m.group("lo"), 16)
    part_s = m.group("part")
    return ParsedGpuAdapterMemoryInstance(
        raw_name=instance_name,
        adapter_luid=format_luid(hi, lo),
        phys_index=int(m.group("phys")),
        part_index=int(part_s) if part_s is not None else None,
    )


def parse_gpu_process_memory_instance(instance_name: str) -> ParsedGpuProcessMemoryInstance | None:
    """Parse ``pid_<PID>_luid_0x<HI>_0x<LO>_phys_<P>``."""
    m = _GPU_PROC_MEM_RE.match((instance_name or "").strip())
    if not m:
        return None
    hi = int(m.group("hi"), 16)
    lo = int(m.group("lo"), 16)
    return ParsedGpuProcessMemoryInstance(
        raw_name=instance_name,
        pid=int(m.group("pid")),
        adapter_luid=format_luid(hi, lo),
        phys_index=int(m.group("phys")),
    )


def aggregate_gpu_pdh_snapshot(
    topology_adapters: Sequence[PhysicalGpuAdapter],
    raw_arrays: dict[str, list[RawPdhCounterItem]],
    *,
    is_rate_ready: bool,
    counter_errors: dict[str, int] | None = None,
    errors: Sequence[str] = (),
    collect_duration_ms: float = 0.0,
    timestamp_monotonic_s: float | None = None,
) -> GpuPdhCollectionResult:
    """Pure, hardware-free aggregator mapping raw PDH arrays strictly by canonical Adapter LUID."""
    ts = time.monotonic() if timestamp_monotonic_s is None else float(timestamp_monotonic_s)
    c_errors = dict(counter_errors or {})
    out_errors = list(errors)
    unmatched_set: set[str] = set()
    unparsed: list[str] = []

    known_luids = {ad.adapter_luid for ad in topology_adapters}
    adapter_snaps: dict[str, GpuAdapterPdhSnapshot] = {}
    for ad in topology_adapters:
        adapter_snaps[ad.adapter_luid] = GpuAdapterPdhSnapshot(
            adapter_luid=ad.adapter_luid,
            dxgi_index=ad.dxgi.dxgi_index,
            vendor_id=ad.dxgi.vendor_id,
            vendor_name=ad.dxgi.vendor_name,
            model_name=ad.dxgi.description,
            gpu_role=ad.dxgi.gpu_role,
            engine_status=PdhTelemetryStatus.WARMING_UP if not is_rate_ready else PdhTelemetryStatus.NO_DATA,
            has_observed_activity=False,
            memory=GpuAdapterMemorySnapshot(
                status=PdhTelemetryStatus.NO_DATA,
                dedicated_limit_bytes=ad.dxgi.dedicated_vram_bytes,
                shared_limit_bytes=ad.dxgi.shared_system_bytes,
            ),
        )

    # --- 1. GPU Engine Utilization (rate counter; requires >= 2 samples) ---
    engine_err = c_errors.get(COUNTER_GPU_ENGINE_UTIL, 0)
    # Per-adapter accumulator: luid -> (phys, eng, engtype, raw_engtype) -> stats
    node_acc: dict[str, dict[tuple[int, int, str, str], dict[str, Any]]] = {
        luid: {} for luid in known_luids
    }
    proc_engine_acc: dict[tuple[int, str], dict[str, float]] = {}
    proc_node_acc: dict[tuple[int, str], dict[str, float]] = {}

    for item in raw_arrays.get(COUNTER_GPU_ENGINE_UTIL, []):
        parsed = parse_gpu_engine_instance(item.instance_name)
        if parsed is None:
            unparsed.append(f"{COUNTER_GPU_ENGINE_UTIL}:{item.instance_name}")
            continue
        if parsed.adapter_luid not in known_luids:
            unmatched_set.add(parsed.adapter_luid)
            continue

        snap = adapter_snaps[parsed.adapter_luid]
        node_key = (parsed.phys_index, parsed.engine_index, parsed.engine_type, parsed.raw_engine_type)
        bucket = node_acc[parsed.adapter_luid].setdefault(
            node_key,
            {"raw_sum": 0.0, "active_pids": set(), "valid": 0, "invalid": 0},
        )
        if not is_rate_ready:
            continue

        if is_valid_pdh_cstatus(item.cstatus) and _is_valid_numeric(item.value):
            val = float(item.value)
            bucket["raw_sum"] += val
            bucket["valid"] += 1
            snap.valid_engine_samples += 1
            if val > 0.0:
                bucket["active_pids"].add(parsed.pid)

            pk = (parsed.pid, parsed.adapter_luid)
            et_map = proc_engine_acc.setdefault(pk, {})
            # Same engine type can have multiple hardware nodes (e.g. Copy eng_1 + Copy eng_2);
            # sum per-type within the same (pid, adapter_luid), never across different types.
            et_map[parsed.engine_type] = et_map.get(parsed.engine_type, 0.0) + val
            node_label = f"phys{parsed.phys_index}_eng{parsed.engine_index}_{parsed.engine_type}"
            proc_node_acc.setdefault(pk, {})[node_label] = val
        else:
            bucket["invalid"] += 1
            snap.invalid_engine_samples += 1

    for luid, snap in adapter_snaps.items():
        if engine_err != 0 and engine_err != PDH_NO_DATA:
            snap.engine_status = PdhTelemetryStatus.ERROR
            snap.warnings.append(f"gpu_engine_counter_error pdh=0x{engine_err:08X}")
            continue
        if not is_rate_ready:
            snap.engine_status = PdhTelemetryStatus.WARMING_UP
            continue

        nodes = node_acc[luid]
        if not nodes:
            snap.engine_status = PdhTelemetryStatus.NO_DATA
            continue
        if snap.valid_engine_samples == 0:
            snap.engine_status = PdhTelemetryStatus.ERROR
            snap.warnings.append(
                f"gpu_engine_all_samples_invalid invalid={snap.invalid_engine_samples}"
            )
            continue

        snap.engine_status = PdhTelemetryStatus.AVAILABLE
        # Build per-node readings and per-engine-type aggregation (max across sibling nodes
        # of the same type; NEVER summing distinct engine types such as 3D + Copy + VideoDecode).
        type_peak: dict[str, float] = {}
        readings: list[GpuEngineReading] = []
        for (phys, eng, etype, raw_etype), b in sorted(nodes.items()):
            raw_sum = round(float(b["raw_sum"]), 3)
            clamped = round(min(100.0, max(0.0, raw_sum)), 3)
            readings.append(
                GpuEngineReading(
                    phys_index=phys,
                    engine_index=eng,
                    engine_type=etype,
                    raw_engine_type=raw_etype,
                    utilization_percent=clamped,
                    raw_utilization_sum_percent=raw_sum,
                    active_pid_count=len(b["active_pids"]),
                    sample_count=int(b["valid"]),
                    invalid_sample_count=int(b["invalid"]),
                )
            )
            prev = type_peak.get(etype, -1.0)
            if clamped > prev:
                type_peak[etype] = clamped

        snap.engines = readings
        snap.utilization_by_engine_type = dict(sorted(type_peak.items()))
        if type_peak:
            peak_type, peak_val = max(type_peak.items(), key=lambda kv: kv[1])
            snap.peak_engine_utilization_percent = peak_val
            snap.peak_engine_type = peak_type
            snap.has_observed_activity = peak_val > 0.0

    # --- 2. GPU Adapter Memory (Dedicated vs Shared vs Committed vs Local kept strictly separate) ---
    mem_counter_specs = (
        (COUNTER_ADAPTER_DEDICATED, "dedicated_usage_bytes"),
        (COUNTER_ADAPTER_SHARED, "shared_usage_bytes"),
        (COUNTER_ADAPTER_COMMITTED, "total_committed_bytes"),
        (COUNTER_ADAPTER_LOCAL, "local_usage_bytes"),
    )
    mem_values: dict[str, dict[str, int]] = {luid: {} for luid in known_luids}
    mem_invalid: dict[str, set[str]] = {luid: set() for luid in known_luids}

    for path, field_name in mem_counter_specs:
        for item in raw_arrays.get(path, []):
            parsed_m = parse_gpu_adapter_memory_instance(item.instance_name)
            if parsed_m is None:
                unparsed.append(f"{path}:{item.instance_name}")
                continue
            if parsed_m.adapter_luid not in known_luids:
                unmatched_set.add(parsed_m.adapter_luid)
                continue
            if is_valid_pdh_cstatus(item.cstatus) and _is_valid_numeric(item.value):
                # Multiple partitions/physical nodes on same LUID accumulate cleanly
                cur = mem_values[parsed_m.adapter_luid].get(field_name, 0)
                mem_values[parsed_m.adapter_luid][field_name] = cur + int(item.value)
            else:
                mem_invalid[parsed_m.adapter_luid].add(field_name)

    for luid, snap in adapter_snaps.items():
        mvals = mem_values[luid]
        minv = mem_invalid[luid]
        mem = snap.memory
        mem.dedicated_usage_bytes = mvals.get("dedicated_usage_bytes")
        mem.shared_usage_bytes = mvals.get("shared_usage_bytes")
        mem.total_committed_bytes = mvals.get("total_committed_bytes")
        mem.local_usage_bytes = mvals.get("local_usage_bytes")
        mem.invalid_counters = sorted(minv)

        missing: list[str] = []
        had_counter_err = False
        for path, field_name in mem_counter_specs:
            err_rc = c_errors.get(path, 0)
            if err_rc != 0 and err_rc != PDH_NO_DATA:
                had_counter_err = True
                missing.append(f"{field_name}(err=0x{err_rc:08X})")
            elif field_name not in mvals and field_name not in minv:
                missing.append(field_name)
        mem.missing_counters = missing

        if mvals:
            mem.status = PdhTelemetryStatus.AVAILABLE
        elif had_counter_err or minv:
            mem.status = PdhTelemetryStatus.ERROR
        else:
            mem.status = PdhTelemetryStatus.NO_DATA

    # --- 3. GPU Process Memory keyed strictly by (PID, Adapter LUID) ---
    proc_mem_specs = (
        (COUNTER_PROC_DEDICATED, "dedicated"),
        (COUNTER_PROC_SHARED, "shared"),
        (COUNTER_PROC_COMMITTED, "committed"),
    )
    proc_mem_acc: dict[tuple[int, str], dict[str, int]] = {}
    proc_mem_invalid: set[tuple[int, str]] = set()

    for path, key in proc_mem_specs:
        for item in raw_arrays.get(path, []):
            parsed_pm = parse_gpu_process_memory_instance(item.instance_name)
            if parsed_pm is None:
                unparsed.append(f"{path}:{item.instance_name}")
                continue
            if parsed_pm.adapter_luid not in known_luids:
                unmatched_set.add(parsed_pm.adapter_luid)
                continue
            pk = (parsed_pm.pid, parsed_pm.adapter_luid)
            if is_valid_pdh_cstatus(item.cstatus) and _is_valid_numeric(item.value):
                pm = proc_mem_acc.setdefault(pk, {})
                pm[key] = pm.get(key, 0) + int(item.value)
            else:
                proc_mem_invalid.add(pk)

    all_proc_keys = set(proc_engine_acc.keys()) | set(proc_mem_acc.keys()) | proc_mem_invalid
    for pid, luid in sorted(all_proc_keys):
        snap = adapter_snaps[luid]
        et_map = {k: round(v, 3) for k, v in sorted(proc_engine_acc.get((pid, luid), {}).items())}
        node_map = {k: round(v, 3) for k, v in sorted(proc_node_acc.get((pid, luid), {}).items())}
        peak_u = max(et_map.values()) if et_map else None
        pm = proc_mem_acc.get((pid, luid), {})

        if et_map:
            eng_st = PdhTelemetryStatus.AVAILABLE
        elif not is_rate_ready:
            eng_st = PdhTelemetryStatus.WARMING_UP
        else:
            eng_st = PdhTelemetryStatus.NO_DATA

        if pm:
            mem_st = PdhTelemetryStatus.AVAILABLE
        elif (pid, luid) in proc_mem_invalid:
            mem_st = PdhTelemetryStatus.ERROR
        else:
            mem_st = PdhTelemetryStatus.NO_DATA

        snap.processes[(pid, luid)] = GpuProcessUsage(
            pid=pid,
            adapter_luid=luid,
            engine_utilization_by_type=et_map,
            engine_utilization_by_node=node_map,
            peak_engine_utilization_percent=peak_u,
            dedicated_memory_bytes=pm.get("dedicated"),
            shared_memory_bytes=pm.get("shared"),
            total_committed_bytes=pm.get("committed"),
            engine_status=eng_st,
            memory_status=mem_st,
        )

    return GpuPdhCollectionResult(
        timestamp_monotonic_s=ts,
        collect_duration_ms=round(float(collect_duration_ms), 3),
        is_rate_ready=bool(is_rate_ready),
        adapters=adapter_snaps,
        unmatched_luids=sorted(unmatched_set),
        unparsed_instances=unparsed,
        counter_errors=c_errors,
        errors=out_errors,
    )


class Win32PdhBackend:
    """Native Win32 pdh.dll backend using PdhAddEnglishCounterW + PdhGetFormattedCounterArrayW."""

    def __init__(self, *, pdh_dll: Any = None) -> None:
        self._pdh_dll_override = pdh_dll
        self._pdh: Any = None
        self._query_handle: ctypes.c_void_p | None = None
        self._counter_handles: dict[str, tuple[ctypes.c_void_p, int]] = {}
        self._add_errors: dict[str, int] = {}

    def open(self) -> tuple[bool, dict[str, int], list[str]]:
        errors: list[str] = []
        self._add_errors = {}
        self._counter_handles = {}
        try:
            pdh = self._pdh_dll_override if self._pdh_dll_override is not None else ctypes.WinDLL("pdh")
        except OSError as exc:
            return False, {}, [f"pdh_load_failed: {exc}"]

        try:
            pdh.PdhOpenQueryW.argtypes = [wintypes.LPCWSTR, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
            pdh.PdhOpenQueryW.restype = wintypes.DWORD
            pdh.PdhAddEnglishCounterW.argtypes = [
                ctypes.c_void_p,
                wintypes.LPCWSTR,
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_void_p),
            ]
            pdh.PdhAddEnglishCounterW.restype = wintypes.DWORD
            pdh.PdhCollectQueryData.argtypes = [ctypes.c_void_p]
            pdh.PdhCollectQueryData.restype = wintypes.DWORD
            pdh.PdhGetFormattedCounterArrayW.argtypes = [
                ctypes.c_void_p,
                wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD),
                ctypes.POINTER(wintypes.DWORD),
                ctypes.c_void_p,
            ]
            pdh.PdhGetFormattedCounterArrayW.restype = wintypes.DWORD
            pdh.PdhCloseQuery.argtypes = [ctypes.c_void_p]
            pdh.PdhCloseQuery.restype = wintypes.DWORD
        except AttributeError as exc:
            return False, {}, [f"pdh_missing_export: {exc}"]

        self._pdh = pdh
        qh = ctypes.c_void_p()
        rc = int(pdh.PdhOpenQueryW(None, None, ctypes.byref(qh)))
        if rc != 0 or not qh.value:
            return False, {}, [f"PdhOpenQueryW failed rc=0x{rc:08X}"]
        self._query_handle = qh

        for path, fmt in ALL_WDDM_GPU_COUNTERS:
            ch = ctypes.c_void_p()
            arc = int(pdh.PdhAddEnglishCounterW(qh, path, None, ctypes.byref(ch)))
            if arc == 0 and ch.value:
                self._counter_handles[path] = (ch, fmt)
            else:
                self._add_errors[path] = arc
                errors.append(f"PdhAddEnglishCounterW({path}) failed rc=0x{arc:08X}")

        if not self._counter_handles:
            self.close()
            return False, dict(self._add_errors), errors

        return True, dict(self._add_errors), errors

    def collect_raw(
        self,
    ) -> tuple[dict[str, list[RawPdhCounterItem]], dict[str, int], list[str]]:
        if self._pdh is None or self._query_handle is None:
            return {}, dict(self._add_errors), ["pdh_query_not_open"]

        errors: list[str] = []
        counter_errors = dict(self._add_errors)
        raw_arrays: dict[str, list[RawPdhCounterItem]] = {}

        crc = int(self._pdh.PdhCollectQueryData(self._query_handle))
        if crc != 0:
            errors.append(f"PdhCollectQueryData failed rc=0x{crc:08X}")
            for path in self._counter_handles:
                counter_errors[path] = crc
            return raw_arrays, counter_errors, errors

        for path, (ch, fmt) in self._counter_handles.items():
            buf_sz = wintypes.DWORD(0)
            count = wintypes.DWORD(0)
            rc = int(
                self._pdh.PdhGetFormattedCounterArrayW(
                    ch, fmt, ctypes.byref(buf_sz), ctypes.byref(count), None
                )
            )
            if rc == PDH_NO_DATA or (rc == 0 and count.value == 0):
                raw_arrays[path] = []
                continue
            if rc != PDH_MORE_DATA or buf_sz.value == 0:
                counter_errors[path] = rc
                raw_arrays[path] = []
                continue

            buf = ctypes.create_string_buffer(buf_sz.value)
            rc = int(
                self._pdh.PdhGetFormattedCounterArrayW(
                    ch, fmt, ctypes.byref(buf_sz), ctypes.byref(count), buf
                )
            )
            if rc != 0:
                counter_errors[path] = rc
                raw_arrays[path] = []
                continue

            items_ptr = ctypes.cast(buf, ctypes.POINTER(_PDH_FMT_COUNTERVALUE_ITEM_W))
            parsed_items: list[RawPdhCounterItem] = []
            for i in range(int(count.value)):
                entry = items_ptr[i]
                name = str(entry.szName or "")
                cstatus = int(entry.FmtValue.CStatus)
                val: float | int = (
                    float(entry.FmtValue.value.doubleValue)
                    if fmt == PDH_FMT_DOUBLE
                    else int(entry.FmtValue.value.largeValue)
                )
                parsed_items.append(RawPdhCounterItem(instance_name=name, value=val, cstatus=cstatus))
            raw_arrays[path] = parsed_items

        return raw_arrays, counter_errors, errors

    def close(self) -> None:
        if self._pdh is not None and self._query_handle is not None:
            try:
                self._pdh.PdhCloseQuery(self._query_handle)
            except Exception:
                pass
        self._query_handle = None
        self._counter_handles = {}


class WddmGpuPdhCollector:
    """Passive WDDM PDH collector consuming physical adapter topology from engine.gpu_topology."""

    def __init__(
        self,
        *,
        topology: GpuTopologySnapshot | Sequence[PhysicalGpuAdapter] | None = None,
        backend: PdhBackendProtocol | None = None,
    ) -> None:
        self._topology_input = topology
        self._adapters: list[PhysicalGpuAdapter] = []
        self._backend: PdhBackendProtocol = backend if backend is not None else Win32PdhBackend()
        self._initialized = False
        self._samples_collected = 0
        self._init_errors: list[str] = []
        self._init_counter_errors: dict[str, int] = {}

    @property
    def is_initialized(self) -> bool:
        return self._initialized

    @property
    def adapters(self) -> list[PhysicalGpuAdapter]:
        return list(self._adapters)

    def _resolve_adapters(self) -> list[PhysicalGpuAdapter]:
        if self._topology_input is None:
            snap = discover_gpu_topology(exclude_software=True)
            self._init_errors.extend(snap.errors)
            return list(snap.adapters)
        if isinstance(self._topology_input, GpuTopologySnapshot):
            return list(self._topology_input.adapters)
        return list(self._topology_input)

    def initialize(self) -> bool:
        """Resolve physical topology, open persistent PDH query, and prime baseline rate sample."""
        self.close()
        self._init_errors = []
        self._init_counter_errors = {}
        self._samples_collected = 0
        self._adapters = self._resolve_adapters()

        ok, c_errs, errs = self._backend.open()
        self._init_counter_errors.update(c_errs)
        self._init_errors.extend(errs)
        if not ok:
            self._initialized = False
            return False

        # Prime sample #1 so subsequent collect() produces valid delta rates for GPU Engine
        _, prime_c_errs, prime_errs = self._backend.collect_raw()
        self._init_counter_errors.update(prime_c_errs)
        self._init_errors.extend(prime_errs)
        self._samples_collected = 1
        self._initialized = True
        return True

    def collect(self) -> GpuPdhCollectionResult:
        """Collect one passive WDDM PDH snapshot separated strictly by Adapter LUID."""
        t0 = time.perf_counter()
        if not self._initialized:
            return aggregate_gpu_pdh_snapshot(
                self._adapters,
                {},
                is_rate_ready=False,
                counter_errors=self._init_counter_errors,
                errors=self._init_errors or ["collector_not_initialized"],
                collect_duration_ms=(time.perf_counter() - t0) * 1000.0,
            )

        raw_arrays, c_errs, errs = self._backend.collect_raw()
        self._samples_collected += 1
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return aggregate_gpu_pdh_snapshot(
            self._adapters,
            raw_arrays,
            is_rate_ready=self._samples_collected >= 2,
            counter_errors=c_errs,
            errors=errs,
            collect_duration_ms=elapsed_ms,
        )

    def close(self) -> None:
        self._backend.close()
        self._initialized = False
        self._samples_collected = 0

    def __enter__(self) -> WddmGpuPdhCollector:
        self.initialize()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()
