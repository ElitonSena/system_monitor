"""Isolated Hybrid GPU Coordinator combining passive DXGI/PnP + WDDM PDH + fail-closed NVML policy.

Design invariants (Stage 4.7 / Etapa 2C):
- Completely decoupled from MonitorEngine, gpu_monitor.py, SQLite, and IPC.
- Independent per-Adapter-LUID state machine with 7 explicit states:
  ACTIVE, IDLE, SUSPENDED, UNAVAILABLE, ERROR, UNKNOWN, CONFLICT.
- Treats PnP CM_POWER_DATA (D0/D1/D2/D3) strictly as passive last-reported kernel state
  (``is_live_verified=False``), never as a proven live hardware register measurement.
- Activity policy:
  - Excludes PID 0, PID 4 (System), and own_pid from user GPU activity classification.
  - WDDM engine utilization by non-excluded user processes is the primary activity signal
    (never summing distinct engine types).
  - Dedicated VRAM allocation is tracked as complementary evidence only and is NEVER
    sufficient on its own to classify ACTIVE or authorize NVML.
- Asymmetric hysteresis & fail-closed NVML authorization:
  - Requires K_enter=2 consecutive valid samples to transition to ACTIVE and authorize NVML.
  - Immediate (1-sample) revocation on inactivity, D1/D2/D3, conflict, WARMING_UP, NO_DATA,
    error, or missing evidence.
  - Revalidates ALL criteria (including fresh passive PnP state) immediately before every
    NVML collection call.
  - Lazy nvmlInit (zero NVML calls at bootstrap); idle nvmlShutdown ONLY when the
    coordinator itself owns the NVML initialization.
  - Circuit breaker + backoff on NVML failures or power anomalies.
- Data integrity:
  - Separates raw_power_mw, power_w, power_status, and power_anomaly_reason.
  - Never replaces invalid readings with 0.0 and never discards raw_power_mw.
  - Explicitly recognizes the historical 590006 mW NVIDIA Optimus anomaly.
"""

from __future__ import annotations

import logging
import os
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Protocol

from engine.gpu_pdh import (
    GpuAdapterPdhSnapshot,
    GpuPdhCollectionResult,
    PdhTelemetryStatus,
    WddmGpuPdhCollector,
)
from engine.gpu_topology import (
    VENDOR_NVIDIA,
    DevicePowerStateInfo,
    GpuTopologySnapshot,
    PciDevicePowerState,
    PhysicalGpuAdapter,
    PowerStateSemantics,
    discover_gpu_topology,
    enumerate_pnp_display_devices,
)
from shared.constants import PowerMetricStatus

logger = logging.getLogger("wsm.gpu_coordinator")


def _utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

# Known historical NVIDIA Optimus anomaly (590006 mW == 590.006 W exact constant)
KNOWN_NVIDIA_OPTIMUS_ANOMALY_MW = 590006

# Default thresholds & hysteresis parameters
DEFAULT_ACTIVE_UTIL_THRESHOLD_PCT = 1.0
DEFAULT_KERNEL_RESIDUAL_THRESHOLD_PCT = 0.5
DEFAULT_COMPLEMENTARY_VRAM_BYTES = 16 * 1024 * 1024  # 16 MiB (complementary only)
DEFAULT_HYSTERESIS_ENTER_SAMPLES = 2
DEFAULT_HYSTERESIS_SUSPEND_SAMPLES = 2
DEFAULT_HYSTERESIS_EXIT_ACTIVE_SAMPLES = 2
DEFAULT_NVML_IDLE_SHUTDOWN_SECONDS = 30.0
DEFAULT_NVML_BACKOFF_SECONDS = 30.0
DEFAULT_POWER_LIMIT_PLAUSIBILITY_MULTIPLIER = 2.0


class GpuRuntimeState(StrEnum):
    """Independent per-adapter operational state."""

    ACTIVE = "ACTIVE"
    IDLE = "IDLE"
    SUSPENDED = "SUSPENDED"
    UNAVAILABLE = "UNAVAILABLE"
    ERROR = "ERROR"
    UNKNOWN = "UNKNOWN"
    CONFLICT = "CONFLICT"


# Unified single-source-of-truth power/NVML metric status (alias preserves Etapa 2C imports)
NvmlMetricStatus = PowerMetricStatus


@dataclass(slots=True)
class CoordinatorPolicyConfig:
    """Tunable parameters for state classification, hysteresis, and fail-closed NVML gating."""

    active_util_threshold_pct: float = DEFAULT_ACTIVE_UTIL_THRESHOLD_PCT
    kernel_residual_threshold_pct: float = DEFAULT_KERNEL_RESIDUAL_THRESHOLD_PCT
    complementary_vram_bytes: int = DEFAULT_COMPLEMENTARY_VRAM_BYTES
    k_enter_active: int = DEFAULT_HYSTERESIS_ENTER_SAMPLES
    k_enter_suspended: int = DEFAULT_HYSTERESIS_SUSPEND_SAMPLES
    k_exit_active_display: int = DEFAULT_HYSTERESIS_EXIT_ACTIVE_SAMPLES
    nvml_idle_shutdown_seconds: float = DEFAULT_NVML_IDLE_SHUTDOWN_SECONDS
    nvml_backoff_seconds: float = DEFAULT_NVML_BACKOFF_SECONDS
    power_limit_plausibility_multiplier: float = DEFAULT_POWER_LIMIT_PLAUSIBILITY_MULTIPLIER
    excluded_pids: frozenset[int] = field(default_factory=lambda: frozenset({0, 4}))


@dataclass(slots=True)
class PnpLiveProbeState:
    """Fresh passive PnP observation (never misrepresented as live hardware probe)."""

    pnp_matched: bool
    is_started: bool
    problem_code: int
    power_state: DevicePowerStateInfo


@dataclass(slots=True)
class AdapterActivityEvidence:
    """Classified WDDM activity signals for a single adapter_luid."""

    user_engine_active: bool
    user_peak_util_pct: float | None
    user_peak_engine_type: str | None
    user_active_pids: list[int] = field(default_factory=list)
    complementary_dedicated_vram_bytes: int = 0
    has_complementary_vram_allocation: bool = False
    kernel_residual_util_pct: float = 0.0
    kernel_residual_only: bool = False
    excluded_pids_observed: list[int] = field(default_factory=list)
    idle_handle_pids: list[int] = field(default_factory=list)


@dataclass(slots=True)
class NvmlAuthDecision:
    """Fail-closed NVML authorization verdict with explicit audit trail."""

    authorized: bool
    reasons: list[str] = field(default_factory=list)
    revalidated_before_call: bool = False
    revoked_on_revalidation: bool = False


@dataclass(slots=True)
class RawNvmlSample:
    """Raw values returned by an NVML backend for a physical NVIDIA GPU."""

    ok: bool = True
    error_detail: str = ""
    util_gpu_percent: float | None = None
    util_mem_percent: float | None = None
    util_available: bool = True
    util_error: str = ""
    temp_c: float | None = None
    raw_power_mw: int | None = None
    power_not_supported: bool = False
    power_error: str = ""
    enforced_power_limit_mw: int | None = None
    max_power_limit_mw: int | None = None
    clock_graphics_mhz: float | None = None
    clock_memory_mhz: float | None = None
    pstate: int | None = None
    vram_used_bytes: int | None = None
    vram_total_bytes: int | None = None


@dataclass(slots=True)
class NvmlEnrichmentResult:
    """Processed NVML telemetry preserving raw_power_mw alongside validated power_w and status."""

    attempted: bool
    succeeded: bool
    skipped_reason: str = ""
    error_detail: str = ""
    util_gpu_percent: float | None = None
    util_mem_percent: float | None = None
    util_available: bool | None = None
    util_error: str = ""
    temp_c: float | None = None
    raw_power_mw: int | None = None
    power_w: float | None = None
    power_status: NvmlMetricStatus = NvmlMetricStatus.SKIPPED
    power_anomaly_reason: str = ""
    enforced_power_limit_w: float | None = None
    max_power_limit_w: float | None = None
    clock_graphics_mhz: float | None = None
    clock_memory_mhz: float | None = None
    pstate: int | None = None
    vram_used_bytes: int | None = None
    vram_total_bytes: int | None = None


@dataclass(slots=True)
class CoordinatedGpuAdapterSnapshot:
    """Unified per-adapter snapshot produced by HybridGpuCoordinator."""

    adapter_luid: str
    vendor_id: int
    vendor_name: str
    model_name: str
    gpu_role: str
    state: GpuRuntimeState
    state_reason: str
    pnp_power_state: DevicePowerStateInfo
    pnp_is_started: bool
    pnp_problem_code: int
    pdh: GpuAdapterPdhSnapshot | None
    activity: AdapterActivityEvidence
    nvml_auth: NvmlAuthDecision
    nvml: NvmlEnrichmentResult
    consecutive_active_samples: int
    consecutive_suspended_samples: int
    nvml_backoff_remaining_s: float = 0.0
    warnings: list[str] = field(default_factory=list)
    device_id: int = 0
    dxgi_index: int = 0
    driver_version: str = ""
    dxgi_dedicated_vram_bytes: int | None = None
    dxgi_shared_system_bytes: int | None = None


@dataclass(slots=True)
class HybridGpuCoordinatorSnapshot:
    """Top-level coordinator snapshot across all discovered physical GPUs."""

    timestamp_monotonic_s: float
    adapters: dict[str, CoordinatedGpuAdapterSnapshot] = field(default_factory=dict)
    nvml_session_owned: bool = False
    unmatched_pdh_luids: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


class NvmlBackendProtocol(Protocol):
    """Injectable NVML backend protocol (strictly simulated in Etapa 2C tests/validation)."""

    def init(self) -> tuple[bool, str]: ...

    def collect_adapter(self, adapter: PhysicalGpuAdapter) -> RawNvmlSample: ...

    def shutdown(self) -> None: ...


class PdhCollectorProtocol(Protocol):
    """Protocol satisfied by WddmGpuPdhCollector and offline test doubles."""

    def initialize(self) -> bool: ...

    def collect(self) -> GpuPdhCollectionResult: ...

    def close(self) -> None: ...


@dataclass(slots=True)
class _AdapterStateMachineMemory:
    state: GpuRuntimeState = GpuRuntimeState.UNKNOWN
    consecutive_active_evidence: int = 0
    consecutive_suspended_evidence: int = 0
    consecutive_idle_after_active: int = 0
    nvml_backoff_until_mono: float = 0.0
    nvml_failure_count: int = 0


def evaluate_nvml_power_reading(
    raw_power_mw: int | None,
    *,
    max_limit_mw: int | None = None,
    enforced_limit_mw: int | None = None,
    util_available: bool = True,
    util_error: str = "",
    power_not_supported: bool = False,
    power_error: str = "",
    plausibility_multiplier: float = DEFAULT_POWER_LIMIT_PLAUSIBILITY_MULTIPLIER,
) -> tuple[int | None, float | None, NvmlMetricStatus, str]:
    """Validate an NVML power reading without ever discarding raw_power_mw or fabricating 0 W.

    Returns ``(raw_power_mw, power_w, power_status, power_anomaly_reason)``.
    """
    if power_not_supported:
        return None, None, NvmlMetricStatus.NOT_SUPPORTED, ""
    if power_error:
        return raw_power_mw, None, NvmlMetricStatus.ERROR, ""
    if raw_power_mw is None:
        return None, None, NvmlMetricStatus.UNAVAILABLE, ""

    raw_int = int(raw_power_mw)
    if raw_int < 0:
        return (
            raw_int,
            None,
            NvmlMetricStatus.ANOMALY,
            f"negative_power_mw(raw_mw={raw_int})",
        )

    # Explicitly recognize the documented 590006 mW NVIDIA Optimus anomaly
    if raw_int == KNOWN_NVIDIA_OPTIMUS_ANOMALY_MW:
        reason = (
            f"known_nvidia_optimus_590006mw_anomaly("
            f"raw_mw={raw_int},util_ok={util_available}"
            f"{f',util_err={util_error}' if util_error else ''})"
        )
        return raw_int, None, NvmlMetricStatus.ANOMALY, reason

    ref_limit_mw = max_limit_mw if (max_limit_mw and max_limit_mw > 0) else enforced_limit_mw
    if ref_limit_mw and ref_limit_mw > 0:
        ceiling_mw = float(ref_limit_mw) * float(plausibility_multiplier)
        if float(raw_int) > ceiling_mw:
            reason = (
                f"exceeds_hw_power_limit("
                f"raw_mw={raw_int},ref_limit_mw={ref_limit_mw},"
                f"multiplier={plausibility_multiplier},util_ok={util_available})"
            )
            return raw_int, None, NvmlMetricStatus.ANOMALY, reason

    return raw_int, round(float(raw_int) / 1000.0, 3), NvmlMetricStatus.AVAILABLE, ""


def classify_adapter_activity(
    pdh_adapter: GpuAdapterPdhSnapshot | None,
    *,
    own_pid: int,
    config: CoordinatorPolicyConfig,
) -> AdapterActivityEvidence:
    """Classify WDDM activity for one adapter, excluding PID 0, PID 4, and own_pid.

    Primary activity signal: WDDM engine utilization >= threshold on a non-excluded PID
    (using per-engine-type peak; never summing distinct engine types).
    Dedicated VRAM allocation is recorded strictly as complementary evidence.
    """
    if pdh_adapter is None:
        return AdapterActivityEvidence(
            user_engine_active=False,
            user_peak_util_pct=None,
            user_peak_engine_type=None,
        )

    excluded = config.excluded_pids | {int(own_pid)}
    user_peak: float | None = None
    user_peak_type: str | None = None
    user_active_pids: list[int] = []
    idle_handle_pids: list[int] = []
    excluded_seen: list[int] = []
    kernel_peak = 0.0
    user_ded_vram_sum = 0

    for (pid, _luid), proc in sorted(pdh_adapter.processes.items()):
        proc_peak = proc.peak_engine_utilization_percent
        proc_ded = int(proc.dedicated_memory_bytes or 0)

        if pid in excluded:
            excluded_seen.append(pid)
            if pid in (0, 4) and proc_peak is not None and proc_peak > kernel_peak:
                kernel_peak = float(proc_peak)
            continue

        user_ded_vram_sum += max(0, proc_ded)

        # Find highest single engine type for this non-excluded process (never sum different types)
        best_type: str | None = None
        best_val: float | None = None
        for etype, val in proc.engine_utilization_by_type.items():
            if best_val is None or val > best_val:
                best_val = float(val)
                best_type = etype

        if best_val is not None and (user_peak is None or best_val > user_peak):
            user_peak = best_val
            user_peak_type = best_type

        if best_val is not None and best_val >= config.active_util_threshold_pct:
            user_active_pids.append(pid)
        else:
            idle_handle_pids.append(pid)

    # Also consider adapter-level dedicated VRAM as complementary signal when process-level is 0
    adapter_ded = int(pdh_adapter.memory.dedicated_usage_bytes or 0)
    complementary_vram = max(user_ded_vram_sum, adapter_ded)
    has_complementary_vram = complementary_vram >= config.complementary_vram_bytes

    user_engine_active = len(user_active_pids) > 0
    kernel_residual_only = (
        not user_engine_active
        and kernel_peak > 0.0
        and kernel_peak <= config.kernel_residual_threshold_pct
        and not has_complementary_vram
    )

    return AdapterActivityEvidence(
        user_engine_active=user_engine_active,
        user_peak_util_pct=round(user_peak, 3) if user_peak is not None else None,
        user_peak_engine_type=user_peak_type,
        user_active_pids=user_active_pids,
        complementary_dedicated_vram_bytes=complementary_vram,
        has_complementary_vram_allocation=has_complementary_vram,
        kernel_residual_util_pct=round(kernel_peak, 3),
        kernel_residual_only=kernel_residual_only,
        excluded_pids_observed=sorted(set(excluded_seen)),
        idle_handle_pids=sorted(set(idle_handle_pids)),
    )


def evaluate_nvml_authorization(
    *,
    adapter: PhysicalGpuAdapter,
    pnp_state: PnpLiveProbeState,
    pdh_adapter: GpuAdapterPdhSnapshot | None,
    is_rate_ready: bool,
    activity: AdapterActivityEvidence,
    runtime_state: GpuRuntimeState,
    consecutive_active_samples: int,
    now_mono: float,
    backoff_until_mono: float,
    config: CoordinatorPolicyConfig,
) -> NvmlAuthDecision:
    """Fail-closed NVML authorization gate. Grants ONLY when ALL safety criteria hold."""
    reasons: list[str] = []

    if adapter.dxgi.vendor_id != VENDOR_NVIDIA or adapter.dxgi.is_software:
        reasons.append("not_physical_nvidia_adapter")
    if not pnp_state.pnp_matched:
        reasons.append("pnp_unmatched")
    if not pnp_state.is_started:
        reasons.append("pnp_device_not_started")
    if pnp_state.problem_code != 0:
        reasons.append(f"pnp_problem_code={pnp_state.problem_code}")

    pwr = pnp_state.power_state
    if pwr.semantics != PowerStateSemantics.PNP_MOST_RECENT_REPORTED:
        reasons.append(f"pnp_power_semantics={pwr.semantics.value}")
    if pwr.error_code != 0:
        reasons.append(f"pnp_power_error=0x{pwr.error_code:08X}")
    if pwr.reported_state != PciDevicePowerState.D0:
        reasons.append(f"pnp_power_not_d0({pwr.reported_state.value})")

    if not is_rate_ready:
        reasons.append("pdh_rate_not_ready")
    if pdh_adapter is None:
        reasons.append("pdh_adapter_missing")
    else:
        if pdh_adapter.engine_status != PdhTelemetryStatus.AVAILABLE:
            reasons.append(f"pdh_engine_status={pdh_adapter.engine_status.value}")
        if pdh_adapter.valid_engine_samples <= 0:
            reasons.append("pdh_zero_valid_engine_samples")

    # Dedicated VRAM alone NEVER authorizes NVML; real non-excluded engine utilization is required
    if not activity.user_engine_active:
        if activity.has_complementary_vram_allocation:
            reasons.append("vram_allocated_without_user_engine_activity")
        else:
            reasons.append("no_user_engine_activity")

    if consecutive_active_samples < config.k_enter_active:
        reasons.append(
            f"hysteresis_not_met({consecutive_active_samples}/{config.k_enter_active})"
        )

    if runtime_state != GpuRuntimeState.ACTIVE:
        reasons.append(f"state_not_active({runtime_state.value})")

    if now_mono < backoff_until_mono:
        remaining = round(backoff_until_mono - now_mono, 2)
        reasons.append(f"nvml_circuit_breaker_backoff({remaining}s)")

    if reasons:
        return NvmlAuthDecision(authorized=False, reasons=reasons)
    return NvmlAuthDecision(authorized=True, reasons=["all_fail_closed_criteria_met"])


def _default_pnp_power_refresher(
    adapters: Sequence[PhysicalGpuAdapter],
) -> tuple[dict[str, PnpLiveProbeState], list[str]]:
    """Passive CfgMgr32 PnP refresh keyed by adapter_luid (never invokes DXGI or NVML)."""
    pnp_devices, errs = enumerate_pnp_display_devices()
    by_instance = {d.instance_id.lower(): d for d in pnp_devices}
    result: dict[str, PnpLiveProbeState] = {}

    for ad in adapters:
        if not ad.pnp_matched or ad.pnp is None:
            result[ad.adapter_luid] = PnpLiveProbeState(
                pnp_matched=False,
                is_started=False,
                problem_code=-1,
                power_state=DevicePowerStateInfo(
                    reported_state=PciDevicePowerState.UNAVAILABLE,
                    semantics=PowerStateSemantics.UNAVAILABLE,
                    is_live_verified=False,
                    detail="adapter_unmatched_in_pnp",
                ),
            )
            continue

        matched = by_instance.get(ad.pnp.instance_id.lower())
        if matched is None:
            result[ad.adapter_luid] = PnpLiveProbeState(
                pnp_matched=False,
                is_started=False,
                problem_code=-1,
                power_state=DevicePowerStateInfo(
                    reported_state=PciDevicePowerState.UNAVAILABLE,
                    semantics=PowerStateSemantics.UNAVAILABLE,
                    is_live_verified=False,
                    detail="pnp_device_disappeared",
                ),
            )
        else:
            result[ad.adapter_luid] = PnpLiveProbeState(
                pnp_matched=True,
                is_started=matched.is_started,
                problem_code=matched.problem_code,
                power_state=matched.power_state,
            )
    return result, errs


class HybridGpuCoordinator:
    """Coordinates passive GPU topology + WDDM PDH + fail-closed lazy NVML enrichment.

    Isolated from MonitorEngine, gpu_monitor.py, SQLite, and IPC (Etapa 2C).
    """

    def __init__(
        self,
        *,
        config: CoordinatorPolicyConfig | None = None,
        topology: GpuTopologySnapshot | Sequence[PhysicalGpuAdapter] | None = None,
        topology_discoverer: Callable[[], GpuTopologySnapshot] | None = None,
        pdh_collector: PdhCollectorProtocol | None = None,
        pnp_power_refresher: Callable[
            [Sequence[PhysicalGpuAdapter]], tuple[dict[str, PnpLiveProbeState], list[str]]
        ]
        | None = None,
        nvml_backend: NvmlBackendProtocol | None = None,
        own_pid: int | None = None,
        monotonic_fn: Callable[[], float] | None = None,
    ) -> None:
        self.config = config if config is not None else CoordinatorPolicyConfig()
        self._topology_input = topology
        self._topology_discoverer = topology_discoverer or (
            lambda: discover_gpu_topology(exclude_software=True)
        )
        self._pdh_collector_override = pdh_collector
        self._pdh_collector: PdhCollectorProtocol | None = None
        self._pnp_refresher = pnp_power_refresher or _default_pnp_power_refresher
        self._nvml_backend = nvml_backend
        self._own_pid = int(os.getpid() if own_pid is None else own_pid)
        self._monotonic = monotonic_fn or time.monotonic

        self._adapters: list[PhysicalGpuAdapter] = []
        self._machines: dict[str, _AdapterStateMachineMemory] = {}
        self._initialized = False
        self._init_errors: list[str] = []

        # Strict NVML ownership tracking: coordinator ONLY shuts down an init it performed itself
        self._nvml_owned_session = False
        self._nvml_last_authorized_mono: float | None = None
        self._nvml_owner_luid: str | None = None

    @property
    def is_initialized(self) -> bool:
        return self._initialized

    @property
    def nvml_session_owned(self) -> bool:
        return self._nvml_owned_session

    @property
    def adapters(self) -> list[PhysicalGpuAdapter]:
        return list(self._adapters)

    def initialize(self) -> bool:
        """Bootstrap topology and passive WDDM PDH ONLY. Guaranteed ZERO NVML calls."""
        self.close()
        self._init_errors = []

        if self._topology_input is None:
            topo = self._topology_discoverer()
            self._adapters = list(topo.adapters)
            self._init_errors.extend(topo.errors)
        elif isinstance(self._topology_input, GpuTopologySnapshot):
            self._adapters = list(self._topology_input.adapters)
            self._init_errors.extend(self._topology_input.errors)
        else:
            self._adapters = list(self._topology_input)

        self._machines = {ad.adapter_luid: _AdapterStateMachineMemory() for ad in self._adapters}

        self._pdh_collector = (
            self._pdh_collector_override
            if self._pdh_collector_override is not None
            else WddmGpuPdhCollector(topology=self._adapters)
        )
        pdh_ok = self._pdh_collector.initialize()
        if not pdh_ok:
            self._init_errors.append("pdh_collector_initialize_failed")

        # CRITICAL: Never call self._nvml_backend.init() during bootstrap (lazy init only!)
        self._initialized = True
        return pdh_ok

    def _next_state_for_adapter(
        self,
        adapter: PhysicalGpuAdapter,
        mem: _AdapterStateMachineMemory,
        pnp_state: PnpLiveProbeState,
        pdh_adapter: GpuAdapterPdhSnapshot | None,
        is_rate_ready: bool,
        activity: AdapterActivityEvidence,
    ) -> tuple[GpuRuntimeState, str, list[str]]:
        """Evaluate next per-adapter state with asymmetric hysteresis."""
        warnings: list[str] = []
        pwr_st = pnp_state.power_state.reported_state
        pdh_st = pdh_adapter.engine_status if pdh_adapter is not None else PdhTelemetryStatus.NO_DATA

        # 1. Hard unavailability (device disappeared / not started / PnP problem)
        if not pnp_state.pnp_matched and pdh_st == PdhTelemetryStatus.NO_DATA:
            mem.consecutive_active_evidence = 0
            mem.consecutive_suspended_evidence = 0
            mem.consecutive_idle_after_active = 0
            mem.state = GpuRuntimeState.UNAVAILABLE
            return mem.state, "pnp_unmatched_and_pdh_no_data", warnings

        if pnp_state.pnp_matched and (not pnp_state.is_started or pnp_state.problem_code != 0):
            mem.consecutive_active_evidence = 0
            mem.consecutive_suspended_evidence = 0
            mem.consecutive_idle_after_active = 0
            if pwr_st == PciDevicePowerState.D0:
                mem.state = GpuRuntimeState.CONFLICT
                return (
                    mem.state,
                    f"pnp_d0_but_not_started_or_problem(started={pnp_state.is_started},prob={pnp_state.problem_code})",
                    warnings,
                )
            mem.state = GpuRuntimeState.UNAVAILABLE
            return (
                mem.state,
                f"pnp_not_started_or_problem(started={pnp_state.is_started},prob={pnp_state.problem_code})",
                warnings,
            )

        # 2. Explicit telemetry API errors (fail-closed)
        if pwr_st == PciDevicePowerState.ERROR or pdh_st == PdhTelemetryStatus.ERROR:
            mem.consecutive_active_evidence = 0
            mem.consecutive_suspended_evidence = 0
            mem.consecutive_idle_after_active = 0
            mem.state = GpuRuntimeState.ERROR
            return mem.state, f"telemetry_error(pnp={pwr_st.value},pdh={pdh_st.value})", warnings

        # 3. Direct PnP vs WDDM conflict (e.g., PnP says D1/D2/D3 while WDDM shows active user workload)
        pnp_is_low_power = pwr_st in (
            PciDevicePowerState.D1,
            PciDevicePowerState.D2,
            PciDevicePowerState.D3,
        )
        if pnp_is_low_power and (
            activity.user_engine_active
            or (adapter.gpu_role == "dgpu" and activity.has_complementary_vram_allocation)
        ):
            mem.consecutive_active_evidence = 0
            mem.consecutive_suspended_evidence = 0
            mem.consecutive_idle_after_active = 0
            mem.state = GpuRuntimeState.CONFLICT
            detail = (
                "pnp_low_power_conflicts_with_user_engine_activity"
                if activity.user_engine_active
                else "pnp_low_power_conflicts_with_dgpu_dedicated_vram"
            )
            warnings.append(detail)
            return mem.state, detail, warnings

        # 4. Indeterminate / warming-up / missing evidence (fail-closed -> UNKNOWN)
        if not is_rate_ready or pdh_st == PdhTelemetryStatus.WARMING_UP:
            mem.consecutive_active_evidence = 0
            mem.consecutive_suspended_evidence = 0
            mem.consecutive_idle_after_active = 0
            mem.state = GpuRuntimeState.UNKNOWN
            return mem.state, "pdh_warming_up", warnings

        if pwr_st in (
            PciDevicePowerState.UNSPECIFIED,
            PciDevicePowerState.UNKNOWN,
            PciDevicePowerState.UNAVAILABLE,
        ):
            mem.consecutive_active_evidence = 0
            mem.consecutive_suspended_evidence = 0
            mem.consecutive_idle_after_active = 0
            mem.state = GpuRuntimeState.UNKNOWN
            return mem.state, f"pnp_power_indeterminate({pwr_st.value})", warnings

        # 5. Low-power PnP (D1/D2/D3) + no user activity -> SUSPENDED (with persistence)
        if pnp_is_low_power:
            mem.consecutive_active_evidence = 0
            mem.consecutive_idle_after_active = 0
            mem.consecutive_suspended_evidence += 1
            if activity.kernel_residual_only:
                warnings.append(
                    f"ignored_kernel_residual_activity(pid4_pct={activity.kernel_residual_util_pct})"
                )
            if (
                mem.state == GpuRuntimeState.SUSPENDED
                or mem.consecutive_suspended_evidence >= self.config.k_enter_suspended
                or mem.state == GpuRuntimeState.ACTIVE
            ):
                mem.state = GpuRuntimeState.SUSPENDED
                return (
                    mem.state,
                    f"pnp_{pwr_st.value.lower()}_and_no_user_activity(pdh={pdh_st.value})",
                    warnings,
                )
            # First low-power tick from UNKNOWN/IDLE/CONFLICT waits for persistence before SUSPENDED
            if mem.state not in (GpuRuntimeState.IDLE, GpuRuntimeState.UNKNOWN):
                mem.state = GpuRuntimeState.UNKNOWN
            return (
                mem.state,
                f"awaiting_suspend_persistence({mem.consecutive_suspended_evidence}/{self.config.k_enter_suspended})",
                warnings,
            )

        # 6. PnP reports D0, but WDDM has NO_DATA -> UNKNOWN (fail-closed, missing evidence)
        if pdh_st != PdhTelemetryStatus.AVAILABLE:
            mem.consecutive_active_evidence = 0
            mem.consecutive_suspended_evidence = 0
            mem.consecutive_idle_after_active = 0
            mem.state = GpuRuntimeState.UNKNOWN
            return mem.state, f"pnp_d0_but_pdh_{pdh_st.value}", warnings

        # 7. PnP == D0 AND PDH == AVAILABLE: classify ACTIVE vs IDLE with hysteresis
        mem.consecutive_suspended_evidence = 0
        if activity.user_engine_active:
            mem.consecutive_active_evidence += 1
            mem.consecutive_idle_after_active = 0
            if mem.consecutive_active_evidence >= self.config.k_enter_active:
                mem.state = GpuRuntimeState.ACTIVE
                return (
                    mem.state,
                    f"pnp_d0_and_sustained_user_engine_activity("
                    f"util={activity.user_peak_util_pct}%,type={activity.user_peak_engine_type},"
                    f"streak={mem.consecutive_active_evidence})",
                    warnings,
                )
            # Not yet met K_enter -> remain IDLE (never ACTIVE on a 1-sample spike)
            mem.state = GpuRuntimeState.IDLE
            return (
                mem.state,
                f"awaiting_active_hysteresis({mem.consecutive_active_evidence}/{self.config.k_enter_active})",
                warnings,
            )

        # No user engine activity on D0 (even if dedicated VRAM is allocated!)
        mem.consecutive_active_evidence = 0
        if activity.has_complementary_vram_allocation:
            warnings.append(
                f"dedicated_vram_without_engine_activity({activity.complementary_dedicated_vram_bytes}B)"
            )
        if activity.kernel_residual_only:
            warnings.append(
                f"ignored_kernel_residual_activity(pid4_pct={activity.kernel_residual_util_pct})"
            )

        if mem.state == GpuRuntimeState.ACTIVE:
            mem.consecutive_idle_after_active += 1
            if mem.consecutive_idle_after_active < self.config.k_exit_active_display:
                # Display state may absorb 1 idle tick, BUT evaluate_nvml_authorization
                # revokes NVML IMMEDIATELY because user_engine_active is False!
                return (
                    GpuRuntimeState.ACTIVE,
                    f"active_display_hold_nvml_revoked({mem.consecutive_idle_after_active}/{self.config.k_exit_active_display})",
                    warnings,
                )

        mem.consecutive_idle_after_active = 0
        mem.state = GpuRuntimeState.IDLE
        return mem.state, "pnp_d0_and_no_user_engine_activity", warnings

    def _run_nvml_enrichment(
        self,
        adapter: PhysicalGpuAdapter,
        mem: _AdapterStateMachineMemory,
        now_mono: float,
    ) -> tuple[NvmlEnrichmentResult, list[str]]:
        """Execute lazy NVML init + single-adapter query + anomaly evaluation + circuit breaker."""
        warnings: list[str] = []
        if self._nvml_backend is None:
            return (
                NvmlEnrichmentResult(
                    attempted=False,
                    succeeded=False,
                    skipped_reason="no_nvml_backend_configured",
                ),
                warnings,
            )

        if not self._nvml_owned_session:
            init_reason = "authorized_active_adapter"
            logger.info(
                "NVML lifecycle event=init_start ts_utc=%s adapter_luid=%s reason=%s owned=%s",
                _utc_now_iso(),
                adapter.adapter_luid,
                init_reason,
                self._nvml_owned_session,
            )
            try:
                init_ok, init_err = self._nvml_backend.init()
            except Exception as exc:
                init_ok, init_err = False, f"{type(exc).__name__}: {exc}"
            if not init_ok:
                mem.nvml_failure_count += 1
                mem.nvml_backoff_until_mono = now_mono + self.config.nvml_backoff_seconds
                mem.consecutive_active_evidence = 0
                warnings.append(f"nvml_lazy_init_failed: {init_err}")
                logger.warning(
                    "NVML lifecycle event=init_result ts_utc=%s adapter_luid=%s "
                    "ok=False owned=%s reason=%s error=%s",
                    _utc_now_iso(),
                    adapter.adapter_luid,
                    self._nvml_owned_session,
                    init_reason,
                    init_err,
                )
                return (
                    NvmlEnrichmentResult(
                        attempted=True,
                        succeeded=False,
                        error_detail=f"nvml_init_failed: {init_err}",
                        power_status=NvmlMetricStatus.ERROR,
                    ),
                    warnings,
                )
            self._nvml_owned_session = True
            self._nvml_owner_luid = adapter.adapter_luid
            logger.info(
                "NVML lifecycle event=init_result ts_utc=%s adapter_luid=%s "
                "ok=True owned=%s reason=%s",
                _utc_now_iso(),
                adapter.adapter_luid,
                self._nvml_owned_session,
                init_reason,
            )

        self._nvml_last_authorized_mono = now_mono

        try:
            raw = self._nvml_backend.collect_adapter(adapter)
        except Exception as exc:
            mem.nvml_failure_count += 1
            mem.nvml_backoff_until_mono = now_mono + self.config.nvml_backoff_seconds
            mem.consecutive_active_evidence = 0
            err_msg = f"{type(exc).__name__}: {exc}"
            warnings.append(f"nvml_collect_exception: {err_msg}")
            self._shutdown_owned_nvml("nvml_collect_exception")
            return (
                NvmlEnrichmentResult(
                    attempted=True,
                    succeeded=False,
                    error_detail=err_msg,
                    power_status=NvmlMetricStatus.ERROR,
                ),
                warnings,
            )

        if not raw.ok:
            mem.nvml_failure_count += 1
            mem.nvml_backoff_until_mono = now_mono + self.config.nvml_backoff_seconds
            mem.consecutive_active_evidence = 0
            warnings.append(f"nvml_collect_failed: {raw.error_detail}")
            self._shutdown_owned_nvml("nvml_collect_failed")
            return (
                NvmlEnrichmentResult(
                    attempted=True,
                    succeeded=False,
                    error_detail=raw.error_detail,
                    power_status=NvmlMetricStatus.ERROR,
                ),
                warnings,
            )

        raw_mw, power_w, power_st, anomaly_reason = evaluate_nvml_power_reading(
            raw.raw_power_mw,
            max_limit_mw=raw.max_power_limit_mw,
            enforced_limit_mw=raw.enforced_power_limit_mw,
            util_available=raw.util_available,
            util_error=raw.util_error,
            power_not_supported=raw.power_not_supported,
            power_error=raw.power_error,
            plausibility_multiplier=self.config.power_limit_plausibility_multiplier,
        )

        # Trigger circuit breaker on power anomaly OR utilization failure (strong sign of D3/stale NVML)
        if power_st == NvmlMetricStatus.ANOMALY or not raw.util_available:
            mem.nvml_failure_count += 1
            mem.nvml_backoff_until_mono = now_mono + self.config.nvml_backoff_seconds
            mem.consecutive_active_evidence = 0
            if anomaly_reason:
                warnings.append(f"nvml_power_anomaly: {anomaly_reason}")
            if not raw.util_available:
                warnings.append(f"nvml_util_unavailable: {raw.util_error or 'unknown'}")
            self._shutdown_owned_nvml("nvml_anomaly_or_stale")
        else:
            mem.nvml_failure_count = 0

        enforced_w = (
            round(float(raw.enforced_power_limit_mw) / 1000.0, 3)
            if raw.enforced_power_limit_mw is not None
            else None
        )
        max_w = (
            round(float(raw.max_power_limit_mw) / 1000.0, 3)
            if raw.max_power_limit_mw is not None
            else None
        )

        return (
            NvmlEnrichmentResult(
                attempted=True,
                succeeded=True,
                util_gpu_percent=raw.util_gpu_percent,
                util_mem_percent=raw.util_mem_percent,
                util_available=raw.util_available,
                util_error=raw.util_error,
                temp_c=raw.temp_c,
                raw_power_mw=raw_mw,
                power_w=power_w,
                power_status=power_st,
                power_anomaly_reason=anomaly_reason,
                enforced_power_limit_w=enforced_w,
                max_power_limit_w=max_w,
                clock_graphics_mhz=raw.clock_graphics_mhz,
                clock_memory_mhz=raw.clock_memory_mhz,
                pstate=raw.pstate,
                vram_used_bytes=raw.vram_used_bytes,
                vram_total_bytes=raw.vram_total_bytes,
            ),
            warnings,
        )

    def _shutdown_owned_nvml(
        self,
        reason: str,
        *,
        idle_elapsed_s: float | None = None,
    ) -> None:
        """Shutdown NVML ONLY if owned by this coordinator, with structured lifecycle logs."""
        if not self._nvml_owned_session or self._nvml_backend is None:
            return
        owner_luid = self._nvml_owner_luid or "unknown"
        idle_suffix = f" idle_elapsed_s={idle_elapsed_s:.2f}" if idle_elapsed_s is not None else ""
        logger.info(
            "NVML lifecycle event=shutdown_start ts_utc=%s adapter_luid=%s reason=%s owned=%s%s",
            _utc_now_iso(),
            owner_luid,
            reason,
            self._nvml_owned_session,
            idle_suffix,
        )
        shutdown_err: str | None = None
        try:
            self._nvml_backend.shutdown()
        except Exception as exc:
            shutdown_err = f"{type(exc).__name__}: {exc}"
        finally:
            self._nvml_owned_session = False
            self._nvml_last_authorized_mono = None
            self._nvml_owner_luid = None
            if shutdown_err is None:
                logger.info(
                    "NVML lifecycle event=shutdown_result ts_utc=%s adapter_luid=%s "
                    "ok=True owned=%s reason=%s%s",
                    _utc_now_iso(),
                    owner_luid,
                    self._nvml_owned_session,
                    reason,
                    idle_suffix,
                )
            else:
                logger.warning(
                    "NVML lifecycle event=shutdown_result ts_utc=%s adapter_luid=%s "
                    "ok=False owned=%s reason=%s%s error=%s",
                    _utc_now_iso(),
                    owner_luid,
                    self._nvml_owned_session,
                    reason,
                    idle_suffix,
                    shutdown_err,
                )

    def _maybe_idle_shutdown_nvml(self, now_mono: float, any_nvml_authorized: bool) -> None:
        """Shutdown NVML after inactivity ONLY if this coordinator itself initialized it."""
        if any_nvml_authorized:
            self._nvml_last_authorized_mono = now_mono
            return
        if not self._nvml_owned_session or self._nvml_backend is None:
            return
        if self._nvml_last_authorized_mono is None:
            return
        idle_elapsed = now_mono - self._nvml_last_authorized_mono
        if idle_elapsed >= self.config.nvml_idle_shutdown_seconds:
            self._shutdown_owned_nvml("idle_timeout", idle_elapsed_s=idle_elapsed)

    def collect(self) -> HybridGpuCoordinatorSnapshot:
        """Collect one passive cycle across all adapters, gating NVML strictly fail-closed."""
        now_mono = float(self._monotonic())
        if not self._initialized or self._pdh_collector is None:
            return HybridGpuCoordinatorSnapshot(
                timestamp_monotonic_s=now_mono,
                nvml_session_owned=self._nvml_owned_session,
                errors=list(self._init_errors) or ["coordinator_not_initialized"],
            )

        errors: list[str] = []
        warnings: list[str] = []

        pnp_map, pnp_errs = self._pnp_refresher(self._adapters)
        errors.extend(pnp_errs)

        pdh_result = self._pdh_collector.collect()
        errors.extend(pdh_result.errors)

        coordinated: dict[str, CoordinatedGpuAdapterSnapshot] = {}
        any_nvml_authorized = False

        for ad in self._adapters:
            luid = ad.adapter_luid
            mem = self._machines.setdefault(luid, _AdapterStateMachineMemory())
            pnp_state = pnp_map.get(
                luid,
                PnpLiveProbeState(
                    pnp_matched=False,
                    is_started=False,
                    problem_code=-1,
                    power_state=DevicePowerStateInfo(
                        reported_state=PciDevicePowerState.UNAVAILABLE,
                        semantics=PowerStateSemantics.UNAVAILABLE,
                        is_live_verified=False,
                        detail="pnp_state_missing_from_refresh",
                    ),
                ),
            )
            pdh_ad = pdh_result.adapters.get(luid)
            activity = classify_adapter_activity(pdh_ad, own_pid=self._own_pid, config=self.config)

            next_state, state_reason, st_warnings = self._next_state_for_adapter(
                ad, mem, pnp_state, pdh_ad, pdh_result.is_rate_ready, activity
            )
            ad_warnings = list(st_warnings)
            if pdh_ad is not None and pdh_ad.warnings:
                ad_warnings.extend(pdh_ad.warnings)

            auth = evaluate_nvml_authorization(
                adapter=ad,
                pnp_state=pnp_state,
                pdh_adapter=pdh_ad,
                is_rate_ready=pdh_result.is_rate_ready,
                activity=activity,
                runtime_state=next_state,
                consecutive_active_samples=mem.consecutive_active_evidence,
                now_mono=now_mono,
                backoff_until_mono=mem.nvml_backoff_until_mono,
                config=self.config,
            )

            nvml_res = NvmlEnrichmentResult(
                attempted=False,
                succeeded=False,
                skipped_reason=";".join(auth.reasons) if not auth.authorized else "",
            )

            # Pre-NVML revalidation gate: re-check passive PnP state immediately before calling NVML
            if auth.authorized:
                reval_map, reval_errs = self._pnp_refresher([ad])
                errors.extend(reval_errs)
                fresh_pnp = reval_map.get(luid, pnp_state)
                pnp_state = fresh_pnp

                reval_state = next_state
                if not fresh_pnp.pnp_matched or not fresh_pnp.is_started or fresh_pnp.problem_code != 0:
                    reval_state = GpuRuntimeState.UNAVAILABLE
                    mem.state = GpuRuntimeState.UNAVAILABLE
                    mem.consecutive_active_evidence = 0
                elif fresh_pnp.power_state.reported_state in (
                    PciDevicePowerState.D1,
                    PciDevicePowerState.D2,
                    PciDevicePowerState.D3,
                ):
                    reval_state = GpuRuntimeState.CONFLICT
                    mem.state = GpuRuntimeState.CONFLICT
                    mem.consecutive_active_evidence = 0
                elif (
                    fresh_pnp.power_state.reported_state == PciDevicePowerState.ERROR
                    or fresh_pnp.power_state.error_code != 0
                ):
                    reval_state = GpuRuntimeState.ERROR
                    mem.state = GpuRuntimeState.ERROR
                    mem.consecutive_active_evidence = 0
                elif (
                    fresh_pnp.power_state.reported_state != PciDevicePowerState.D0
                    or fresh_pnp.power_state.semantics != PowerStateSemantics.PNP_MOST_RECENT_REPORTED
                ):
                    reval_state = GpuRuntimeState.UNKNOWN
                    mem.state = GpuRuntimeState.UNKNOWN
                    mem.consecutive_active_evidence = 0

                reval_auth = evaluate_nvml_authorization(
                    adapter=ad,
                    pnp_state=fresh_pnp,
                    pdh_adapter=pdh_ad,
                    is_rate_ready=pdh_result.is_rate_ready,
                    activity=activity,
                    runtime_state=reval_state,
                    consecutive_active_samples=mem.consecutive_active_evidence,
                    now_mono=now_mono,
                    backoff_until_mono=mem.nvml_backoff_until_mono,
                    config=self.config,
                )
                reval_auth.revalidated_before_call = True

                if reval_auth.authorized:
                    auth = reval_auth
                    nvml_res, nvml_warnings = self._run_nvml_enrichment(ad, mem, now_mono)
                    ad_warnings.extend(nvml_warnings)
                    if (
                        nvml_res.succeeded
                        and nvml_res.power_status != NvmlMetricStatus.ANOMALY
                        and nvml_res.util_available is not False
                    ):
                        any_nvml_authorized = True
                else:
                    reval_auth.revoked_on_revalidation = True
                    auth = reval_auth
                    next_state = reval_state
                    state_reason = f"revoked_before_nvml({';'.join(reval_auth.reasons)})"
                    ad_warnings.append(state_reason)
                    nvml_res = NvmlEnrichmentResult(
                        attempted=False,
                        succeeded=False,
                        skipped_reason=state_reason,
                    )

            backoff_rem = max(0.0, round(mem.nvml_backoff_until_mono - now_mono, 2))
            coordinated[luid] = CoordinatedGpuAdapterSnapshot(
                adapter_luid=luid,
                vendor_id=ad.dxgi.vendor_id,
                vendor_name=ad.dxgi.vendor_name,
                model_name=ad.dxgi.description,
                gpu_role=ad.dxgi.gpu_role,
                state=next_state,
                state_reason=state_reason,
                pnp_power_state=pnp_state.power_state,
                pnp_is_started=pnp_state.is_started,
                pnp_problem_code=pnp_state.problem_code,
                pdh=pdh_ad,
                activity=activity,
                nvml_auth=auth,
                nvml=nvml_res,
                consecutive_active_samples=mem.consecutive_active_evidence,
                consecutive_suspended_samples=mem.consecutive_suspended_evidence,
                nvml_backoff_remaining_s=backoff_rem,
                warnings=ad_warnings,
                device_id=ad.dxgi.device_id,
                dxgi_index=ad.dxgi.dxgi_index,
                driver_version=ad.driver_version,
                dxgi_dedicated_vram_bytes=ad.dxgi.dedicated_vram_bytes,
                dxgi_shared_system_bytes=ad.dxgi.shared_system_bytes,
            )

        self._maybe_idle_shutdown_nvml(now_mono, any_nvml_authorized)

        return HybridGpuCoordinatorSnapshot(
            timestamp_monotonic_s=now_mono,
            adapters=coordinated,
            nvml_session_owned=self._nvml_owned_session,
            unmatched_pdh_luids=list(pdh_result.unmatched_luids),
            errors=errors,
            warnings=warnings,
        )

    def close(self) -> None:
        """Close PDH collector and shutdown NVML ONLY if this coordinator initialized it."""
        if self._pdh_collector is not None:
            try:
                self._pdh_collector.close()
            finally:
                self._pdh_collector = None
        if self._nvml_owned_session and self._nvml_backend is not None:
            self._shutdown_owned_nvml("coordinator_close")
        self._initialized = False

    def __enter__(self) -> HybridGpuCoordinator:
        self.initialize()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()
