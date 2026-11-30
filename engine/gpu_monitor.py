"""Hybrid GPU telemetry monitor bridging HybridGpuCoordinator to GpuSample & SensorReading.

Architecture (Etapa 2D-2):
- HybridGpuCoordinator is the SINGLE owner of NVML initialization, polling, and shutdown.
- Bootstrap (`initialize()`) performs strictly passive DXGI + PnP + WDDM PDH setup with
  ZERO NVML calls (preserving NVIDIA Optimus D3 sleep).
- Per-adapter identity uses `adapter_luid`; `gpu_index` is strictly ordinal (0..N-1).
- `vram_total_bytes` preserves DXGI `DedicatedVideoMemory` origin.
- Missing or anomalous metrics are never replaced with 0; legitimate 0 values are preserved.
- Per-process metrics are kept strictly separated by `adapter_luid` (never summed across GPUs).
"""

from __future__ import annotations

import json
import logging
from typing import Any

from engine.gpu_coordinator import (
    CoordinatedGpuAdapterSnapshot,
    GpuRuntimeState,
    HybridGpuCoordinator,
    HybridGpuCoordinatorSnapshot,
    NvmlBackendProtocol,
    RawNvmlSample,
)
from engine.gpu_pdh import PdhTelemetryStatus
from engine.gpu_topology import VENDOR_NVIDIA, PhysicalGpuAdapter
from shared.constants import (
    DataProvenance,
    PowerMetricStatus,
    SensorStatus,
    power_status_to_sensor_status,
)
from shared.models import GpuSample, SensorReading

logger = logging.getLogger("wsm.gpu")

try:
    import pynvml  # type: ignore[import-untyped]
except Exception:  # pragma: no cover - fallback when package absent
    pynvml = None

_EXCLUDED_PROCESS_PIDS = frozenset({0, 4})


def _decode(val: Any) -> str:
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return str(val)


def _runtime_state_to_sensor_status(state: GpuRuntimeState) -> SensorStatus:
    """Map per-adapter coordinator runtime state to legacy GpuSample.status."""
    if state in (GpuRuntimeState.ACTIVE, GpuRuntimeState.IDLE, GpuRuntimeState.SUSPENDED):
        return SensorStatus.AVAILABLE
    if state == GpuRuntimeState.ERROR:
        return SensorStatus.READ_ERROR
    return SensorStatus.UNAVAILABLE


def _resolve_adapter_power_status(snap: CoordinatedGpuAdapterSnapshot) -> PowerMetricStatus:
    """Resolve unambiguous PowerMetricStatus for any physical GPU adapter."""
    if snap.vendor_id != VENDOR_NVIDIA and not snap.nvml.attempted:
        return PowerMetricStatus.NOT_SUPPORTED
    if snap.nvml.attempted:
        return (
            snap.nvml.power_status
            if isinstance(snap.nvml.power_status, PowerMetricStatus)
            else PowerMetricStatus(snap.nvml.power_status)
        )
    if snap.nvml.skipped_reason == "no_nvml_backend_configured":
        return PowerMetricStatus.UNAVAILABLE
    return PowerMetricStatus.SKIPPED


class PynvmlBackend:
    """Lazy NVML backend implementing NvmlBackendProtocol for HybridGpuCoordinator.

    Never initializes NVML during construction; `init()` and `collect_adapter()` are
    called exclusively by HybridGpuCoordinator after fail-closed authorization passes.
    """

    def __init__(self, nvml_module: Any | None = None) -> None:
        self._nvml = pynvml if nvml_module is None else nvml_module
        self._initialized = False

    def init(self) -> tuple[bool, str]:
        if self._nvml is None:
            return False, "pynvml_not_installed"
        try:
            self._nvml.nvmlInit()
            self._initialized = True
            return True, ""
        except Exception as exc:
            self._initialized = False
            return False, f"{type(exc).__name__}: {exc}"

    def shutdown(self) -> None:
        if self._initialized and self._nvml is not None:
            try:
                self._nvml.nvmlShutdown()
            except Exception as exc:
                logger.debug("NVML shutdown warning: %s", exc)
        self._initialized = False

    def _safe_call(self, fn: Any, *args: Any) -> tuple[Any, bool, bool, str]:
        """Return ``(value, ok, not_supported, error_detail)``."""
        try:
            return fn(*args), True, False, ""
        except Exception as exc:
            not_supp_cls = getattr(self._nvml, "NVMLError_NotSupported", None)
            if not_supp_cls is not None and isinstance(exc, not_supp_cls):
                return None, False, True, "NVML_ERROR_NOT_SUPPORTED"
            return None, False, False, f"{type(exc).__name__}: {exc}"

    def _find_device_handle(self, adapter: PhysicalGpuAdapter) -> tuple[Any | None, str]:
        assert self._nvml is not None
        try:
            count = int(self._nvml.nvmlDeviceGetCount())
        except Exception as exc:
            return None, f"nvmlDeviceGetCount_failed: {type(exc).__name__}: {exc}"
        if count <= 0:
            return None, "nvml_no_devices"

        handles: list[Any] = []
        for idx in range(count):
            try:
                handles.append(self._nvml.nvmlDeviceGetHandleByIndex(idx))
            except Exception:
                continue
        if not handles:
            return None, "nvml_no_accessible_handles"

        target_bus = adapter.pnp.pci_bus if adapter.pnp is not None else None
        target_dev = adapter.pnp.pci_device if adapter.pnp is not None else None
        target_dev_id = adapter.dxgi.device_id & 0xFFFF

        # 1. Exact PCI bus + device match (most reliable when multiple NVIDIA GPUs exist)
        if target_bus is not None and target_dev is not None:
            for handle in handles:
                pci, ok, _, _ = self._safe_call(self._nvml.nvmlDeviceGetPciInfo, handle)
                if ok and pci is not None:
                    bus = getattr(pci, "bus", None)
                    dev = getattr(pci, "device", None)
                    if bus == target_bus and dev == target_dev:
                        return handle, ""

        # 2. PCI Device ID match
        for handle in handles:
            pci, ok, _, _ = self._safe_call(self._nvml.nvmlDeviceGetPciInfo, handle)
            if ok and pci is not None:
                pci_dev_id = getattr(pci, "pciDeviceId", None)
                if isinstance(pci_dev_id, int) and ((pci_dev_id >> 16) & 0xFFFF) == target_dev_id:
                    return handle, ""

        # 3. Single NVIDIA device fallback
        if len(handles) == 1:
            return handles[0], ""
        return None, f"nvml_adapter_not_matched(device_id=0x{target_dev_id:04X})"

    def collect_adapter(self, adapter: PhysicalGpuAdapter) -> RawNvmlSample:
        if self._nvml is None or not self._initialized:
            return RawNvmlSample(ok=False, error_detail="nvml_not_initialized")

        handle, err = self._find_device_handle(adapter)
        if handle is None:
            return RawNvmlSample(ok=False, error_detail=err)

        util_obj, util_ok, _, util_err = self._safe_call(
            self._nvml.nvmlDeviceGetUtilizationRates, handle
        )
        util_gpu = float(util_obj.gpu) if util_ok and util_obj is not None else None
        util_mem = float(util_obj.memory) if util_ok and util_obj is not None else None

        mem_obj, mem_ok, _, _ = self._safe_call(self._nvml.nvmlDeviceGetMemoryInfo, handle)
        vram_used = int(mem_obj.used) if mem_ok and mem_obj is not None else None
        vram_total = int(mem_obj.total) if mem_ok and mem_obj is not None else None

        temp_val, temp_ok, _, _ = self._safe_call(
            self._nvml.nvmlDeviceGetTemperature, handle, self._nvml.NVML_TEMPERATURE_GPU
        )
        temp_c = float(temp_val) if temp_ok and temp_val is not None else None

        pwr_mw, pwr_ok, pwr_ns, pwr_err = self._safe_call(self._nvml.nvmlDeviceGetPowerUsage, handle)
        raw_power_mw = int(pwr_mw) if pwr_ok and pwr_mw is not None else None

        plim_mw, plim_ok, _, _ = self._safe_call(
            self._nvml.nvmlDeviceGetEnforcedPowerLimit, handle
        )
        enforced_limit_mw = int(plim_mw) if plim_ok and plim_mw is not None else None

        max_limit_mw: int | None = None
        constraints_fn = getattr(self._nvml, "nvmlDeviceGetPowerManagementLimitConstraints", None)
        if constraints_fn is not None:
            c_val, c_ok, _, _ = self._safe_call(constraints_fn, handle)
            if c_ok and isinstance(c_val, (tuple, list)) and len(c_val) >= 2:
                max_limit_mw = int(c_val[1])

        clk_gr, clk_gr_ok, _, _ = self._safe_call(
            self._nvml.nvmlDeviceGetClockInfo, handle, self._nvml.NVML_CLOCK_GRAPHICS
        )
        clock_graphics_mhz = float(clk_gr) if clk_gr_ok and clk_gr is not None else None

        clk_mem, clk_mem_ok, _, _ = self._safe_call(
            self._nvml.nvmlDeviceGetClockInfo, handle, self._nvml.NVML_CLOCK_MEM
        )
        clock_memory_mhz = float(clk_mem) if clk_mem_ok and clk_mem is not None else None

        pstate: int | None = None
        pstate_fn = getattr(self._nvml, "nvmlDeviceGetPerformanceState", None)
        if pstate_fn is not None:
            ps_val, ps_ok, _, _ = self._safe_call(pstate_fn, handle)
            if ps_ok and ps_val is not None:
                pstate = int(ps_val)

        return RawNvmlSample(
            ok=True,
            util_gpu_percent=util_gpu,
            util_mem_percent=util_mem,
            util_available=util_ok,
            util_error=util_err,
            temp_c=temp_c,
            raw_power_mw=raw_power_mw,
            power_not_supported=pwr_ns,
            power_error="" if (pwr_ok or pwr_ns) else pwr_err,
            enforced_power_limit_mw=enforced_limit_mw,
            max_power_limit_mw=max_limit_mw,
            clock_graphics_mhz=clock_graphics_mhz,
            clock_memory_mhz=clock_memory_mhz,
            pstate=pstate,
            vram_used_bytes=vram_used,
            vram_total_bytes=vram_total,
        )


def normalize_coordinator_snapshot(
    snapshot: HybridGpuCoordinatorSnapshot,
) -> tuple[
    list[GpuSample],
    list[SensorReading],
    dict[int, int],
    dict[int, dict[str, dict[str, Any]]],
]:
    """Normalize a HybridGpuCoordinatorSnapshot into v4 GpuSamples, SensorReadings, and PID maps.

    Invariants preserved:
    - `gpu_index` is strictly ordinal (0..N-1); `adapter_luid` is primary identity.
    - `vram_total_bytes` preserves DXGI DedicatedVideoMemory origin when available.
    - Missing or anomalous values remain `None` (never converted to 0).
    - Legitimate `0` / `0.0` values are preserved.
    - Per-process utilization and memory are kept strictly separate by `adapter_luid`
      and are NEVER summed across adapters.
    """
    samples: list[GpuSample] = []
    sensors: list[SensorReading] = []
    pid_vram_map: dict[int, int] = {}
    pid_gpu_by_adapter: dict[int, dict[str, dict[str, Any]]] = {}

    for ordinal_idx, snap in enumerate(snapshot.adapters.values()):
        pdh = snap.pdh
        nvml = snap.nvml

        # Utilization: WDDM PDH peak across individual engine types (never cross-type sum)
        util_gpu: float | None = None
        engines_json: str | None = None
        if pdh is not None and pdh.engine_status == PdhTelemetryStatus.AVAILABLE:
            util_gpu = pdh.peak_engine_utilization_percent
            engines_json = json.dumps(
                pdh.utilization_by_engine_type, separators=(",", ":"), sort_keys=True
            )
        elif nvml.succeeded and nvml.util_available and nvml.util_gpu_percent is not None:
            util_gpu = nvml.util_gpu_percent

        util_mem = nvml.util_mem_percent if (nvml.succeeded and nvml.util_available) else None

        # Memory: preserve DXGI origin for vram_total_bytes & shared_mem_total_bytes
        if snap.dxgi_dedicated_vram_bytes is not None:
            vram_total: int | None = snap.dxgi_dedicated_vram_bytes
        elif nvml.succeeded:
            vram_total = nvml.vram_total_bytes
        else:
            vram_total = None

        if pdh is not None and pdh.memory.dedicated_usage_bytes is not None:
            vram_used: int | None = pdh.memory.dedicated_usage_bytes
        elif nvml.succeeded:
            vram_used = nvml.vram_used_bytes
        else:
            vram_used = None

        shared_used = pdh.memory.shared_usage_bytes if pdh is not None else None
        if snap.dxgi_shared_system_bytes is not None:
            shared_total: int | None = snap.dxgi_shared_system_bytes
        elif pdh is not None:
            shared_total = pdh.memory.shared_limit_bytes
        else:
            shared_total = None

        power_status = _resolve_adapter_power_status(snap)
        power_w = nvml.power_w if nvml.succeeded else None
        raw_power_mw = nvml.raw_power_mw if nvml.attempted else None
        power_anomaly_reason = nvml.power_anomaly_reason or None

        temp_c = nvml.temp_c if nvml.succeeded else None
        power_limit_w = nvml.enforced_power_limit_w if nvml.succeeded else None
        clock_graphics_mhz = nvml.clock_graphics_mhz if nvml.succeeded else None
        clock_memory_mhz = nvml.clock_memory_mhz if nvml.succeeded else None
        pstate = nvml.pstate if nvml.succeeded else None

        # Per-adapter process attribution (strictly isolated by adapter_luid, never summed across GPUs)
        active_procs_list: list[dict[str, Any]] = []
        if pdh is not None:
            for (pid, proc_luid), pusage in sorted(pdh.processes.items()):
                if proc_luid != snap.adapter_luid or pid in _EXCLUDED_PROCESS_PIDS:
                    continue
                entry: dict[str, Any] = {"gpu_role": snap.gpu_role}
                if pusage.peak_engine_utilization_percent is not None:
                    entry["peak_util_percent"] = pusage.peak_engine_utilization_percent
                if pusage.engine_utilization_by_type:
                    entry["engines"] = dict(pusage.engine_utilization_by_type)
                if pusage.dedicated_memory_bytes is not None:
                    entry["dedicated_vram_bytes"] = pusage.dedicated_memory_bytes
                if pusage.shared_memory_bytes is not None:
                    entry["shared_mem_bytes"] = pusage.shared_memory_bytes
                if pusage.total_committed_bytes is not None:
                    entry["total_committed_bytes"] = pusage.total_committed_bytes

                pid_gpu_by_adapter.setdefault(pid, {})[snap.adapter_luid] = entry

                if pusage.dedicated_memory_bytes is not None:
                    # Legacy single-scalar map keeps max across adapters (NEVER sums across GPUs)
                    prev = pid_vram_map.get(pid)
                    pid_vram_map[pid] = (
                        pusage.dedicated_memory_bytes
                        if prev is None
                        else max(prev, pusage.dedicated_memory_bytes)
                    )

                if (pusage.dedicated_memory_bytes or 0) > 0 or (
                    pusage.peak_engine_utilization_percent or 0.0
                ) > 0.0:
                    proc_item: dict[str, Any] = {"pid": pid}
                    if pusage.dedicated_memory_bytes is not None:
                        proc_item["vram_bytes"] = pusage.dedicated_memory_bytes
                    if pusage.peak_engine_utilization_percent is not None:
                        proc_item["peak_util_pct"] = pusage.peak_engine_utilization_percent
                    active_procs_list.append(proc_item)

        fan_status = (
            SensorStatus.NOT_SUPPORTED
            if snap.vendor_id != VENDOR_NVIDIA
            else SensorStatus.UNAVAILABLE
        )

        samples.append(
            GpuSample(
                gpu_index=ordinal_idx,
                name=snap.model_name,
                driver_version=snap.driver_version or "unknown",
                status=_runtime_state_to_sensor_status(snap.state),
                util_gpu_percent=util_gpu,
                util_mem_percent=util_mem,
                vram_total_bytes=vram_total,
                vram_used_bytes=vram_used,
                temp_c=temp_c,
                power_w=power_w,
                power_limit_w=power_limit_w,
                clock_graphics_mhz=clock_graphics_mhz,
                clock_memory_mhz=clock_memory_mhz,
                fan_percent=None,
                fan_status=fan_status,
                active_processes_json=json.dumps(active_procs_list, separators=(",", ":")),
                provenance=DataProvenance.MEASURED,
                adapter_luid=snap.adapter_luid,
                vendor_id=snap.vendor_id,
                device_id=snap.device_id,
                gpu_role=snap.gpu_role,
                runtime_state=snap.state.value,
                pnp_power_state=snap.pnp_power_state.reported_state.value,
                pnp_power_semantics=snap.pnp_power_state.semantics.value,
                shared_mem_used_bytes=shared_used,
                shared_mem_total_bytes=shared_total,
                engines_json=engines_json,
                raw_power_mw=raw_power_mw,
                power_status=power_status,
                power_anomaly_reason=power_anomaly_reason,
                nvml_authorized=bool(snap.nvml_auth.authorized),
                pstate=pstate,
            )
        )

        # Emit explicit SensorReadings mapped cleanly from PowerMetricStatus -> SensorStatus
        pwr_sensor_status = power_status_to_sensor_status(power_status)
        if snap.vendor_id == VENDOR_NVIDIA:
            nvml_failed = nvml.attempted and not nvml.succeeded
            fallback_st = SensorStatus.READ_ERROR if nvml_failed else SensorStatus.UNAVAILABLE
            pwr_detail = power_anomaly_reason or (
                nvml.error_detail if nvml_failed else nvml.skipped_reason
            )
            sensors.extend(
                [
                    SensorReading(
                        hardware_name=snap.model_name,
                        hardware_type="gpu_nvidia",
                        sensor_name="GPU Core Temperature",
                        sensor_type="temperature",
                        value=temp_c,
                        unit="C",
                        status=SensorStatus.AVAILABLE if temp_c is not None else fallback_st,
                        source_provider="nvml",
                        provenance=DataProvenance.MEASURED,
                        detail=nvml.error_detail if nvml_failed else nvml.skipped_reason,
                    ),
                    SensorReading(
                        hardware_name=snap.model_name,
                        hardware_type="gpu_nvidia",
                        sensor_name="GPU Package Power",
                        sensor_type="power",
                        value=power_w,
                        unit="W",
                        status=pwr_sensor_status,
                        source_provider="nvml",
                        provenance=DataProvenance.MEASURED,
                        detail=pwr_detail,
                    ),
                    SensorReading(
                        hardware_name=snap.model_name,
                        hardware_type="gpu_nvidia",
                        sensor_name="GPU Power Limit",
                        sensor_type="power",
                        value=power_limit_w,
                        unit="W",
                        status=SensorStatus.AVAILABLE if power_limit_w is not None else fallback_st,
                        source_provider="nvml",
                        provenance=DataProvenance.MEASURED,
                        detail=nvml.error_detail if nvml_failed else nvml.skipped_reason,
                    ),
                    SensorReading(
                        hardware_name=snap.model_name,
                        hardware_type="gpu_nvidia",
                        sensor_name="GPU Graphics Clock",
                        sensor_type="clock",
                        value=clock_graphics_mhz,
                        unit="MHz",
                        status=(
                            SensorStatus.AVAILABLE
                            if clock_graphics_mhz is not None
                            else fallback_st
                        ),
                        source_provider="nvml",
                        provenance=DataProvenance.MEASURED,
                        detail=nvml.error_detail if nvml_failed else nvml.skipped_reason,
                    ),
                    SensorReading(
                        hardware_name=snap.model_name,
                        hardware_type="gpu_nvidia",
                        sensor_name="GPU Memory Clock",
                        sensor_type="clock",
                        value=clock_memory_mhz,
                        unit="MHz",
                        status=(
                            SensorStatus.AVAILABLE if clock_memory_mhz is not None else fallback_st
                        ),
                        source_provider="nvml",
                        provenance=DataProvenance.MEASURED,
                        detail=nvml.error_detail if nvml_failed else nvml.skipped_reason,
                    ),
                ]
            )
        else:
            sensors.append(
                SensorReading(
                    hardware_name=snap.model_name,
                    hardware_type=f"gpu_{snap.gpu_role or 'other'}",
                    sensor_name="GPU Package Power",
                    sensor_type="power",
                    value=None,
                    unit="W",
                    status=pwr_sensor_status,
                    source_provider="wddm_pdh",
                    provenance=DataProvenance.MEASURED,
                    detail="adapter_package_power_not_supported",
                )
            )

    return samples, sensors, pid_vram_map, pid_gpu_by_adapter


class GpuMonitor:
    """Hybrid GPU collector delegating exclusively to HybridGpuCoordinator (single NVML owner)."""

    def __init__(
        self,
        enabled: bool = True,
        retry_interval_seconds: float = 30.0,
        *,
        coordinator: HybridGpuCoordinator | None = None,
        nvml_backend: NvmlBackendProtocol | None = None,
        enable_nvml: bool = True,
    ) -> None:
        self.enabled = enabled
        self.retry_interval_seconds = retry_interval_seconds
        if coordinator is not None:
            self._coordinator = coordinator
        else:
            backend: NvmlBackendProtocol | None
            if nvml_backend is not None:
                backend = nvml_backend
            elif enable_nvml and pynvml is not None:
                backend = PynvmlBackend()
            else:
                backend = None
            self._coordinator = HybridGpuCoordinator(nvml_backend=backend)
        self._initialized = False
        self._last_snapshot: HybridGpuCoordinatorSnapshot | None = None

    @property
    def coordinator(self) -> HybridGpuCoordinator:
        return self._coordinator

    @property
    def is_available(self) -> bool:
        return self._initialized and len(self._coordinator.adapters) > 0

    @property
    def last_snapshot(self) -> HybridGpuCoordinatorSnapshot | None:
        return self._last_snapshot

    def initialize(self) -> bool:
        """Initialize topology + passive WDDM PDH only (guaranteed ZERO NVML calls)."""
        if not self.enabled:
            return False
        ok = self._coordinator.initialize()
        self._initialized = self._coordinator.is_initialized
        if self._initialized:
            logger.info(
                "Hybrid GPU monitor initialized passively: %d physical adapter(s) (pdh_ok=%s)",
                len(self._coordinator.adapters),
                ok,
            )
        return self._initialized and len(self._coordinator.adapters) > 0

    def shutdown(self) -> None:
        self._coordinator.close()
        self._initialized = False

    def collect_hybrid(
        self,
    ) -> tuple[
        list[GpuSample],
        list[SensorReading],
        dict[int, int],
        dict[int, dict[str, dict[str, Any]]],
    ]:
        """Collect normalized v4 GPU samples, sensors, legacy PID VRAM, and per-LUID PID maps."""
        if not self.enabled:
            return [], [], {}, {}
        if not self._initialized:
            self.initialize()
            if not self._initialized:
                return [], [], {}, {}

        snapshot = self._coordinator.collect()
        self._last_snapshot = snapshot
        return normalize_coordinator_snapshot(snapshot)

    def collect(self) -> tuple[list[GpuSample], list[SensorReading], dict[int, int]]:
        """Legacy-compatible 3-tuple collection wrapper."""
        samples, sensors, pid_vram_map, _ = self.collect_hybrid()
        return samples, sensors, pid_vram_map
