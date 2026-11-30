"""Hardware-free unit tests for Etapa 2D-2 (Hybrid GPU integration, normalization, persistence, IPC).

Uses exclusively mocked topology/PDH/PnP/NVML doubles and temporary SQLite DBs in tmp_path.
Zero real NVML calls, zero real DB writes, and zero service interactions.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from engine.collector import TelemetryCollector
from engine.config import AppConfig
from engine.database import MonitorDatabase, format_utc_from_ns
from engine.gpu_coordinator import (
    AdapterActivityEvidence,
    CoordinatedGpuAdapterSnapshot,
    CoordinatorPolicyConfig,
    GpuRuntimeState,
    HybridGpuCoordinator,
    HybridGpuCoordinatorSnapshot,
    NvmlAuthDecision,
    NvmlEnrichmentResult,
    NvmlMetricStatus,
    PnpLiveProbeState,
    RawNvmlSample,
)
from engine.gpu_monitor import (
    GpuMonitor,
    PynvmlBackend,
    normalize_coordinator_snapshot,
)
from engine.gpu_pdh import (
    GpuAdapterMemorySnapshot,
    GpuAdapterPdhSnapshot,
    GpuPdhCollectionResult,
    GpuProcessUsage,
    PdhTelemetryStatus,
)
from engine.gpu_topology import (
    VENDOR_INTEL,
    VENDOR_NVIDIA,
    DevicePowerStateInfo,
    DxgiAdapterRecord,
    PciDevicePowerState,
    PhysicalGpuAdapter,
    PnpDisplayDeviceRecord,
    PowerStateSemantics,
)
from engine.ipc_server import sanitize_ipc_snapshot
from engine.main import MonitorEngine
from engine.process_tracker import ProcessTracker
from shared.constants import (
    DB_SCHEMA_VERSION,
    PowerMetricStatus,
    SensorStatus,
    SessionPhase,
    power_status_to_sensor_status,
)
from shared.models import (
    CpuSample,
    GpuSample,
    RamSample,
    SessionRecord,
    TelemetryBatchItem,
)

INTEL_LUID = "luid_0x00000000_0x00010a4c"
NVIDIA_LUID = "luid_0x00000000_0x00011c84"


def _make_adapter(
    *,
    luid: str,
    dxgi_index: int,
    vendor_id: int,
    device_id: int,
    model: str,
    role: str,
    driver_version: str,
    vram_bytes: int,
    shared_bytes: int,
    pci_bus: int = 1,
    pci_device: int = 0,
) -> PhysicalGpuAdapter:
    pwr = DevicePowerStateInfo(
        reported_state=PciDevicePowerState.D0,
        semantics=PowerStateSemantics.PNP_MOST_RECENT_REPORTED,
        is_live_verified=False,
    )
    dxgi = DxgiAdapterRecord(
        dxgi_index=dxgi_index,
        description=model,
        vendor_id=vendor_id,
        vendor_name="NVIDIA" if vendor_id == VENDOR_NVIDIA else "Intel",
        device_id=device_id,
        subsys_id=0,
        revision=0,
        dedicated_vram_bytes=vram_bytes,
        dedicated_system_bytes=0,
        shared_system_bytes=shared_bytes,
        luid_high=0,
        luid_low=int(luid.split("_")[-1], 16),
        adapter_luid=luid,
        flags=0,
        is_software=False,
        is_remote=False,
        gpu_role=role,
    )
    pnp = PnpDisplayDeviceRecord(
        instance_id=f"PCI\\VEN_{vendor_id:04X}&DEV_{device_id:04X}\\0000",
        friendly_name=model,
        driver_version=driver_version,
        location_info=f"PCI bus {pci_bus}, device {pci_device}, function 0",
        vendor_id=vendor_id,
        device_id=device_id,
        subsys_id=0,
        revision=0,
        pci_bus=pci_bus,
        pci_device=pci_device,
        pci_function=0,
        is_started=True,
        problem_code=0,
        power_state=pwr,
    )
    return PhysicalGpuAdapter(
        dxgi=dxgi,
        pnp=pnp,
        pnp_matched=True,
        match_confidence="exact_pci_ids",
        driver_version=driver_version,
        power_state=pwr,
    )


class _ScriptedPdhCollector:
    def __init__(self, results: list[GpuPdhCollectionResult]) -> None:
        self._results = list(results)
        self._idx = 0
        self.closed = False

    def initialize(self) -> bool:
        return True

    def collect(self) -> GpuPdhCollectionResult:
        res = self._results[min(self._idx, len(self._results) - 1)]
        self._idx += 1
        return res

    def close(self) -> None:
        self.closed = True


class _ScriptedNvmlBackend:
    def __init__(self, samples: list[RawNvmlSample]) -> None:
        self._samples = list(samples)
        self._idx = 0
        self.init_calls = 0
        self.collect_calls = 0
        self.shutdown_calls = 0

    def init(self) -> tuple[bool, str]:
        self.init_calls += 1
        return True, ""

    def collect_adapter(self, _adapter: PhysicalGpuAdapter) -> RawNvmlSample:
        self.collect_calls += 1
        res = self._samples[min(self._idx, len(self._samples) - 1)]
        self._idx += 1
        return res

    def shutdown(self) -> None:
        self.shutdown_calls += 1


def _pnp_state(state: PciDevicePowerState) -> PnpLiveProbeState:
    return PnpLiveProbeState(
        pnp_matched=True,
        is_started=True,
        problem_code=0,
        power_state=DevicePowerStateInfo(
            reported_state=state,
            semantics=PowerStateSemantics.PNP_MOST_RECENT_REPORTED,
            is_live_verified=False,
        ),
    )


def _make_pdh_adapter(
    adapter: PhysicalGpuAdapter,
    *,
    engine_status: PdhTelemetryStatus = PdhTelemetryStatus.AVAILABLE,
    util_by_type: dict[str, float] | None = None,
    peak_util: float | None = None,
    dedicated_used: int | None = None,
    shared_used: int | None = None,
    processes: dict[tuple[int, str], GpuProcessUsage] | None = None,
) -> GpuAdapterPdhSnapshot:
    return GpuAdapterPdhSnapshot(
        adapter_luid=adapter.adapter_luid,
        dxgi_index=adapter.dxgi.dxgi_index,
        vendor_id=adapter.dxgi.vendor_id,
        vendor_name=adapter.vendor_name,
        model_name=adapter.model_name,
        gpu_role=adapter.gpu_role,
        engine_status=engine_status,
        has_observed_activity=(peak_util or 0.0) > 0.0,
        utilization_by_engine_type=dict(util_by_type or {}),
        peak_engine_utilization_percent=peak_util,
        peak_engine_type="3D" if peak_util is not None else None,
        memory=GpuAdapterMemorySnapshot(
            status=PdhTelemetryStatus.AVAILABLE
            if (dedicated_used is not None or shared_used is not None)
            else PdhTelemetryStatus.NO_DATA,
            dedicated_usage_bytes=dedicated_used,
            shared_usage_bytes=shared_used,
        ),
        processes=dict(processes or {}),
        valid_engine_samples=1 if engine_status == PdhTelemetryStatus.AVAILABLE else 0,
    )


def test_power_metric_status_unification_and_sensor_status_mapping() -> None:
    # Single source of truth: NvmlMetricStatus is PowerMetricStatus (no duplicate enum)
    assert NvmlMetricStatus is PowerMetricStatus
    assert [s.value for s in SensorStatus] == [
        "available",
        "unavailable",
        "not_supported",
        "read_error",
    ]

    assert power_status_to_sensor_status(PowerMetricStatus.AVAILABLE) == SensorStatus.AVAILABLE
    assert power_status_to_sensor_status(PowerMetricStatus.SKIPPED) == SensorStatus.UNAVAILABLE
    assert power_status_to_sensor_status(PowerMetricStatus.UNAVAILABLE) == SensorStatus.UNAVAILABLE
    assert (
        power_status_to_sensor_status(PowerMetricStatus.NOT_SUPPORTED)
        == SensorStatus.NOT_SUPPORTED
    )
    assert power_status_to_sensor_status(PowerMetricStatus.ERROR) == SensorStatus.READ_ERROR
    assert power_status_to_sensor_status(PowerMetricStatus.ANOMALY) == SensorStatus.READ_ERROR
    assert power_status_to_sensor_status(None) == SensorStatus.UNAVAILABLE

    # Valid strings accepted; invalid strings must raise ValueError (no silent coercion)
    assert power_status_to_sensor_status("skipped") == SensorStatus.UNAVAILABLE
    assert power_status_to_sensor_status("anomaly") == SensorStatus.READ_ERROR
    for invalid in ("bogus", "", "AVAILABLE"):
        with pytest.raises(ValueError):
            power_status_to_sensor_status(invalid)


def test_hybrid_normalization_multi_adapter_dxgi_vram_zeros_none_and_ordinal_index() -> None:
    # Reverse vendor order (NVIDIA at ordinal 0, Intel at ordinal 1) to prove gpu_index is strictly ordinal
    nvidia_ad = _make_adapter(
        luid=NVIDIA_LUID,
        dxgi_index=0,
        vendor_id=VENDOR_NVIDIA,
        device_id=0x28A1,
        model="NVIDIA GeForce RTX 4050 Laptop GPU",
        role="dgpu",
        driver_version="621.40",
        vram_bytes=6 * 1024**3,
        shared_bytes=4 * 1024**3,
    )
    intel_ad = _make_adapter(
        luid=INTEL_LUID,
        dxgi_index=1,
        vendor_id=VENDOR_INTEL,
        device_id=0xA7A0,
        model="Intel(R) UHD Graphics",
        role="igpu",
        driver_version="32.0.101.6737",
        vram_bytes=128 * 1024**2,
        shared_bytes=4 * 1024**3,
    )

    # NVIDIA reports legitimate zeros (0.0% util, 0 mW -> 0.0 W, pstate=0, 0 B dedicated used)
    # and an NVML vram_total_bytes DIFFERENT from DXGI -> DXGI origin MUST win!
    nv_snap = CoordinatedGpuAdapterSnapshot(
        adapter_luid=NVIDIA_LUID,
        vendor_id=VENDOR_NVIDIA,
        vendor_name="NVIDIA",
        model_name=nvidia_ad.model_name,
        gpu_role="dgpu",
        state=GpuRuntimeState.ACTIVE,
        state_reason="active",
        pnp_power_state=nvidia_ad.power_state,
        pnp_is_started=True,
        pnp_problem_code=0,
        pdh=_make_pdh_adapter(
            nvidia_ad,
            engine_status=PdhTelemetryStatus.AVAILABLE,
            util_by_type={"3D": 0.0, "Copy": 0.0},
            peak_util=0.0,
            dedicated_used=0,
            shared_used=0,
        ),
        activity=AdapterActivityEvidence(
            user_engine_active=True, user_peak_util_pct=0.0, user_peak_engine_type="3D"
        ),
        nvml_auth=NvmlAuthDecision(authorized=True, revalidated_before_call=True),
        nvml=NvmlEnrichmentResult(
            attempted=True,
            succeeded=True,
            util_gpu_percent=0.0,
            util_mem_percent=0.0,
            util_available=True,
            temp_c=45.0,
            raw_power_mw=0,
            power_w=0.0,
            power_status=PowerMetricStatus.AVAILABLE,
            enforced_power_limit_w=140.0,
            clock_graphics_mhz=210.0,
            clock_memory_mhz=405.0,
            pstate=0,
            vram_used_bytes=999,
            vram_total_bytes=6_000_000_000,  # Different from DXGI 6 GiB
        ),
        consecutive_active_samples=2,
        consecutive_suspended_samples=0,
        device_id=0x28A1,
        dxgi_index=0,
        driver_version="621.40",
        dxgi_dedicated_vram_bytes=6 * 1024**3,
        dxgi_shared_system_bytes=4 * 1024**3,
    )

    # Intel iGPU in WARMING_UP (missing PDH utilization -> MUST stay None, NOT 0.0!)
    igpu_snap = CoordinatedGpuAdapterSnapshot(
        adapter_luid=INTEL_LUID,
        vendor_id=VENDOR_INTEL,
        vendor_name="Intel",
        model_name=intel_ad.model_name,
        gpu_role="igpu",
        state=GpuRuntimeState.UNKNOWN,
        state_reason="warming_up",
        pnp_power_state=intel_ad.power_state,
        pnp_is_started=True,
        pnp_problem_code=0,
        pdh=_make_pdh_adapter(
            intel_ad,
            engine_status=PdhTelemetryStatus.WARMING_UP,
            util_by_type={},
            peak_util=None,
            dedicated_used=None,
            shared_used=None,
        ),
        activity=AdapterActivityEvidence(
            user_engine_active=False, user_peak_util_pct=None, user_peak_engine_type=None
        ),
        nvml_auth=NvmlAuthDecision(authorized=False, reasons=["non_nvidia_adapter"]),
        nvml=NvmlEnrichmentResult(attempted=False, succeeded=False, skipped_reason="non_nvidia"),
        consecutive_active_samples=0,
        consecutive_suspended_samples=0,
        device_id=0xA7A0,
        dxgi_index=1,
        driver_version="32.0.101.6737",
        dxgi_dedicated_vram_bytes=128 * 1024**2,
        dxgi_shared_system_bytes=4 * 1024**3,
    )

    coord_snap = HybridGpuCoordinatorSnapshot(
        timestamp_monotonic_s=100.0,
        adapters={NVIDIA_LUID: nv_snap, INTEL_LUID: igpu_snap},
        nvml_session_owned=True,
    )

    samples, sensors, _, _ = normalize_coordinator_snapshot(coord_snap)
    assert len(samples) == 2

    s_nv, s_intel = samples
    assert s_nv.gpu_index == 0 and s_nv.adapter_luid == NVIDIA_LUID and s_nv.gpu_role == "dgpu"
    assert s_intel.gpu_index == 1 and s_intel.adapter_luid == INTEL_LUID and s_intel.gpu_role == "igpu"

    # DXGI VRAM total origin preserved (6 GiB != NVML 6_000_000_000)
    assert s_nv.vram_total_bytes == 6 * 1024**3
    assert s_intel.vram_total_bytes == 128 * 1024**2

    # Legitimate zeros preserved strictly
    assert s_nv.util_gpu_percent == 0.0
    assert s_nv.vram_used_bytes == 0
    assert s_nv.shared_mem_used_bytes == 0
    assert s_nv.raw_power_mw == 0
    assert s_nv.power_w == 0.0
    assert s_nv.pstate == 0
    assert s_nv.power_status == PowerMetricStatus.AVAILABLE
    assert s_nv.nvml_authorized is True

    # Missing/warming_up values stay None (NEVER converted to 0)
    assert s_intel.status == SensorStatus.UNAVAILABLE
    assert s_intel.util_gpu_percent is None
    assert s_intel.engines_json is None
    assert s_intel.vram_used_bytes is None
    assert s_intel.shared_mem_used_bytes is None
    assert s_intel.power_w is None
    assert s_intel.raw_power_mw is None
    assert s_intel.power_status == PowerMetricStatus.NOT_SUPPORTED
    assert s_intel.nvml_authorized is False

    intel_pwr_sensors = [
        s for s in sensors if s.hardware_type == "gpu_igpu" and s.sensor_name == "GPU Package Power"
    ]
    assert len(intel_pwr_sensors) == 1
    assert intel_pwr_sensors[0].value is None
    assert intel_pwr_sensors[0].status == SensorStatus.NOT_SUPPORTED


def test_hybrid_monitor_nvml_absent_skipped_error_and_590006mw_anomaly() -> None:
    nvidia_ad = _make_adapter(
        luid=NVIDIA_LUID,
        dxgi_index=0,
        vendor_id=VENDOR_NVIDIA,
        device_id=0x28A1,
        model="NVIDIA GeForce RTX 4050 Laptop GPU",
        role="dgpu",
        driver_version="621.40",
        vram_bytes=6 * 1024**3,
        shared_bytes=4 * 1024**3,
    )
    active_proc = {
        (5000, NVIDIA_LUID): GpuProcessUsage(
            pid=5000,
            adapter_luid=NVIDIA_LUID,
            engine_utilization_by_type={"3D": 25.0},
            peak_engine_utilization_percent=25.0,
            dedicated_memory_bytes=256 * 1024**2,
            engine_status=PdhTelemetryStatus.AVAILABLE,
            memory_status=PdhTelemetryStatus.AVAILABLE,
        )
    }
    active_pdh = GpuPdhCollectionResult(
        timestamp_monotonic_s=10.0,
        collect_duration_ms=1.0,
        is_rate_ready=True,
        adapters={
            NVIDIA_LUID: _make_pdh_adapter(
                nvidia_ad,
                util_by_type={"3D": 25.0},
                peak_util=25.0,
                dedicated_used=256 * 1024**2,
                shared_used=16 * 1024**2,
                processes=active_proc,
            )
        },
    )
    idle_pdh = GpuPdhCollectionResult(
        timestamp_monotonic_s=10.0,
        collect_duration_ms=1.0,
        is_rate_ready=True,
        adapters={
            NVIDIA_LUID: _make_pdh_adapter(
                nvidia_ad,
                util_by_type={"3D": 0.0},
                peak_util=0.0,
                dedicated_used=0,
                shared_used=0,
            )
        },
    )

    # Case A: Absence of NVML backend -> UNAVAILABLE (never crashes, never fabricates 0 W)
    coord_no_nvml = HybridGpuCoordinator(
        topology=[nvidia_ad],
        pdh_collector=_ScriptedPdhCollector([active_pdh, active_pdh]),
        pnp_power_refresher=lambda _ads: ({NVIDIA_LUID: _pnp_state(PciDevicePowerState.D0)}, []),
        nvml_backend=None,
    )
    mon_no_nvml = GpuMonitor(enabled=True, coordinator=coord_no_nvml)
    assert mon_no_nvml.initialize() is True
    mon_no_nvml.collect_hybrid()  # tick 1 (hysteresis 1/2 -> SKIPPED)
    s_a, sensors_a, _, _ = mon_no_nvml.collect_hybrid()  # tick 2 (authorized, no backend -> UNAVAILABLE)
    assert s_a[0].power_status == PowerMetricStatus.UNAVAILABLE
    assert s_a[0].power_w is None
    assert s_a[0].raw_power_mw is None
    pwr_sensor_a = next(s for s in sensors_a if s.sensor_name == "GPU Package Power")
    assert pwr_sensor_a.status == SensorStatus.UNAVAILABLE and pwr_sensor_a.value is None
    mon_no_nvml.shutdown()

    # Case B: D3 sleep -> SKIPPED with ZERO NVML calls
    nvml_d3 = _ScriptedNvmlBackend([])
    coord_d3 = HybridGpuCoordinator(
        topology=[nvidia_ad],
        pdh_collector=_ScriptedPdhCollector([idle_pdh]),
        pnp_power_refresher=lambda _ads: ({NVIDIA_LUID: _pnp_state(PciDevicePowerState.D3)}, []),
        nvml_backend=nvml_d3,
    )
    mon_d3 = GpuMonitor(enabled=True, coordinator=coord_d3)
    mon_d3.initialize()
    s_b, sensors_b, _, _ = mon_d3.collect_hybrid()
    assert nvml_d3.init_calls == 0 and nvml_d3.collect_calls == 0
    assert s_b[0].power_status == PowerMetricStatus.SKIPPED
    assert s_b[0].power_w is None and s_b[0].raw_power_mw is None
    assert s_b[0].nvml_authorized is False
    pwr_sensor_b = next(s for s in sensors_b if s.sensor_name == "GPU Package Power")
    assert pwr_sensor_b.status == SensorStatus.UNAVAILABLE
    mon_d3.shutdown()

    # Case C: 590006 mW anomaly -> raw_power_mw preserved, power_w=None, status=ANOMALY, sensor=READ_ERROR
    nvml_anom = _ScriptedNvmlBackend(
        [
            RawNvmlSample(
                ok=True,
                util_gpu_percent=None,
                util_available=False,
                util_error="NVML_ERROR_UNKNOWN",
                temp_c=44.0,
                raw_power_mw=590006,
                enforced_power_limit_mw=140000,
                pstate=8,
            )
        ]
    )
    coord_anom = HybridGpuCoordinator(
        topology=[nvidia_ad],
        pdh_collector=_ScriptedPdhCollector([active_pdh, active_pdh]),
        pnp_power_refresher=lambda _ads: ({NVIDIA_LUID: _pnp_state(PciDevicePowerState.D0)}, []),
        nvml_backend=nvml_anom,
    )
    mon_anom = GpuMonitor(enabled=True, coordinator=coord_anom)
    mon_anom.initialize()
    assert nvml_anom.init_calls == 0  # Lazy init invariant!
    mon_anom.collect_hybrid()  # tick 1
    s_c, sensors_c, _, _ = mon_anom.collect_hybrid()  # tick 2
    assert nvml_anom.init_calls == 1 and nvml_anom.collect_calls == 1
    assert s_c[0].raw_power_mw == 590006
    assert s_c[0].power_w is None
    assert s_c[0].power_status == PowerMetricStatus.ANOMALY
    assert s_c[0].power_anomaly_reason is not None and "590006" in s_c[0].power_anomaly_reason
    pwr_sensor_c = next(s for s in sensors_c if s.sensor_name == "GPU Package Power")
    assert pwr_sensor_c.value is None and pwr_sensor_c.status == SensorStatus.READ_ERROR
    mon_anom.shutdown()
    assert nvml_anom.shutdown_calls == 1

    # Case D: NVML collection error -> ERROR, sensor=READ_ERROR
    nvml_err = _ScriptedNvmlBackend([RawNvmlSample(ok=False, error_detail="NVML_ERROR_GPU_IS_LOST")])
    coord_err = HybridGpuCoordinator(
        topology=[nvidia_ad],
        pdh_collector=_ScriptedPdhCollector([active_pdh, active_pdh]),
        pnp_power_refresher=lambda _ads: ({NVIDIA_LUID: _pnp_state(PciDevicePowerState.D0)}, []),
        nvml_backend=nvml_err,
        config=CoordinatorPolicyConfig(k_enter_active=2),
    )
    mon_err = GpuMonitor(enabled=True, coordinator=coord_err)
    mon_err.initialize()
    mon_err.collect_hybrid()
    s_d, sensors_d, _, _ = mon_err.collect_hybrid()
    assert s_d[0].power_status == PowerMetricStatus.ERROR
    assert s_d[0].power_w is None
    pwr_sensor_d = next(s for s in sensors_d if s.sensor_name == "GPU Package Power")
    assert pwr_sensor_d.status == SensorStatus.READ_ERROR
    mon_err.shutdown()


def test_per_process_metrics_never_summed_across_adapters_and_persisted_to_sqlite_v4(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    intel_ad = _make_adapter(
        luid=INTEL_LUID,
        dxgi_index=0,
        vendor_id=VENDOR_INTEL,
        device_id=0xA7A0,
        model="Intel(R) UHD Graphics",
        role="igpu",
        driver_version="32.0.101.6737",
        vram_bytes=128 * 1024**2,
        shared_bytes=4 * 1024**3,
    )
    nvidia_ad = _make_adapter(
        luid=NVIDIA_LUID,
        dxgi_index=1,
        vendor_id=VENDOR_NVIDIA,
        device_id=0x28A1,
        model="NVIDIA GeForce RTX 4050 Laptop GPU",
        role="dgpu",
        driver_version="621.40",
        vram_bytes=6 * 1024**3,
        shared_bytes=4 * 1024**3,
    )

    pdh_result = GpuPdhCollectionResult(
        timestamp_monotonic_s=50.0,
        collect_duration_ms=1.5,
        is_rate_ready=True,
        adapters={
            INTEL_LUID: _make_pdh_adapter(
                intel_ad,
                util_by_type={"3D": 15.0},
                peak_util=15.0,
                dedicated_used=64 * 1024**2,
                shared_used=200 * 1024**2,
                processes={
                    (4242, INTEL_LUID): GpuProcessUsage(
                        pid=4242,
                        adapter_luid=INTEL_LUID,
                        engine_utilization_by_type={"3D": 15.0},
                        peak_engine_utilization_percent=15.0,
                        dedicated_memory_bytes=64 * 1024**2,
                        shared_memory_bytes=100 * 1024**2,
                        engine_status=PdhTelemetryStatus.AVAILABLE,
                        memory_status=PdhTelemetryStatus.AVAILABLE,
                    ),
                    (4, INTEL_LUID): GpuProcessUsage(
                        pid=4,
                        adapter_luid=INTEL_LUID,
                        engine_utilization_by_type={"Copy": 0.4},
                        peak_engine_utilization_percent=0.4,
                        engine_status=PdhTelemetryStatus.AVAILABLE,
                    ),
                },
            ),
            NVIDIA_LUID: _make_pdh_adapter(
                nvidia_ad,
                util_by_type={"3D": 60.0},
                peak_util=60.0,
                dedicated_used=512 * 1024**2,
                shared_used=16 * 1024**2,
                processes={
                    (4242, NVIDIA_LUID): GpuProcessUsage(
                        pid=4242,
                        adapter_luid=NVIDIA_LUID,
                        engine_utilization_by_type={"3D": 60.0},
                        peak_engine_utilization_percent=60.0,
                        dedicated_memory_bytes=512 * 1024**2,
                        shared_memory_bytes=16 * 1024**2,
                        engine_status=PdhTelemetryStatus.AVAILABLE,
                        memory_status=PdhTelemetryStatus.AVAILABLE,
                    )
                },
            ),
        },
    )

    nvml_ok = _ScriptedNvmlBackend(
        [
            RawNvmlSample(
                ok=True,
                util_gpu_percent=60.0,
                util_mem_percent=12.0,
                util_available=True,
                temp_c=58.0,
                raw_power_mw=35250,
                enforced_power_limit_mw=140000,
                clock_graphics_mhz=2100.0,
                clock_memory_mhz=8000.0,
                pstate=0,
            )
        ]
    )
    coord = HybridGpuCoordinator(
        topology=[intel_ad, nvidia_ad],
        pdh_collector=_ScriptedPdhCollector([pdh_result, pdh_result]),
        pnp_power_refresher=lambda _ads: (
            {
                INTEL_LUID: _pnp_state(PciDevicePowerState.D0),
                NVIDIA_LUID: _pnp_state(PciDevicePowerState.D0),
            },
            [],
        ),
        nvml_backend=nvml_ok,
    )
    gpu_mon = GpuMonitor(enabled=True, coordinator=coord)

    # Mock psutil.process_iter in ProcessTracker so PID 4242 appears deterministically
    @dataclass
    class _Mem:
        rss: int = 128 * 1024**2
        vms: int = 256 * 1024**2

    @dataclass
    class _Cpu:
        user: float = 1.0
        system: float = 0.5

    class _FakeProc:
        def __init__(self) -> None:
            self.info = {
                "pid": 4242,
                "ppid": 1000,
                "name": "hybrid_app.exe",
                "create_time": 1700000000.0,
                "memory_info": _Mem(),
                "cpu_times": _Cpu(),
            }

        def exe(self) -> str:
            return r"C:\Apps\hybrid_app.exe"

        def username(self) -> str:
            return "TEST\\user"

        def io_counters(self) -> Any:
            return None

    import engine.process_tracker as pt_mod

    monkeypatch.setattr(pt_mod.psutil, "process_iter", lambda attrs=None: [_FakeProc()])

    cfg = AppConfig(base_dir=tmp_path, config_path=tmp_path / "settings.json")
    cfg.engine.enable_gpu = True
    cfg.engine.enable_sensors = False
    cfg.engine.enable_network_process_mapping = False

    collector = TelemetryCollector(config=cfg, session_id="sess-2d2", gpu_monitor=gpu_mon)
    collector.initialize()
    try:
        # Tick 1 warms up hysteresis; Tick 2 authorizes NVML and collects full v4 batch
        collector.collect_once()
        collector._last_process_mono_ns = 0  # Force process snapshot on tick 2
        item = collector.collect_once()
    finally:
        collector.shutdown()

    assert len(item.gpus) == 2
    assert len(item.processes) == 1
    proc_snap = item.processes[0]
    assert proc_snap.pid == 4242
    # Must NEVER sum across adapters (60% != 75%, 512 MiB != 576 MiB)
    assert proc_snap.gpu_util_percent == 60.0
    assert proc_snap.gpu_vram_bytes == 512 * 1024**2
    assert proc_snap.gpu_usage_by_adapter_json is not None

    breakdown = json.loads(proc_snap.gpu_usage_by_adapter_json)
    assert set(breakdown.keys()) == {INTEL_LUID, NVIDIA_LUID}
    assert breakdown[INTEL_LUID]["peak_util_percent"] == 15.0
    assert breakdown[INTEL_LUID]["dedicated_vram_bytes"] == 64 * 1024**2
    assert breakdown[NVIDIA_LUID]["peak_util_percent"] == 60.0
    assert breakdown[NVIDIA_LUID]["dedicated_vram_bytes"] == 512 * 1024**2

    # PID 4 must not appear in per-adapter active_processes_json
    for g in item.gpus:
        pids = [entry["pid"] for entry in json.loads(g.active_processes_json)]
        assert 4 not in pids

    # End-to-end persistence to temporary SQLite v4 database
    db = MonitorDatabase(tmp_path / "e2e_2d2.db")
    db.open()
    try:
        assert db.get_schema_version() == DB_SCHEMA_VERSION == 4
        db.register_session(
            SessionRecord(
                session_id="sess-2d2",
                hostname="TEST-HOST",
                os_version="Windows 11",
                cpu_model="Test CPU",
                ram_total_bytes=8 * 1024**3,
                windows_boot_utc=item.timestamp_utc,
                engine_start_utc=item.timestamp_utc,
                engine_start_ns=item.timestamp_ns,
            )
        )
        assert db.write_batch([item]) == 1

        conn = db._require_conn()
        gpu_rows = [
            dict(r) for r in conn.execute("SELECT * FROM gpu_metrics ORDER BY gpu_index").fetchall()
        ]
        assert len(gpu_rows) == 2
        assert gpu_rows[0]["adapter_luid"] == INTEL_LUID
        assert gpu_rows[0]["power_status"] == "not_supported"
        assert gpu_rows[0]["nvml_authorized"] == 0
        assert gpu_rows[1]["adapter_luid"] == NVIDIA_LUID
        assert gpu_rows[1]["power_status"] == "available"
        assert gpu_rows[1]["raw_power_mw"] == 35250
        assert gpu_rows[1]["power_w"] == 35.25
        assert gpu_rows[1]["nvml_authorized"] == 1
        assert gpu_rows[1]["pstate"] == 0

        proc_row = dict(conn.execute("SELECT * FROM process_snapshots").fetchone())
        assert proc_row["pid"] == 4242
        assert json.loads(proc_row["gpu_usage_by_adapter_json"]) == breakdown
    finally:
        db.close()

    # Legacy ProcessTracker.collect call without gpu_pid_by_adapter still works
    legacy_tracker = ProcessTracker(top_n=10, enable_network_mapping=False)
    now_ns = time.time_ns()
    snaps, _ = legacy_tracker.collect(
        format_utc_from_ns(now_ns), now_ns, time.monotonic_ns(), gpu_pid_vram={4242: 99_000}
    )
    assert snaps[0].gpu_vram_bytes == 99_000
    assert snaps[0].gpu_usage_by_adapter_json is None


def test_pynvml_backend_lazy_init_pci_matching_and_absent_module() -> None:
    # Absent pynvml module
    absent = PynvmlBackend(nvml_module=None)
    absent._nvml = None
    assert absent.init() == (False, "pynvml_not_installed")
    nvidia_ad = _make_adapter(
        luid=NVIDIA_LUID,
        dxgi_index=0,
        vendor_id=VENDOR_NVIDIA,
        device_id=0x28A1,
        model="RTX 4050",
        role="dgpu",
        driver_version="621.40",
        vram_bytes=6 * 1024**3,
        shared_bytes=4 * 1024**3,
        pci_bus=1,
        pci_device=0,
    )
    assert absent.collect_adapter(nvidia_ad).ok is False

    # Fake pynvml module matching exact PCI bus/device and returning legitimate 0 values
    class _FakeNotSupported(Exception):
        pass

    class _FakePci:
        def __init__(self, bus: int, device: int, dev_id: int) -> None:
            self.bus = bus
            self.device = device
            self.pciDeviceId = (dev_id << 16) | 0x10DE

    class _FakeUtil:
        gpu = 0
        memory = 0

    class _FakeMem:
        used = 0
        total = 6 * 1024**3

    class _FakeNvml:
        NVML_TEMPERATURE_GPU = 0
        NVML_CLOCK_GRAPHICS = 0
        NVML_CLOCK_MEM = 2
        NVMLError_NotSupported = _FakeNotSupported

        def __init__(self) -> None:
            self.inited = False
            self.shutdown_count = 0

        def nvmlInit(self) -> None:
            self.inited = True

        def nvmlShutdown(self) -> None:
            self.inited = False
            self.shutdown_count += 1

        def nvmlDeviceGetCount(self) -> int:
            return 2

        def nvmlDeviceGetHandleByIndex(self, idx: int) -> str:
            return f"handle-{idx}"

        def nvmlDeviceGetPciInfo(self, handle: str) -> _FakePci:
            return _FakePci(9, 0, 0x9999) if handle == "handle-0" else _FakePci(1, 0, 0x28A1)

        def nvmlDeviceGetUtilizationRates(self, _h: str) -> _FakeUtil:
            return _FakeUtil()

        def nvmlDeviceGetMemoryInfo(self, _h: str) -> _FakeMem:
            return _FakeMem()

        def nvmlDeviceGetTemperature(self, _h: str, _s: int) -> int:
            return 41

        def nvmlDeviceGetPowerUsage(self, _h: str) -> int:
            return 0

        def nvmlDeviceGetEnforcedPowerLimit(self, _h: str) -> int:
            return 140000

        def nvmlDeviceGetPowerManagementLimitConstraints(self, _h: str) -> tuple[int, int]:
            return (15000, 140000)

        def nvmlDeviceGetClockInfo(self, _h: str, _c: int) -> int:
            return 210

        def nvmlDeviceGetPerformanceState(self, _h: str) -> int:
            return 0

    fake = _FakeNvml()
    backend = PynvmlBackend(nvml_module=fake)
    assert fake.inited is False  # Never init on construction!
    assert backend.init() == (True, "")
    assert fake.inited is True
    raw = backend.collect_adapter(nvidia_ad)
    assert raw.ok is True
    assert raw.raw_power_mw == 0
    assert raw.pstate == 0
    assert raw.vram_used_bytes == 0
    assert raw.max_power_limit_mw == 140000
    backend.shutdown()
    assert fake.shutdown_count == 1


def test_ipc_snapshot_additive_v4_gpu_fields_privacy_and_legacy_compatibility(
    tmp_path: Path,
) -> None:
    cfg = AppConfig(base_dir=tmp_path, config_path=tmp_path / "settings.json")
    cfg.engine.enable_ipc = False
    engine = MonitorEngine(config=cfg, service_mode=False, enable_ipc=False)

    now_ns = time.time_ns()
    now_utc = format_utc_from_ns(now_ns)
    engine._latest_item = TelemetryBatchItem(
        session_id=engine.session_id,
        timestamp_utc=now_utc,
        timestamp_ns=now_ns,
        monotonic_ns=time.monotonic_ns(),
        session_phase=SessionPhase.NORMAL,
        engine_rss_mb=31.2,
        engine_cpu_percent=0.25,
        cpu=CpuSample(
            total_percent=9.5,
            per_core_percent=[9.5],
            freq_current_mhz=2400.0,
            freq_max_mhz=4900.0,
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
                util_gpu_percent=4.2,
                vram_used_bytes=96 * 1024**2,
                vram_total_bytes=128 * 1024**2,
                active_processes_json='[{"pid":1234,"vram_bytes":1024}]',
                adapter_luid=INTEL_LUID,
                vendor_id=VENDOR_INTEL,
                device_id=0xA7A0,
                gpu_role="igpu",
                runtime_state="ACTIVE",
                pnp_power_state="D0",
                pnp_power_semantics="pnp_most_recent_reported",
                shared_mem_used_bytes=300 * 1024**2,
                shared_mem_total_bytes=4 * 1024**3,
                engines_json='{"3D":4.2}',
                raw_power_mw=None,
                power_status=PowerMetricStatus.NOT_SUPPORTED,
                power_anomaly_reason=None,
                nvml_authorized=False,
                pstate=None,
            ),
            GpuSample(
                gpu_index=1,
                name="NVIDIA GeForce RTX 4050 Laptop GPU",
                driver_version="621.40",
                status=SensorStatus.AVAILABLE,
                util_gpu_percent=None,
                temp_c=46.0,
                power_w=None,
                vram_used_bytes=0,
                vram_total_bytes=6 * 1024**3,
                active_processes_json='[{"pid":5678,"vram_bytes":2048}]',
                adapter_luid=NVIDIA_LUID,
                vendor_id=VENDOR_NVIDIA,
                device_id=0x28A1,
                gpu_role="dgpu",
                runtime_state="SUSPENDED",
                pnp_power_state="D3",
                pnp_power_semantics="pnp_most_recent_reported",
                shared_mem_used_bytes=0,
                shared_mem_total_bytes=4 * 1024**3,
                engines_json=None,
                raw_power_mw=590006,
                power_status=PowerMetricStatus.ANOMALY,
                power_anomaly_reason="known_nvidia_optimus_590006mw_anomaly",
                nvml_authorized=False,
                pstate=8,
            ),
        ],
    )

    raw_snap = engine.get_status_snapshot()
    # Inject forbidden/internal GPU fields to prove allowlist strips them all
    raw_snap["latest_metrics"]["gpus"][1].update(
        {
            "active_processes_json": '[{"pid":5678}]',
            "raw_power_mw": 590006,
            "power_anomaly_reason": "internal-diag",
            "engines_json": '{"3D":1.0}',
            "pid": 5678,
            "exe_path": r"C:\secret\app.exe",
            "detail": "internal-detail",
        }
    )

    clean = sanitize_ipc_snapshot(raw_snap)
    assert clean["schema_version"] == 1
    assert clean["engine"]["db_schema_version"] == 4

    gpus = clean["latest_metrics"]["gpus"]
    assert len(gpus) == 2

    # Legacy keys + additive v4 keys present
    g0, g1 = gpus
    assert g0["gpu_index"] == 0 and g0["adapter_luid"] == INTEL_LUID
    assert g0["gpu_role"] == "igpu" and g0["power_status"] == "not_supported"
    assert g0["nvml_authorized"] is False and g0["shared_mem_used_bytes"] == 300 * 1024**2

    assert g1["gpu_index"] == 1 and g1["adapter_luid"] == NVIDIA_LUID
    assert g1["gpu_role"] == "dgpu" and g1["runtime_state"] == "SUSPENDED"
    assert g1["pnp_power_state"] == "D3" and g1["pnp_power_semantics"] == "pnp_most_recent_reported"
    assert g1["power_w"] is None and g1["power_status"] == "anomaly"
    assert g1["vram_used_bytes"] == 0 and g1["shared_mem_used_bytes"] == 0 and g1["pstate"] == 8

    # Forbidden internal/private fields strictly excluded
    for forbidden in (
        "active_processes_json",
        "raw_power_mw",
        "power_anomaly_reason",
        "engines_json",
        "pid",
        "exe_path",
        "detail",
    ):
        assert forbidden not in g0
        assert forbidden not in g1

    # Backward compatibility with legacy v3-style IPC payload (only the 8 original GPU keys)
    legacy_payload = {
        "schema_version": 1,
        "latest_metrics": {
            "timestamp_utc": now_utc,
            "cpu_percent": 5.0,
            "gpus": [
                {
                    "gpu_index": 0,
                    "name": "Legacy GPU",
                    "status": "available",
                    "util_gpu_percent": 12.0,
                    "temp_c": 50.0,
                    "power_w": 20.0,
                    "vram_used_bytes": 1024,
                    "vram_total_bytes": 4096,
                }
            ],
        },
    }
    clean_legacy = sanitize_ipc_snapshot(legacy_payload)
    assert clean_legacy == legacy_payload
