"""Isolated unit tests for engine.gpu_pdh (zero real PDH/hardware calls)."""

from __future__ import annotations

import math
from typing import Any

from engine.gpu_pdh import (
    COUNTER_ADAPTER_COMMITTED,
    COUNTER_ADAPTER_DEDICATED,
    COUNTER_ADAPTER_LOCAL,
    COUNTER_ADAPTER_SHARED,
    COUNTER_GPU_ENGINE_UTIL,
    COUNTER_PROC_COMMITTED,
    COUNTER_PROC_DEDICATED,
    COUNTER_PROC_SHARED,
    PDH_CSTATUS_NEW_DATA,
    PDH_CSTATUS_VALID_DATA,
    PdhTelemetryStatus,
    RawPdhCounterItem,
    WddmGpuPdhCollector,
    Win32PdhBackend,
    aggregate_gpu_pdh_snapshot,
    parse_gpu_adapter_memory_instance,
    parse_gpu_engine_instance,
    parse_gpu_process_memory_instance,
)
from engine.gpu_topology import (
    VENDOR_INTEL,
    VENDOR_NVIDIA,
    DevicePowerStateInfo,
    DxgiAdapterRecord,
    GpuTopologySnapshot,
    PciDevicePowerState,
    PhysicalGpuAdapter,
    PowerStateSemantics,
)

INTEL_LUID = "luid_0x00000000_0x0001024e"
NVIDIA_LUID = "luid_0x00000000_0x000119cc"
WARP_LUID = "luid_0x00000000_0x00011997"


def _mk_adapter(
    *,
    dxgi_index: int,
    vendor_id: int,
    vendor_name: str,
    model: str,
    gpu_role: str,
    luid_lo: int,
    luid_str: str,
    ded_vram_mb: int,
    shared_mb: int = 3909,
) -> PhysicalGpuAdapter:
    return PhysicalGpuAdapter(
        dxgi=DxgiAdapterRecord(
            dxgi_index=dxgi_index,
            description=model,
            vendor_id=vendor_id,
            vendor_name=vendor_name,
            device_id=0xA7A8 if vendor_id == VENDOR_INTEL else 0x28E1,
            subsys_id=0x14A31043,
            revision=0x04,
            dedicated_vram_bytes=ded_vram_mb * 1024 * 1024,
            dedicated_system_bytes=0,
            shared_system_bytes=shared_mb * 1024 * 1024,
            luid_high=0,
            luid_low=luid_lo,
            adapter_luid=luid_str,
            flags=0,
            is_software=False,
            is_remote=False,
            gpu_role=gpu_role,
        ),
        pnp=None,
        pnp_matched=True,
        match_confidence="exact_pci_4tuple",
        driver_version="32.0.0.1",
        power_state=DevicePowerStateInfo(
            reported_state=PciDevicePowerState.D0 if gpu_role == "igpu" else PciDevicePowerState.D3,
            semantics=PowerStateSemantics.PNP_MOST_RECENT_REPORTED,
            is_live_verified=False,
        ),
    )


def _dual_topology() -> list[PhysicalGpuAdapter]:
    return [
        _mk_adapter(
            dxgi_index=0,
            vendor_id=VENDOR_INTEL,
            vendor_name="Intel",
            model="Intel(R) UHD Graphics",
            gpu_role="igpu",
            luid_lo=0x1024E,
            luid_str=INTEL_LUID,
            ded_vram_mb=128,
        ),
        _mk_adapter(
            dxgi_index=1,
            vendor_id=VENDOR_NVIDIA,
            vendor_name="NVIDIA",
            model="NVIDIA GeForce RTX 4050 Laptop GPU",
            gpu_role="dgpu",
            luid_lo=0x119CC,
            luid_str=NVIDIA_LUID,
            ded_vram_mb=5920,
        ),
    ]


def test_parse_pdh_instances_and_canonical_luid() -> None:
    # Uppercase LUID normalized to canonical lowercase; standard 3D engine
    e1 = parse_gpu_engine_instance(
        "pid_1740_luid_0x00000000_0x0001024E_phys_0_eng_0_engtype_3D"
    )
    assert e1 is not None
    assert e1.pid == 1740
    assert e1.adapter_luid == INTEL_LUID
    assert e1.phys_index == 0
    assert e1.engine_index == 0
    assert e1.engine_type == "3D"
    assert e1.raw_engine_type == "3D"

    # Empty engtype_ observed on Windows 11 WDDM -> preserved raw="" and normalized "Unnamed"
    e_empty = parse_gpu_engine_instance(
        "pid_11284_luid_0x00000000_0x0001024E_phys_0_eng_11_engtype_"
    )
    assert e_empty is not None
    assert e_empty.engine_index == 11
    assert e_empty.raw_engine_type == ""
    assert e_empty.engine_type == "Unnamed"

    # Underscore inside engine type (OFA_0 / Security_1)
    e_ofa = parse_gpu_engine_instance(
        "pid_4_luid_0x00000000_0x000119CC_phys_0_eng_12_engtype_OFA_0"
    )
    assert e_ofa is not None
    assert e_ofa.adapter_luid == NVIDIA_LUID
    assert e_ofa.engine_type == "OFA_0"

    assert parse_gpu_engine_instance("invalid_instance_name") is None

    # Adapter memory with and without _part_N
    m1 = parse_gpu_adapter_memory_instance("luid_0x00000000_0x0001024E_phys_0")
    assert m1 is not None
    assert m1.adapter_luid == INTEL_LUID
    assert m1.part_index is None

    m2 = parse_gpu_adapter_memory_instance("luid_0x00000000_0x0001024E_phys_0_part_0")
    assert m2 is not None
    assert m2.adapter_luid == INTEL_LUID
    assert m2.part_index == 0
    assert parse_gpu_adapter_memory_instance("not_an_adapter") is None

    # Process memory
    pm = parse_gpu_process_memory_instance("pid_21344_luid_0x00000000_0x000119CC_phys_0")
    assert pm is not None
    assert pm.pid == 21344
    assert pm.adapter_luid == NVIDIA_LUID
    assert parse_gpu_process_memory_instance("pid_abc_luid_bad") is None


def test_multi_engine_no_cross_type_sum_and_pid_separation_across_adapters() -> None:
    adapters = _dual_topology()
    raw = {
        COUNTER_GPU_ENGINE_UTIL: [
            # Intel: PID 4242 uses 3D (25%) + VideoDecode (50%); PID 1740 uses 3D (35%) + Copy (40%)
            RawPdhCounterItem(
                "pid_4242_luid_0x00000000_0x0001024E_phys_0_eng_0_engtype_3D", 25.0
            ),
            RawPdhCounterItem(
                "pid_1740_luid_0x00000000_0x0001024E_phys_0_eng_0_engtype_3D", 35.0
            ),
            RawPdhCounterItem(
                "pid_4242_luid_0x00000000_0x0001024E_phys_0_eng_2_engtype_VideoDecode", 50.0
            ),
            RawPdhCounterItem(
                "pid_1740_luid_0x00000000_0x0001024E_phys_0_eng_1_engtype_Copy", 40.0
            ),
            # NVIDIA: SAME PID 4242 runs 3D (62%) + VideoEncode (18%) on RTX 4050
            RawPdhCounterItem(
                "pid_4242_luid_0x00000000_0x000119CC_phys_0_eng_0_engtype_3D", 62.0
            ),
            RawPdhCounterItem(
                "pid_4242_luid_0x00000000_0x000119CC_phys_0_eng_5_engtype_VideoEncode", 18.0
            ),
            # WARP software LUID -> MUST NOT leak into Intel or NVIDIA
            RawPdhCounterItem(
                "pid_9999_luid_0x00000000_0x00011997_phys_0_eng_0_engtype_3D", 99.0
            ),
        ],
        COUNTER_ADAPTER_DEDICATED: [
            RawPdhCounterItem("luid_0x00000000_0x0001024E_phys_0", 0),
            RawPdhCounterItem("luid_0x00000000_0x000119CC_phys_0", 1_500_000_000),
            RawPdhCounterItem("luid_0x00000000_0x00011997_phys_0", 0),
        ],
        COUNTER_ADAPTER_SHARED: [
            RawPdhCounterItem("luid_0x00000000_0x0001024E_phys_0", 1_024_000_000),
            RawPdhCounterItem("luid_0x00000000_0x000119CC_phys_0", 64_000_000),
        ],
        COUNTER_ADAPTER_COMMITTED: [
            RawPdhCounterItem("luid_0x00000000_0x0001024E_phys_0", 1_200_000_000),
            RawPdhCounterItem("luid_0x00000000_0x000119CC_phys_0", 1_600_000_000),
        ],
        COUNTER_ADAPTER_LOCAL: [
            RawPdhCounterItem("luid_0x00000000_0x0001024E_phys_0_part_0", 1_024_000_000),
            RawPdhCounterItem("luid_0x00000000_0x000119CC_phys_0", 1_500_000_000),
        ],
        COUNTER_PROC_DEDICATED: [
            RawPdhCounterItem("pid_4242_luid_0x00000000_0x0001024E_phys_0", 0),
            RawPdhCounterItem("pid_4242_luid_0x00000000_0x000119CC_phys_0", 900_000_000),
        ],
        COUNTER_PROC_SHARED: [
            RawPdhCounterItem("pid_4242_luid_0x00000000_0x0001024E_phys_0", 120_000_000),
            RawPdhCounterItem("pid_4242_luid_0x00000000_0x000119CC_phys_0", 32_000_000),
        ],
        COUNTER_PROC_COMMITTED: [
            RawPdhCounterItem("pid_4242_luid_0x00000000_0x0001024E_phys_0", 150_000_000),
            RawPdhCounterItem("pid_4242_luid_0x00000000_0x000119CC_phys_0", 950_000_000),
        ],
    }

    res = aggregate_gpu_pdh_snapshot(adapters, raw, is_rate_ready=True)
    assert res.unmatched_luids == [WARP_LUID]
    assert res.unparsed_instances == []

    # Intel: individual engine types preserved, NEVER summed (60 + 50 + 40 = 150 must NOT occur)
    intel = res.adapters[INTEL_LUID]
    assert intel.engine_status == PdhTelemetryStatus.AVAILABLE
    assert intel.has_observed_activity is True
    assert intel.utilization_by_engine_type == {"3D": 60.0, "Copy": 40.0, "VideoDecode": 50.0}
    assert intel.peak_engine_utilization_percent == 60.0
    assert intel.peak_engine_type == "3D"
    # Dedicated VRAM MUST remain 0 (never populated from Shared or Local UMA usage!)
    assert intel.memory.status == PdhTelemetryStatus.AVAILABLE
    assert intel.memory.dedicated_usage_bytes == 0
    assert intel.memory.shared_usage_bytes == 1_024_000_000
    assert intel.memory.local_usage_bytes == 1_024_000_000
    assert intel.memory.dedicated_limit_bytes == 128 * 1024 * 1024

    # NVIDIA: completely separate engine breakdown & dedicated VRAM
    nv = res.adapters[NVIDIA_LUID]
    assert nv.engine_status == PdhTelemetryStatus.AVAILABLE
    assert nv.utilization_by_engine_type == {"3D": 62.0, "VideoEncode": 18.0}
    assert nv.peak_engine_utilization_percent == 62.0
    assert nv.memory.dedicated_usage_bytes == 1_500_000_000
    assert nv.memory.shared_usage_bytes == 64_000_000
    assert nv.memory.total_committed_bytes == 1_600_000_000
    assert nv.memory.dedicated_limit_bytes == 5920 * 1024 * 1024

    # PID 4242 strictly separated by (PID, Adapter LUID)
    p_intel = intel.processes[(4242, INTEL_LUID)]
    p_nv = nv.processes[(4242, NVIDIA_LUID)]
    assert p_intel.engine_utilization_by_type == {"3D": 25.0, "VideoDecode": 50.0}
    assert p_intel.peak_engine_utilization_percent == 50.0
    assert p_intel.dedicated_memory_bytes == 0
    assert p_intel.shared_memory_bytes == 120_000_000

    assert p_nv.engine_utilization_by_type == {"3D": 62.0, "VideoEncode": 18.0}
    assert p_nv.peak_engine_utilization_percent == 62.0
    assert p_nv.dedicated_memory_bytes == 900_000_000
    assert p_nv.shared_memory_bytes == 32_000_000


def test_zero_activity_vs_no_data_vs_warming_up_and_removed_adapter() -> None:
    adapters = _dual_topology()

    # 1. Intel has valid 0.0% instances (zero activity); NVIDIA has ZERO instances (removed/unavailable)
    raw = {
        COUNTER_GPU_ENGINE_UTIL: [
            RawPdhCounterItem(
                "pid_4_luid_0x00000000_0x0001024E_phys_0_eng_0_engtype_3D",
                0.0,
                PDH_CSTATUS_NEW_DATA,
            ),
        ],
        COUNTER_ADAPTER_SHARED: [
            RawPdhCounterItem("luid_0x00000000_0x0001024E_phys_0", 512_000_000),
        ],
    }
    res = aggregate_gpu_pdh_snapshot(adapters, raw, is_rate_ready=True)
    intel = res.adapters[INTEL_LUID]
    nv = res.adapters[NVIDIA_LUID]

    # Zero activity != missing telemetry
    assert intel.engine_status == PdhTelemetryStatus.AVAILABLE
    assert intel.has_observed_activity is False
    assert intel.peak_engine_utilization_percent == 0.0
    assert intel.memory.status == PdhTelemetryStatus.AVAILABLE
    assert "dedicated_usage_bytes" in intel.memory.missing_counters

    # Removed / absent adapter in PDH -> explicit NO_DATA
    assert nv.engine_status == PdhTelemetryStatus.NO_DATA
    assert nv.has_observed_activity is False
    assert nv.peak_engine_utilization_percent is None
    assert nv.memory.status == PdhTelemetryStatus.NO_DATA

    # 2. First sample before delta (is_rate_ready=False) -> WARMING_UP for engines, AVAILABLE for memory
    res_warm = aggregate_gpu_pdh_snapshot(adapters, raw, is_rate_ready=False)
    assert res_warm.adapters[INTEL_LUID].engine_status == PdhTelemetryStatus.WARMING_UP
    assert res_warm.adapters[INTEL_LUID].peak_engine_utilization_percent is None
    assert res_warm.adapters[INTEL_LUID].memory.status == PdhTelemetryStatus.AVAILABLE


def test_invalid_cstatus_nan_negative_and_pdh_api_errors() -> None:
    adapters = _dual_topology()

    # All engine samples invalid for Intel (bad CStatus / NaN / negative); counter error for memory
    raw = {
        COUNTER_GPU_ENGINE_UTIL: [
            RawPdhCounterItem(
                "pid_10_luid_0x00000000_0x0001024E_phys_0_eng_0_engtype_3D",
                12.0,
                cstatus=0x800007D6,
            ),
            RawPdhCounterItem(
                "pid_11_luid_0x00000000_0x0001024E_phys_0_eng_0_engtype_3D",
                math.nan,
                cstatus=PDH_CSTATUS_VALID_DATA,
            ),
            RawPdhCounterItem(
                "pid_12_luid_0x00000000_0x0001024E_phys_0_eng_0_engtype_3D",
                -5.0,
                cstatus=PDH_CSTATUS_VALID_DATA,
            ),
        ],
        COUNTER_ADAPTER_DEDICATED: [
            RawPdhCounterItem("luid_0x00000000_0x0001024E_phys_0", -1, cstatus=0x800007D6),
        ],
    }
    res = aggregate_gpu_pdh_snapshot(
        adapters,
        raw,
        is_rate_ready=True,
        counter_errors={COUNTER_ADAPTER_SHARED: 0xC0000BB8},
    )
    intel = res.adapters[INTEL_LUID]
    assert intel.engine_status == PdhTelemetryStatus.ERROR
    assert intel.invalid_engine_samples == 3
    assert intel.valid_engine_samples == 0
    assert intel.memory.status == PdhTelemetryStatus.ERROR
    assert "dedicated_usage_bytes" in intel.memory.invalid_counters
    assert any("0xC0000BB8" in m for m in intel.memory.missing_counters)

    # Counter-level error on GPU Engine marks all adapters ERROR explicitly
    res_err = aggregate_gpu_pdh_snapshot(
        adapters,
        {},
        is_rate_ready=True,
        counter_errors={COUNTER_GPU_ENGINE_UTIL: 0xC0000BB8},
    )
    assert res_err.adapters[INTEL_LUID].engine_status == PdhTelemetryStatus.ERROR
    assert res_err.adapters[NVIDIA_LUID].engine_status == PdhTelemetryStatus.ERROR

    # Win32PdhBackend handles missing exports / open failure cleanly
    backend_missing = Win32PdhBackend(pdh_dll=object())
    ok, _, errs = backend_missing.open()
    assert ok is False
    assert any("pdh_missing_export" in e for e in errs)

    class _FailOpenPdh:
        class _Fn:
            def __init__(self, rc: int) -> None:
                self.argtypes: list[Any] = []
                self.restype: Any = None
                self._rc = rc

            def __call__(self, *_a: Any) -> int:
                return self._rc

        def __init__(self) -> None:
            self.PdhOpenQueryW = self._Fn(0xC0000BC2)
            self.PdhAddEnglishCounterW = self._Fn(0)
            self.PdhCollectQueryData = self._Fn(0)
            self.PdhGetFormattedCounterArrayW = self._Fn(0)
            self.PdhCloseQuery = self._Fn(0)

    backend_fail = Win32PdhBackend(pdh_dll=_FailOpenPdh())
    ok2, _, errs2 = backend_fail.open()
    assert ok2 is False
    assert any("0xC0000BC2" in e for e in errs2)


def test_collector_lifecycle_with_injected_backend_and_topology() -> None:
    topo = GpuTopologySnapshot(adapters=_dual_topology())

    class _FakeBackend:
        def __init__(self) -> None:
            self.opened = False
            self.closed = False
            self.collects = 0

        def open(self) -> tuple[bool, dict[str, int], list[str]]:
            self.opened = True
            return True, {}, []

        def collect_raw(
            self,
        ) -> tuple[dict[str, list[RawPdhCounterItem]], dict[str, int], list[str]]:
            self.collects += 1
            return (
                {
                    COUNTER_GPU_ENGINE_UTIL: [
                        RawPdhCounterItem(
                            "pid_100_luid_0x00000000_0x0001024E_phys_0_eng_0_engtype_3D",
                            14.5,
                        ),
                        RawPdhCounterItem(
                            "pid_4_luid_0x00000000_0x000119CC_phys_0_eng_0_engtype_3D",
                            0.0,
                        ),
                    ],
                    COUNTER_ADAPTER_DEDICATED: [
                        RawPdhCounterItem("luid_0x00000000_0x0001024E_phys_0", 0),
                        RawPdhCounterItem("luid_0x00000000_0x000119CC_phys_0", 0),
                    ],
                    COUNTER_ADAPTER_SHARED: [
                        RawPdhCounterItem("luid_0x00000000_0x0001024E_phys_0", 800_000_000),
                        RawPdhCounterItem("luid_0x00000000_0x000119CC_phys_0", 262_144),
                    ],
                },
                {},
                [],
            )

        def close(self) -> None:
            self.closed = True

    fb = _FakeBackend()
    with WddmGpuPdhCollector(topology=topo, backend=fb) as collector:
        assert collector.is_initialized is True
        assert fb.opened is True
        assert fb.collects == 1  # baseline sample primed during initialize()

        snap = collector.collect()
        assert fb.collects == 2
        assert snap.is_rate_ready is True
        assert snap.adapters[INTEL_LUID].peak_engine_utilization_percent == 14.5
        assert snap.adapters[INTEL_LUID].has_observed_activity is True
        assert snap.adapters[NVIDIA_LUID].peak_engine_utilization_percent == 0.0
        assert snap.adapters[NVIDIA_LUID].has_observed_activity is False
        assert snap.adapters[NVIDIA_LUID].engine_status == PdhTelemetryStatus.AVAILABLE

    assert fb.closed is True
    assert collector.is_initialized is False
