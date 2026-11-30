"""Isolated unit tests for engine.gpu_coordinator (100% simulated NVML spy, zero real NVML)."""

from __future__ import annotations

from collections.abc import Sequence

import pytest

from engine.gpu_coordinator import (
    KNOWN_NVIDIA_OPTIMUS_ANOMALY_MW,
    CoordinatorPolicyConfig,
    GpuRuntimeState,
    HybridGpuCoordinator,
    NvmlMetricStatus,
    PnpLiveProbeState,
    RawNvmlSample,
    evaluate_nvml_power_reading,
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
    GpuTopologySnapshot,
    PciDevicePowerState,
    PhysicalGpuAdapter,
    PowerStateSemantics,
)

INTEL_LUID = "luid_0x00000000_0x0001024e"
NVIDIA_LUID = "luid_0x00000000_0x000119cc"
OWN_PID = 9999


def _mk_power(
    state: PciDevicePowerState,
    *,
    semantics: PowerStateSemantics = PowerStateSemantics.PNP_MOST_RECENT_REPORTED,
    err: int = 0,
) -> DevicePowerStateInfo:
    return DevicePowerStateInfo(
        reported_state=state,
        semantics=semantics,
        raw_code=1 if state == PciDevicePowerState.D0 else 4,
        is_live_verified=False,
        error_code=err,
    )


def _mk_pnp(
    state: PciDevicePowerState,
    *,
    matched: bool = True,
    started: bool = True,
    problem: int = 0,
    semantics: PowerStateSemantics = PowerStateSemantics.PNP_MOST_RECENT_REPORTED,
    err: int = 0,
) -> PnpLiveProbeState:
    return PnpLiveProbeState(
        pnp_matched=matched,
        is_started=started,
        problem_code=problem,
        power_state=_mk_power(state, semantics=semantics, err=err),
    )


def _mk_topology() -> GpuTopologySnapshot:
    intel = PhysicalGpuAdapter(
        dxgi=DxgiAdapterRecord(
            dxgi_index=0,
            description="Intel(R) UHD Graphics",
            vendor_id=VENDOR_INTEL,
            vendor_name="Intel",
            device_id=0xA7A8,
            subsys_id=0x14A31043,
            revision=0x04,
            dedicated_vram_bytes=128 * 1024 * 1024,
            dedicated_system_bytes=0,
            shared_system_bytes=3909 * 1024 * 1024,
            luid_high=0,
            luid_low=0x1024E,
            adapter_luid=INTEL_LUID,
            flags=0,
            is_software=False,
            is_remote=False,
            gpu_role="igpu",
        ),
        pnp=None,
        pnp_matched=True,
        match_confidence="exact_pci_4tuple",
        driver_version="32.0.101.6790",
        power_state=_mk_power(PciDevicePowerState.D0),
    )
    nvidia = PhysicalGpuAdapter(
        dxgi=DxgiAdapterRecord(
            dxgi_index=1,
            description="NVIDIA GeForce RTX 4050 Laptop GPU",
            vendor_id=VENDOR_NVIDIA,
            vendor_name="NVIDIA",
            device_id=0x28E1,
            subsys_id=0x14A31043,
            revision=0xA1,
            dedicated_vram_bytes=5920 * 1024 * 1024,
            dedicated_system_bytes=0,
            shared_system_bytes=3909 * 1024 * 1024,
            luid_high=0,
            luid_low=0x119CC,
            adapter_luid=NVIDIA_LUID,
            flags=0,
            is_software=False,
            is_remote=False,
            gpu_role="dgpu",
        ),
        pnp=None,
        pnp_matched=True,
        match_confidence="exact_pci_4tuple",
        driver_version="32.0.16.2140",
        power_state=_mk_power(PciDevicePowerState.D3),
    )
    return GpuTopologySnapshot(adapters=[intel, nvidia])


def _mk_pdh_adapter(
    luid: str,
    *,
    engine_status: PdhTelemetryStatus = PdhTelemetryStatus.AVAILABLE,
    valid_samples: int = 10,
    processes: dict[tuple[int, str], GpuProcessUsage] | None = None,
    ded_bytes: int = 0,
    shared_bytes: int = 0,
    mem_status: PdhTelemetryStatus = PdhTelemetryStatus.AVAILABLE,
) -> GpuAdapterPdhSnapshot:
    is_intel = luid == INTEL_LUID
    procs = processes or {}
    peak = None
    if engine_status == PdhTelemetryStatus.AVAILABLE:
        vals = [
            p.peak_engine_utilization_percent
            for p in procs.values()
            if p.peak_engine_utilization_percent is not None
        ]
        peak = max(vals) if vals else 0.0
    return GpuAdapterPdhSnapshot(
        adapter_luid=luid,
        dxgi_index=0 if is_intel else 1,
        vendor_id=VENDOR_INTEL if is_intel else VENDOR_NVIDIA,
        vendor_name="Intel" if is_intel else "NVIDIA",
        model_name="Intel(R) UHD Graphics" if is_intel else "NVIDIA GeForce RTX 4050 Laptop GPU",
        gpu_role="igpu" if is_intel else "dgpu",
        engine_status=engine_status,
        has_observed_activity=bool(peak and peak > 0.0),
        peak_engine_utilization_percent=peak,
        memory=GpuAdapterMemorySnapshot(
            status=mem_status,
            dedicated_usage_bytes=ded_bytes if mem_status == PdhTelemetryStatus.AVAILABLE else None,
            shared_usage_bytes=shared_bytes if mem_status == PdhTelemetryStatus.AVAILABLE else None,
        ),
        processes=procs,
        valid_engine_samples=valid_samples if engine_status == PdhTelemetryStatus.AVAILABLE else 0,
    )


def _mk_proc(
    pid: int,
    luid: str,
    engines: dict[str, float] | None = None,
    *,
    ded_mb: int = 0,
    shared_mb: int = 0,
) -> GpuProcessUsage:
    emap = dict(engines or {})
    peak = max(emap.values()) if emap else None
    return GpuProcessUsage(
        pid=pid,
        adapter_luid=luid,
        engine_utilization_by_type=emap,
        peak_engine_utilization_percent=peak,
        dedicated_memory_bytes=ded_mb * 1024 * 1024,
        shared_memory_bytes=shared_mb * 1024 * 1024,
        engine_status=PdhTelemetryStatus.AVAILABLE if emap else PdhTelemetryStatus.NO_DATA,
        memory_status=PdhTelemetryStatus.AVAILABLE,
    )


class _SpyNvmlBackend:
    """Strictly simulated NVML backend counting every init/collect/shutdown call."""

    def __init__(
        self,
        *,
        init_ok: bool = True,
        init_err: str = "",
        sample: RawNvmlSample | None = None,
        raise_on_collect: Exception | None = None,
    ) -> None:
        self.init_calls = 0
        self.collect_calls = 0
        self.shutdown_calls = 0
        self.init_ok = init_ok
        self.init_err = init_err
        self.sample = sample or RawNvmlSample(
            ok=True,
            util_gpu_percent=48.0,
            util_mem_percent=22.0,
            util_available=True,
            temp_c=64.0,
            raw_power_mw=42500,
            enforced_power_limit_mw=140000,
            max_power_limit_mw=140000,
            clock_graphics_mhz=2100.0,
            clock_memory_mhz=8000.0,
            pstate=0,
            vram_used_bytes=900 * 1024 * 1024,
            vram_total_bytes=6144 * 1024 * 1024,
        )
        self.raise_on_collect = raise_on_collect

    def init(self) -> tuple[bool, str]:
        self.init_calls += 1
        return self.init_ok, self.init_err

    def collect_adapter(self, _adapter: PhysicalGpuAdapter) -> RawNvmlSample:
        self.collect_calls += 1
        if self.raise_on_collect is not None:
            raise self.raise_on_collect
        return self.sample

    def shutdown(self) -> None:
        self.shutdown_calls += 1


class _FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, dt: float) -> None:
        self.now += dt


class _ScriptedPdhCollector:
    def __init__(self, frames: list[GpuPdhCollectionResult]) -> None:
        self._frames = list(frames)
        self._idx = 0
        self.closed = False

    def initialize(self) -> bool:
        return True

    def collect(self) -> GpuPdhCollectionResult:
        frame = self._frames[min(self._idx, len(self._frames) - 1)]
        self._idx += 1
        return frame

    def close(self) -> None:
        self.closed = True


def _frame(
    intel_ad: GpuAdapterPdhSnapshot,
    nv_ad: GpuAdapterPdhSnapshot,
    *,
    is_rate_ready: bool = True,
) -> GpuPdhCollectionResult:
    return GpuPdhCollectionResult(
        timestamp_monotonic_s=100.0,
        collect_duration_ms=1.5,
        is_rate_ready=is_rate_ready,
        adapters={INTEL_LUID: intel_ad, NVIDIA_LUID: nv_ad},
    )


def test_bootstrap_never_calls_nvml_and_never_shuts_down_unowned_session() -> None:
    spy = _SpyNvmlBackend()
    pdh = _ScriptedPdhCollector([])
    coord = HybridGpuCoordinator(
        topology=_mk_topology(),
        pdh_collector=pdh,
        pnp_power_refresher=lambda _a: (
            {INTEL_LUID: _mk_pnp(PciDevicePowerState.D0), NVIDIA_LUID: _mk_pnp(PciDevicePowerState.D3)},
            [],
        ),
        nvml_backend=spy,
        own_pid=OWN_PID,
    )
    assert coord.initialize() is True
    assert coord.nvml_session_owned is False
    assert spy.init_calls == 0
    assert spy.collect_calls == 0
    assert spy.shutdown_calls == 0

    coord.close()
    assert pdh.closed is True
    # Coordinator MUST NOT call shutdown on an NVML session it never initialized
    assert spy.shutdown_calls == 0


def test_d3_with_pid4_residual_own_pid_and_idle_handles_stays_suspended_zero_nvml() -> None:
    spy = _SpyNvmlBackend()
    clock = _FakeClock()
    nv_procs = {
        (0, NVIDIA_LUID): _mk_proc(0, NVIDIA_LUID, {"3D": 0.0}),
        (4, NVIDIA_LUID): _mk_proc(4, NVIDIA_LUID, {"Copy": 0.012}),
        # Own monitor PID excluded to prevent self-observation feedback loop
        (OWN_PID, NVIDIA_LUID): _mk_proc(OWN_PID, NVIDIA_LUID, {"3D": 50.0}),
        # Idle background service handle (0% util, 0 MB ded)
        (4704, NVIDIA_LUID): _mk_proc(4704, NVIDIA_LUID, {"3D": 0.0}, ded_mb=0),
    }
    f = _frame(
        _mk_pdh_adapter(
            INTEL_LUID, processes={(16580, INTEL_LUID): _mk_proc(16580, INTEL_LUID, {"3D": 20.0})}
        ),
        _mk_pdh_adapter(NVIDIA_LUID, processes=nv_procs),
    )
    coord = HybridGpuCoordinator(
        topology=_mk_topology(),
        pdh_collector=_ScriptedPdhCollector([f]),
        pnp_power_refresher=lambda _a: (
            {INTEL_LUID: _mk_pnp(PciDevicePowerState.D0), NVIDIA_LUID: _mk_pnp(PciDevicePowerState.D3)},
            [],
        ),
        nvml_backend=spy,
        own_pid=OWN_PID,
        monotonic_fn=clock,
    )
    coord.initialize()
    for _ in range(10):
        clock.advance(2.0)
        snap = coord.collect()
    nv = snap.adapters[NVIDIA_LUID]
    intel = snap.adapters[INTEL_LUID]

    assert nv.state == GpuRuntimeState.SUSPENDED
    assert nv.activity.user_engine_active is False
    assert nv.activity.kernel_residual_only is True
    assert nv.pnp_power_state.is_live_verified is False
    assert nv.nvml_auth.authorized is False
    assert intel.state == GpuRuntimeState.ACTIVE
    assert intel.nvml_auth.authorized is False
    assert "not_physical_nvidia_adapter" in intel.nvml_auth.reasons
    assert spy.init_calls == 0
    assert spy.collect_calls == 0


def test_d0_idle_and_dedicated_vram_without_engine_activity_never_authorize_nvml() -> None:
    spy = _SpyNvmlBackend()
    clock = _FakeClock()

    # 1. Pure D0 idle (0% util, 0 MB ded)
    f_idle = _frame(
        _mk_pdh_adapter(INTEL_LUID),
        _mk_pdh_adapter(
            NVIDIA_LUID, processes={(4704, NVIDIA_LUID): _mk_proc(4704, NVIDIA_LUID, {"3D": 0.0})}
        ),
    )
    # 2. D0 with 512 MB dedicated VRAM allocated by user PID 2000, BUT 0.0% engine utilization
    f_vram_only = _frame(
        _mk_pdh_adapter(INTEL_LUID),
        _mk_pdh_adapter(
            NVIDIA_LUID,
            ded_bytes=512 * 1024 * 1024,
            processes={(2000, NVIDIA_LUID): _mk_proc(2000, NVIDIA_LUID, {"3D": 0.0}, ded_mb=512)},
        ),
    )

    coord = HybridGpuCoordinator(
        topology=_mk_topology(),
        pdh_collector=_ScriptedPdhCollector([f_idle, f_idle, f_vram_only, f_vram_only, f_vram_only]),
        pnp_power_refresher=lambda _a: (
            {INTEL_LUID: _mk_pnp(PciDevicePowerState.D0), NVIDIA_LUID: _mk_pnp(PciDevicePowerState.D0)},
            [],
        ),
        nvml_backend=spy,
        own_pid=OWN_PID,
        monotonic_fn=clock,
    )
    coord.initialize()

    s1 = coord.collect()
    assert s1.adapters[NVIDIA_LUID].state == GpuRuntimeState.IDLE
    assert s1.adapters[NVIDIA_LUID].nvml_auth.authorized is False

    for _ in range(4):
        clock.advance(2.0)
        s = coord.collect()
    nv = s.adapters[NVIDIA_LUID]
    assert nv.state == GpuRuntimeState.IDLE
    assert nv.activity.user_engine_active is False
    assert nv.activity.has_complementary_vram_allocation is True
    assert nv.nvml_auth.authorized is False
    assert "vram_allocated_without_user_engine_activity" in nv.nvml_auth.reasons
    assert spy.init_calls == 0
    assert spy.collect_calls == 0


def test_hysteresis_rejects_single_sample_spike() -> None:
    spy = _SpyNvmlBackend()
    f_spike = _frame(
        _mk_pdh_adapter(INTEL_LUID),
        _mk_pdh_adapter(
            NVIDIA_LUID, processes={(2000, NVIDIA_LUID): _mk_proc(2000, NVIDIA_LUID, {"3D": 45.0})}
        ),
    )
    f_idle = _frame(_mk_pdh_adapter(INTEL_LUID), _mk_pdh_adapter(NVIDIA_LUID))
    coord = HybridGpuCoordinator(
        topology=_mk_topology(),
        pdh_collector=_ScriptedPdhCollector([f_spike, f_idle, f_spike, f_idle]),
        pnp_power_refresher=lambda _a: (
            {INTEL_LUID: _mk_pnp(PciDevicePowerState.D0), NVIDIA_LUID: _mk_pnp(PciDevicePowerState.D0)},
            [],
        ),
        nvml_backend=spy,
        own_pid=OWN_PID,
    )
    coord.initialize()
    for _ in range(4):
        snap = coord.collect()
        assert snap.adapters[NVIDIA_LUID].state == GpuRuntimeState.IDLE
        assert snap.adapters[NVIDIA_LUID].nvml_auth.authorized is False

    assert spy.init_calls == 0
    assert spy.collect_calls == 0


def test_conflicts_warming_up_no_data_unavailable_and_errors_are_fail_closed() -> None:
    spy = _SpyNvmlBackend()
    pnp_state = {INTEL_LUID: _mk_pnp(PciDevicePowerState.D0), NVIDIA_LUID: _mk_pnp(PciDevicePowerState.D3)}

    frames = [
        # 1. WARMING_UP (is_rate_ready=False) -> UNKNOWN
        _frame(
            _mk_pdh_adapter(INTEL_LUID, engine_status=PdhTelemetryStatus.WARMING_UP),
            _mk_pdh_adapter(NVIDIA_LUID, engine_status=PdhTelemetryStatus.WARMING_UP),
            is_rate_ready=False,
        ),
        # 2. CONFLICT: PnP D3 while WDDM reports 40% user 3D activity
        _frame(
            _mk_pdh_adapter(INTEL_LUID),
            _mk_pdh_adapter(
                NVIDIA_LUID, processes={(3000, NVIDIA_LUID): _mk_proc(3000, NVIDIA_LUID, {"3D": 40.0})}
            ),
        ),
        # 3. D0 + PDH NO_DATA -> UNKNOWN
        _frame(
            _mk_pdh_adapter(INTEL_LUID),
            _mk_pdh_adapter(NVIDIA_LUID, engine_status=PdhTelemetryStatus.NO_DATA),
        ),
        # 4. PDH ERROR -> ERROR
        _frame(
            _mk_pdh_adapter(INTEL_LUID),
            _mk_pdh_adapter(NVIDIA_LUID, engine_status=PdhTelemetryStatus.ERROR),
        ),
        # 5. PnP unmatched + PDH NO_DATA -> UNAVAILABLE
        _frame(
            _mk_pdh_adapter(INTEL_LUID),
            _mk_pdh_adapter(NVIDIA_LUID, engine_status=PdhTelemetryStatus.NO_DATA),
        ),
    ]
    pnp_seq = [
        {INTEL_LUID: _mk_pnp(PciDevicePowerState.D0), NVIDIA_LUID: _mk_pnp(PciDevicePowerState.D0)},
        {INTEL_LUID: _mk_pnp(PciDevicePowerState.D0), NVIDIA_LUID: _mk_pnp(PciDevicePowerState.D3)},
        {INTEL_LUID: _mk_pnp(PciDevicePowerState.D0), NVIDIA_LUID: _mk_pnp(PciDevicePowerState.D0)},
        {INTEL_LUID: _mk_pnp(PciDevicePowerState.D0), NVIDIA_LUID: _mk_pnp(PciDevicePowerState.D0)},
        {
            INTEL_LUID: _mk_pnp(PciDevicePowerState.D0),
            NVIDIA_LUID: _mk_pnp(PciDevicePowerState.UNAVAILABLE, matched=False, started=False),
        },
    ]
    call_idx = {"i": 0}

    def _pnp_ref(_ads: Sequence[PhysicalGpuAdapter]) -> tuple[dict[str, PnpLiveProbeState], list[str]]:
        out = pnp_seq[min(call_idx["i"], len(pnp_seq) - 1)]
        call_idx["i"] += 1
        return out, []

    _ = pnp_state
    coord = HybridGpuCoordinator(
        topology=_mk_topology(),
        pdh_collector=_ScriptedPdhCollector(frames),
        pnp_power_refresher=_pnp_ref,
        nvml_backend=spy,
        own_pid=OWN_PID,
    )
    coord.initialize()

    expected_states = [
        GpuRuntimeState.UNKNOWN,
        GpuRuntimeState.CONFLICT,
        GpuRuntimeState.UNKNOWN,
        GpuRuntimeState.ERROR,
        GpuRuntimeState.UNAVAILABLE,
    ]
    for exp in expected_states:
        s = coord.collect()
        assert s.adapters[NVIDIA_LUID].state == exp
        assert s.adapters[NVIDIA_LUID].nvml_auth.authorized is False

    assert spy.init_calls == 0
    assert spy.collect_calls == 0


def test_full_lifecycle_lazy_init_immediate_revocation_and_owned_idle_shutdown() -> None:
    spy = _SpyNvmlBackend()
    clock = _FakeClock(start=1000.0)
    cfg = CoordinatorPolicyConfig(k_enter_active=2, k_enter_suspended=2, nvml_idle_shutdown_seconds=30.0)

    f_idle = _frame(_mk_pdh_adapter(INTEL_LUID), _mk_pdh_adapter(NVIDIA_LUID))
    f_active = _frame(
        _mk_pdh_adapter(
            INTEL_LUID, processes={(16580, INTEL_LUID): _mk_proc(16580, INTEL_LUID, {"3D": 15.0})}
        ),
        _mk_pdh_adapter(
            NVIDIA_LUID,
            processes={(5555, NVIDIA_LUID): _mk_proc(5555, NVIDIA_LUID, {"3D": 55.0}, ded_mb=900)},
        ),
    )

    pnp_state = {"nv": PciDevicePowerState.D3}

    def _pnp_ref(_ads: Sequence[PhysicalGpuAdapter]) -> tuple[dict[str, PnpLiveProbeState], list[str]]:
        return {
            INTEL_LUID: _mk_pnp(PciDevicePowerState.D0),
            NVIDIA_LUID: _mk_pnp(pnp_state["nv"]),
        }, []

    pdh = _ScriptedPdhCollector(
        [
            f_idle,  # 1: D3 -> awaiting suspend (1/2)
            f_idle,  # 2: D3 -> SUSPENDED (2/2)
            f_idle,  # 3: D0 idle -> IDLE
            f_active,  # 4: D0 active (1/2) -> IDLE (hysteresis)
            f_active,  # 5: D0 active (2/2) -> ACTIVE + lazy init + collect #1
            f_active,  # 6: D0 active (3/2) -> ACTIVE + collect #2
            f_idle,  # 7: D0 idle -> NVML REVOKED IMMEDIATELY (no collect #3!)
            f_idle,  # 8: D3 -> SUSPENDED
            f_idle,  # 9: t+20s still < 30s -> no shutdown yet
            f_idle,  # 10: t+32s >= 30s -> idle shutdown called once!
            f_idle,  # 11: t+40s -> shutdown NOT called again
        ]
    )
    coord = HybridGpuCoordinator(
        config=cfg,
        topology=_mk_topology(),
        pdh_collector=pdh,
        pnp_power_refresher=_pnp_ref,
        nvml_backend=spy,
        own_pid=OWN_PID,
        monotonic_fn=clock,
    )
    coord.initialize()

    # Ticks 1-2: D3 -> SUSPENDED
    coord.collect()
    s2 = coord.collect()
    assert s2.adapters[NVIDIA_LUID].state == GpuRuntimeState.SUSPENDED
    assert spy.init_calls == 0

    # Tick 3: D0 idle -> IDLE
    pnp_state["nv"] = PciDevicePowerState.D0
    clock.advance(2.0)
    s3 = coord.collect()
    assert s3.adapters[NVIDIA_LUID].state == GpuRuntimeState.IDLE
    assert spy.init_calls == 0

    # Tick 4: 1st active sample -> hysteresis holds IDLE, zero NVML
    clock.advance(2.0)
    s4 = coord.collect()
    assert s4.adapters[NVIDIA_LUID].state == GpuRuntimeState.IDLE
    assert s4.adapters[NVIDIA_LUID].nvml_auth.authorized is False
    assert spy.init_calls == 0

    # Tick 5: 2nd consecutive active sample -> ACTIVE + lazy init + NVML collect #1
    clock.advance(2.0)
    s5 = coord.collect()
    nv5 = s5.adapters[NVIDIA_LUID]
    assert nv5.state == GpuRuntimeState.ACTIVE
    assert nv5.nvml_auth.authorized is True
    assert nv5.nvml_auth.revalidated_before_call is True
    assert nv5.nvml.attempted is True
    assert nv5.nvml.raw_power_mw == 42500
    assert nv5.nvml.power_w == 42.5
    assert nv5.nvml.power_status == NvmlMetricStatus.AVAILABLE
    assert spy.init_calls == 1
    assert spy.collect_calls == 1
    assert coord.nvml_session_owned is True

    # Tick 6: sustained ACTIVE -> collect #2 (no second init!)
    clock.advance(2.0)
    s6 = coord.collect()
    assert s6.adapters[NVIDIA_LUID].nvml.attempted is True
    assert spy.init_calls == 1
    assert spy.collect_calls == 2

    # Tick 7: workload stops -> IMMEDIATE NVML revocation!
    clock.advance(2.0)
    s7 = coord.collect()
    assert s7.adapters[NVIDIA_LUID].nvml_auth.authorized is False
    assert s7.adapters[NVIDIA_LUID].nvml.attempted is False
    assert spy.collect_calls == 2

    # Tick 8: D3 -> SUSPENDED immediately from ACTIVE/IDLE hold
    pnp_state["nv"] = PciDevicePowerState.D3
    clock.advance(2.0)
    s8 = coord.collect()
    assert s8.adapters[NVIDIA_LUID].state == GpuRuntimeState.SUSPENDED
    assert spy.shutdown_calls == 0

    # Tick 9: +20s idle (24s since last auth < 30s) -> still owned, no shutdown yet
    clock.advance(20.0)
    coord.collect()
    assert spy.shutdown_calls == 0
    assert coord.nvml_session_owned is True

    # Tick 10: +10s idle (34s >= 30s) -> owned NVML session shut down cleanly!
    clock.advance(10.0)
    s10 = coord.collect()
    assert spy.shutdown_calls == 1
    assert s10.nvml_session_owned is False

    # Tick 11 + close(): shutdown MUST NOT be called a second time
    clock.advance(10.0)
    coord.collect()
    coord.close()
    assert spy.shutdown_calls == 1


def test_pre_nvml_revalidation_revokes_before_calling_nvml_on_d3_race() -> None:
    spy = _SpyNvmlBackend()
    f_active = _frame(
        _mk_pdh_adapter(INTEL_LUID),
        _mk_pdh_adapter(
            NVIDIA_LUID, processes={(7777, NVIDIA_LUID): _mk_proc(7777, NVIDIA_LUID, {"3D": 60.0})}
        ),
    )

    ref_calls = {"n": 0}

    def _racing_pnp(ads: Sequence[PhysicalGpuAdapter]) -> tuple[dict[str, PnpLiveProbeState], list[str]]:
        ref_calls["n"] += 1
        # Calls 1 & 2 (initial tick 1 and tick 2): D0; Call 3 (pre-NVML revalidation for [nvidia]): D3!
        if len(ads) == 1 and ads[0].adapter_luid == NVIDIA_LUID:
            return {NVIDIA_LUID: _mk_pnp(PciDevicePowerState.D3)}, []
        return {
            INTEL_LUID: _mk_pnp(PciDevicePowerState.D0),
            NVIDIA_LUID: _mk_pnp(PciDevicePowerState.D0),
        }, []

    coord = HybridGpuCoordinator(
        topology=_mk_topology(),
        pdh_collector=_ScriptedPdhCollector([f_active, f_active]),
        pnp_power_refresher=_racing_pnp,
        nvml_backend=spy,
        own_pid=OWN_PID,
    )
    coord.initialize()
    coord.collect()  # tick 1: hysteresis 1/2
    s2 = coord.collect()  # tick 2: hysteresis 2/2 -> pre-NVML revalidation catches D3!

    nv = s2.adapters[NVIDIA_LUID]
    assert nv.nvml_auth.revalidated_before_call is True
    assert nv.nvml_auth.revoked_on_revalidation is True
    assert nv.nvml_auth.authorized is False
    assert nv.state == GpuRuntimeState.CONFLICT
    assert nv.nvml.attempted is False
    assert spy.init_calls == 0
    assert spy.collect_calls == 0


def test_circuit_breaker_backoff_and_raw_590006mw_preservation() -> None:
    # 1. Pure power validator checks
    raw_mw, pw, st, reason = evaluate_nvml_power_reading(
        KNOWN_NVIDIA_OPTIMUS_ANOMALY_MW,
        max_limit_mw=140000,
        util_available=False,
        util_error="NVMLError_Unknown",
    )
    assert raw_mw == 590006
    assert pw is None  # NEVER replaced with 0.0!
    assert st == NvmlMetricStatus.ANOMALY
    assert "known_nvidia_optimus_590006mw_anomaly" in reason

    raw_hi, pw_hi, st_hi, reason_hi = evaluate_nvml_power_reading(
        350000, max_limit_mw=140000, util_available=True
    )
    assert raw_hi == 350000
    assert pw_hi is None
    assert st_hi == NvmlMetricStatus.ANOMALY
    assert "exceeds_hw_power_limit" in reason_hi

    raw_ok, pw_ok, st_ok, reason_ok = evaluate_nvml_power_reading(
        105061, max_limit_mw=140000, util_available=True
    )
    assert raw_ok == 105061
    assert pw_ok == 105.061
    assert st_ok == NvmlMetricStatus.AVAILABLE
    assert reason_ok == ""

    # 2. Coordinator circuit breaker & backoff on 590006 mW anomaly
    bad_sample = RawNvmlSample(
        ok=True,
        util_gpu_percent=None,
        util_available=False,
        util_error="NVMLError_Unknown",
        temp_c=53.0,
        raw_power_mw=590006,
        enforced_power_limit_mw=140000,
        max_power_limit_mw=140000,
    )
    good_sample = RawNvmlSample(
        ok=True,
        util_gpu_percent=50.0,
        util_available=True,
        temp_c=65.0,
        raw_power_mw=55000,
        enforced_power_limit_mw=140000,
        max_power_limit_mw=140000,
    )
    spy = _SpyNvmlBackend(sample=bad_sample)
    clock = _FakeClock(start=500.0)
    cfg = CoordinatorPolicyConfig(k_enter_active=2, nvml_backoff_seconds=30.0)
    f_active = _frame(
        _mk_pdh_adapter(INTEL_LUID),
        _mk_pdh_adapter(
            NVIDIA_LUID, processes={(8888, NVIDIA_LUID): _mk_proc(8888, NVIDIA_LUID, {"3D": 70.0})}
        ),
    )
    coord = HybridGpuCoordinator(
        config=cfg,
        topology=_mk_topology(),
        pdh_collector=_ScriptedPdhCollector([f_active]),
        pnp_power_refresher=lambda _a: (
            {INTEL_LUID: _mk_pnp(PciDevicePowerState.D0), NVIDIA_LUID: _mk_pnp(PciDevicePowerState.D0)},
            [],
        ),
        nvml_backend=spy,
        own_pid=OWN_PID,
        monotonic_fn=clock,
    )
    coord.initialize()
    coord.collect()  # tick 1: hysteresis 1/2
    clock.advance(2.0)
    s2 = coord.collect()  # tick 2: triggers NVML -> receives 590006 mW anomaly -> opens circuit breaker!

    nv2 = s2.adapters[NVIDIA_LUID]
    assert nv2.nvml.attempted is True
    assert nv2.nvml.raw_power_mw == 590006
    assert nv2.nvml.power_w is None
    assert nv2.nvml.power_status == NvmlMetricStatus.ANOMALY
    assert "known_nvidia_optimus_590006mw_anomaly" in nv2.nvml.power_anomaly_reason
    assert nv2.nvml_backoff_remaining_s == 30.0
    assert spy.collect_calls == 1

    # During 30s backoff, NVML MUST NOT be called even with sustained user 3D activity
    spy.sample = good_sample
    for _ in range(5):
        clock.advance(4.0)  # +20s total (< 30s)
        sb = coord.collect()
        assert sb.adapters[NVIDIA_LUID].nvml_auth.authorized is False
        assert any("nvml_circuit_breaker_backoff" in r for r in sb.adapters[NVIDIA_LUID].nvml_auth.reasons)
    assert spy.collect_calls == 1

    # After backoff expires (+15s -> 35s > 30s), active streak recovers and valid 55.0 W succeeds
    clock.advance(15.0)
    s_rec = coord.collect()
    assert s_rec.adapters[NVIDIA_LUID].nvml.attempted is True
    assert s_rec.adapters[NVIDIA_LUID].nvml.raw_power_mw == 55000
    assert s_rec.adapters[NVIDIA_LUID].nvml.power_w == 55.0
    assert s_rec.adapters[NVIDIA_LUID].nvml.power_status == NvmlMetricStatus.AVAILABLE
    assert spy.collect_calls == 2


def test_nvml_lifecycle_structured_logging_init_shutdown_and_no_idle_spam(
    caplog: pytest.LogCaptureFixture,
) -> None:
    import logging

    clock = _FakeClock(start=200.0)
    f_idle = _frame(
        _mk_pdh_adapter(INTEL_LUID),
        _mk_pdh_adapter(NVIDIA_LUID),
    )
    f_active = _frame(
        _mk_pdh_adapter(INTEL_LUID),
        _mk_pdh_adapter(
            NVIDIA_LUID,
            processes={(5555, NVIDIA_LUID): _mk_proc(5555, NVIDIA_LUID, {"3D": 20.0})},
        ),
    )
    pnp_d0 = {
        INTEL_LUID: _mk_pnp(PciDevicePowerState.D0),
        NVIDIA_LUID: _mk_pnp(PciDevicePowerState.D0),
    }
    spy = _SpyNvmlBackend(sample=RawNvmlSample(ok=True, temp_c=50.0, raw_power_mw=15000, pstate=2))

    # 3 idle ticks (0 logs), 2 active ticks (init_start + init_result), 2 idle ticks >30s (shutdown)
    pdh_script = [f_idle, f_idle, f_idle, f_active, f_active, f_idle, f_idle]
    coord = HybridGpuCoordinator(
        topology=_mk_topology(),
        pdh_collector=_ScriptedPdhCollector(pdh_script),
        pnp_power_refresher=lambda _ads: (pnp_d0, []),
        nvml_backend=spy,
        own_pid=OWN_PID,
        monotonic_fn=clock,
    )

    with caplog.at_level(logging.INFO, logger="wsm.gpu_coordinator"):
        coord.initialize()
        for _ in range(3):
            coord.collect()
            clock.advance(2.0)
        # Zero lifecycle log noise during bootstrap & idle
        assert caplog.records == []

        # 2 active ticks -> triggers lazy init_start + init_result
        coord.collect()
        clock.advance(2.0)
        coord.collect()
        msgs_after_init = [r.getMessage() for r in caplog.records]
        assert any(
            "event=init_start" in m and f"adapter_luid={NVIDIA_LUID}" in m and "owned=False" in m
            for m in msgs_after_init
        )
        assert any(
            "event=init_result" in m
            and f"adapter_luid={NVIDIA_LUID}" in m
            and "ok=True" in m
            and "owned=True" in m
            for m in msgs_after_init
        )
        # Ensure zero sensitive PIDs leak into lifecycle logs
        assert all("5555" not in m for m in msgs_after_init)

        # Idle past 30s -> triggers shutdown_start + shutdown_result with reason=idle_timeout
        clock.advance(2.0)
        coord.collect()
        clock.advance(31.0)
        coord.collect()
        msgs_all = [r.getMessage() for r in caplog.records]
        assert any(
            "event=shutdown_start" in m
            and f"adapter_luid={NVIDIA_LUID}" in m
            and "reason=idle_timeout" in m
            and "owned=True" in m
            for m in msgs_all
        )
        assert any(
            "event=shutdown_result" in m
            and f"adapter_luid={NVIDIA_LUID}" in m
            and "ok=True" in m
            and "owned=False" in m
            and "reason=idle_timeout" in m
            for m in msgs_all
        )
        assert len(caplog.records) == 4  # Exactly 4 lifecycle entries (zero spam)
    coord.close()


def test_nvml_error_and_anomaly_immediately_shutdown_owned_session_and_reinit_on_recovery(
    caplog: pytest.LogCaptureFixture,
) -> None:
    import logging

    clock = _FakeClock(start=600.0)
    cfg = CoordinatorPolicyConfig(
        k_enter_active=2,
        nvml_backoff_seconds=30.0,
        nvml_idle_shutdown_seconds=30.0,
    )
    f_active = _frame(
        _mk_pdh_adapter(INTEL_LUID),
        _mk_pdh_adapter(
            NVIDIA_LUID, processes={(8888, NVIDIA_LUID): _mk_proc(8888, NVIDIA_LUID, {"3D": 65.0})}
        ),
    )
    pnp_d0 = {
        INTEL_LUID: _mk_pnp(PciDevicePowerState.D0),
        NVIDIA_LUID: _mk_pnp(PciDevicePowerState.D0),
    }

    # Case 1: collect_adapter raises RuntimeError -> must shut down owned NVML immediately,
    # stay closed during 30s backoff, and cleanly re-init on recovery
    spy = _SpyNvmlBackend(raise_on_collect=RuntimeError("NVMLError_GpuIsLost"))
    coord = HybridGpuCoordinator(
        config=cfg,
        topology=_mk_topology(),
        pdh_collector=_ScriptedPdhCollector([f_active]),
        pnp_power_refresher=lambda _a: (pnp_d0, []),
        nvml_backend=spy,
        own_pid=OWN_PID,
        monotonic_fn=clock,
    )
    with caplog.at_level(logging.INFO, logger="wsm.gpu_coordinator"):
        coord.initialize()
        coord.collect()  # tick 1: hysteresis 1/2
        clock.advance(2.0)
        s_err = coord.collect()  # tick 2: init -> collect raises -> immediate shutdown!

        assert s_err.adapters[NVIDIA_LUID].nvml.attempted is True
        assert s_err.adapters[NVIDIA_LUID].nvml.succeeded is False
        assert s_err.nvml_session_owned is False
        assert spy.init_calls == 1
        assert spy.shutdown_calls == 1
        assert any(
            "event=shutdown_result" in r.getMessage() and "reason=nvml_collect_exception" in r.getMessage()
            for r in caplog.records
        )

        # Backoff expires exactly at +30.0s (previously leaked stale session when backoff == idle_timeout)
        spy.raise_on_collect = None
        clock.advance(30.0)
        coord.collect()  # 1/2 streak after reset
        clock.advance(2.0)
        s_rec = coord.collect()  # 2/2 streak -> fresh nvmlInit() + valid reading!

        assert s_rec.adapters[NVIDIA_LUID].nvml.succeeded is True
        assert s_rec.adapters[NVIDIA_LUID].nvml.power_w == 42.5
        assert s_rec.nvml_session_owned is True
        assert spy.init_calls == 2
        assert spy.collect_calls == 2
    coord.close()
    assert spy.shutdown_calls == 2


def test_nvml_shutdown_exception_never_crashes_collect_or_close(
    caplog: pytest.LogCaptureFixture,
) -> None:
    import logging

    class _ExplodingShutdownBackend(_SpyNvmlBackend):
        def shutdown(self) -> None:
            self.shutdown_calls += 1
            raise RuntimeError("driver_reset_during_shutdown")

    clock = _FakeClock(start=300.0)
    f_active = _frame(
        _mk_pdh_adapter(INTEL_LUID),
        _mk_pdh_adapter(
            NVIDIA_LUID, processes={(7001, NVIDIA_LUID): _mk_proc(7001, NVIDIA_LUID, {"3D": 40.0})}
        ),
    )
    f_idle = _frame(_mk_pdh_adapter(INTEL_LUID), _mk_pdh_adapter(NVIDIA_LUID))
    pnp_d0 = {
        INTEL_LUID: _mk_pnp(PciDevicePowerState.D0),
        NVIDIA_LUID: _mk_pnp(PciDevicePowerState.D0),
    }

    # 1. Idle-timeout shutdown inside collect() must not raise
    spy1 = _ExplodingShutdownBackend()
    c1 = HybridGpuCoordinator(
        topology=_mk_topology(),
        pdh_collector=_ScriptedPdhCollector([f_active, f_active, f_idle, f_idle]),
        pnp_power_refresher=lambda _a: (pnp_d0, []),
        nvml_backend=spy1,
        own_pid=OWN_PID,
        monotonic_fn=clock,
    )
    with caplog.at_level(logging.INFO, logger="wsm.gpu_coordinator"):
        c1.initialize()
        c1.collect()
        clock.advance(2.0)
        c1.collect()
        assert c1.nvml_session_owned is True
        clock.advance(2.0)
        c1.collect()
        clock.advance(31.0)
        snap = c1.collect()  # Must NOT raise despite exploding shutdown()
        assert snap.nvml_session_owned is False
        assert spy1.shutdown_calls == 1
        assert any(
            "event=shutdown_result" in r.getMessage()
            and "ok=False" in r.getMessage()
            and "driver_reset_during_shutdown" in r.getMessage()
            for r in caplog.records
        )
    c1.close()

    # 2. coordinator.close() must not raise and must still mark is_initialized=False
    spy2 = _ExplodingShutdownBackend()
    c2 = HybridGpuCoordinator(
        topology=_mk_topology(),
        pdh_collector=_ScriptedPdhCollector([f_active, f_active]),
        pnp_power_refresher=lambda _a: (pnp_d0, []),
        nvml_backend=spy2,
        own_pid=OWN_PID,
        monotonic_fn=clock,
    )
    c2.initialize()
    c2.collect()
    clock.advance(2.0)
    c2.collect()
    assert c2.nvml_session_owned is True
    c2.close()
    assert c2.nvml_session_owned is False
    assert c2.is_initialized is False
    assert spy2.shutdown_calls == 1


def test_pre_nvml_revalidation_indeterminate_or_unmatched_pnp_resets_state_and_streak() -> None:
    spy = _SpyNvmlBackend()
    f_active = _frame(
        _mk_pdh_adapter(INTEL_LUID),
        _mk_pdh_adapter(
            NVIDIA_LUID, processes={(7777, NVIDIA_LUID): _mk_proc(7777, NVIDIA_LUID, {"3D": 60.0})}
        ),
    )

    def _pnp_flips_unknown(
        ads: Sequence[PhysicalGpuAdapter],
    ) -> tuple[dict[str, PnpLiveProbeState], list[str]]:
        if len(ads) == 1 and ads[0].adapter_luid == NVIDIA_LUID:
            return {NVIDIA_LUID: _mk_pnp(PciDevicePowerState.UNKNOWN)}, []
        return {
            INTEL_LUID: _mk_pnp(PciDevicePowerState.D0),
            NVIDIA_LUID: _mk_pnp(PciDevicePowerState.D0),
        }, []

    coord = HybridGpuCoordinator(
        topology=_mk_topology(),
        pdh_collector=_ScriptedPdhCollector([f_active, f_active]),
        pnp_power_refresher=_pnp_flips_unknown,
        nvml_backend=spy,
        own_pid=OWN_PID,
    )
    coord.initialize()
    coord.collect()
    s2 = coord.collect()
    nv = s2.adapters[NVIDIA_LUID]
    assert nv.nvml_auth.authorized is False
    assert nv.nvml_auth.revoked_on_revalidation is True
    assert nv.state == GpuRuntimeState.UNKNOWN
    assert nv.consecutive_active_samples == 0
    assert spy.init_calls == 0
