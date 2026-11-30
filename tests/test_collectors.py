"""Live passive tests for HardwareMonitor, GpuMonitor (hybrid DXGI/PnP/PDH), and ProcessTracker."""

from __future__ import annotations

import subprocess
import sys
import time

from engine.database import format_utc_from_ns
from engine.gpu_monitor import GpuMonitor
from engine.hardware_monitor import HardwareMonitor
from engine.process_tracker import ProcessTracker
from shared.constants import DataProvenance, PowerMetricStatus, ProcessEventType, SensorStatus


def test_hardware_monitor_live_sample() -> None:
    hw = HardwareMonitor()
    hw.initialize()
    time.sleep(0.25)

    cpu, cpu_sensors = hw.collect_cpu()
    ram = hw.collect_ram()
    disks = hw.collect_disks()
    nets = hw.collect_network()

    assert 0.0 <= cpu.total_percent <= 100.0
    assert len(cpu.per_core_percent) >= 1
    assert cpu.provenance == DataProvenance.MEASURED
    assert cpu.temp_status == SensorStatus.UNAVAILABLE
    assert len(cpu_sensors) >= 2

    assert ram.total_bytes > 0
    assert 0.0 <= ram.percent <= 100.0
    assert isinstance(disks, list)
    assert isinstance(nets, list)


def test_gpu_monitor_hybrid_passive_live() -> None:
    """Verify passive DXGI + PnP + WDDM PDH GPU collection without initializing NVML."""
    gpu = GpuMonitor(enabled=True, enable_nvml=False)
    ok = gpu.initialize()
    try:
        if not ok:
            samples, sensors, pid_map = gpu.collect()
            assert isinstance(samples, list)
            assert isinstance(sensors, list)
            assert isinstance(pid_map, dict)
            return

        # Passive bootstrap MUST NEVER own an NVML session
        assert gpu.coordinator.nvml_session_owned is False

        samples, sensors, pid_map = gpu.collect()
        assert len(samples) >= 1
        assert gpu.coordinator.nvml_session_owned is False
        seen_luids: set[str] = set()
        for sample in samples:
            assert sample.adapter_luid is not None and sample.adapter_luid.startswith("luid_0x")
            assert sample.adapter_luid not in seen_luids
            seen_luids.add(sample.adapter_luid)
            assert sample.vram_total_bytes is not None and sample.vram_total_bytes > 0
            # Never fabricate fan_percent when unsupported
            if sample.fan_status != SensorStatus.AVAILABLE:
                assert sample.fan_percent is None
            # With enable_nvml=False, power_w must never be fabricated as a non-available number
            if sample.power_status != PowerMetricStatus.AVAILABLE:
                assert sample.power_w is None
        assert len(sensors) >= len(samples)
        assert isinstance(pid_map, dict)
    finally:
        gpu.shutdown()


def test_process_tracker_detects_short_lived_child() -> None:
    tracker = ProcessTracker(top_n=30, enable_network_mapping=False)

    t0_ns = time.time_ns()
    snaps0, evts0 = tracker.collect(format_utc_from_ns(t0_ns), t0_ns, time.monotonic_ns())
    assert len(snaps0) >= 1
    assert evts0 == []  # Initial baseline does not emit CREATED for existing processes

    # Spawn a real child process that blocks on stdin until collect #1 finishes,
    # eliminating any sleep-race under CI/host load while still keeping lifetime < 5 s.
    child = subprocess.Popen(
        [
            sys.executable,
            "-u",
            "-c",
            "import os, sys; print(os.getpid(), flush=True); sys.stdin.readline()",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert child.stdout is not None
        assert child.stdin is not None
        real_pid = int(child.stdout.readline().strip())
        t1_ns = time.time_ns()
        snaps1, evts1 = tracker.collect(format_utc_from_ns(t1_ns), t1_ns, time.monotonic_ns())
        created_pids = {e.pid for e in evts1 if e.event_type == ProcessEventType.CREATED}
        assert real_pid in created_pids
        assert any(s.pid == real_pid for s in snaps1)
    finally:
        if child.stdin is not None:
            child.stdin.close()
        child.wait(timeout=5)

    t2_ns = time.time_ns()
    _, evts2 = tracker.collect(format_utc_from_ns(t2_ns), t2_ns, time.monotonic_ns())
    term_events = [
        e for e in evts2 if e.pid == real_pid and e.event_type == ProcessEventType.TERMINATED
    ]
    short_events = [
        e for e in evts2 if e.pid == real_pid and e.event_type == ProcessEventType.SHORT_LIVED
    ]
    assert len(term_events) == 1
    assert len(short_events) == 1
    assert short_events[0].provenance == DataProvenance.MEASURED
