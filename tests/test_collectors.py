"""Live tests for HardwareMonitor, GpuMonitor (NVML), and ProcessTracker."""

from __future__ import annotations

import subprocess
import sys
import time

from engine.database import format_utc_from_ns
from engine.gpu_monitor import GpuMonitor
from engine.hardware_monitor import HardwareMonitor
from engine.process_tracker import ProcessTracker
from shared.constants import DataProvenance, ProcessEventType, SensorStatus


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


def test_gpu_monitor_nvml_live() -> None:
    gpu = GpuMonitor(enabled=True)
    ok = gpu.initialize()
    try:
        if not ok:
            # Fallback behavior if NVML unavailable in a different host
            samples, sensors, pid_map = gpu.collect()
            assert samples == []
            assert sensors == []
            assert pid_map == {}
            return

        samples, sensors, pid_map = gpu.collect()
        assert len(samples) >= 1
        s0 = samples[0]
        assert s0.status == SensorStatus.AVAILABLE
        assert s0.temp_c is not None and 0.0 < s0.temp_c < 120.0
        assert s0.vram_total_bytes is not None and s0.vram_total_bytes > 0
        # Never fabricate fan_percent when unsupported
        if s0.fan_status != SensorStatus.AVAILABLE:
            assert s0.fan_percent is None
        assert len(sensors) >= 5
        assert isinstance(pid_map, dict)
    finally:
        gpu.shutdown()


def test_process_tracker_detects_short_lived_child() -> None:
    tracker = ProcessTracker(top_n=30, enable_network_mapping=False)

    t0_ns = time.time_ns()
    snaps0, evts0 = tracker.collect(format_utc_from_ns(t0_ns), t0_ns, time.monotonic_ns())
    assert len(snaps0) >= 1
    assert evts0 == []  # Initial baseline does not emit CREATED for existing processes

    # Spawn a real child process and wait deterministically for its actual PID to be running
    child = subprocess.Popen(
        [sys.executable, "-u", "-c", "import os, time; print(os.getpid(), flush=True); time.sleep(0.5)"],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert child.stdout is not None
        real_pid = int(child.stdout.readline().strip())
        t1_ns = time.time_ns()
        snaps1, evts1 = tracker.collect(format_utc_from_ns(t1_ns), t1_ns, time.monotonic_ns())
        created_pids = {e.pid for e in evts1 if e.event_type == ProcessEventType.CREATED}
        assert real_pid in created_pids
        assert any(s.pid == real_pid for s in snaps1)
    finally:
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
