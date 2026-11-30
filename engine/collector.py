"""Synchronized telemetry collector combining CPU, RAM, GPU, Disk, Network, and Processes."""

from __future__ import annotations

import logging
import os
import platform
import socket
import threading
import time
import winreg
from typing import Protocol

import psutil

from engine.config import AppConfig
from engine.database import format_utc_from_ns
from engine.gpu_monitor import GpuMonitor
from engine.hardware_monitor import HardwareMonitor
from engine.process_tracker import ProcessTracker
from engine.sensor_manager import SensorManager
from shared.constants import DataProvenance, SensorStatus, SessionPhase
from shared.models import (
    SensorReading,
    SessionRecord,
    TelemetryBatchItem,
)

logger = logging.getLogger("wsm.collector")


class ExtraSensorProvider(Protocol):
    """Extension point for Stage 3 sensors (LibreHardwareMonitor / ATKACPI)."""

    def collect(self) -> list[SensorReading]: ...


def detect_cpu_model() -> str:
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
        ) as key:
            val, _ = winreg.QueryValueEx(key, "ProcessorNameString")
            return str(val).strip()
    except OSError:
        return platform.processor() or "unknown"


def build_session_record(session_id: str, engine_start_ns: int) -> SessionRecord:
    boot_epoch_s = psutil.boot_time()
    boot_ns = int(boot_epoch_s * 1_000_000_000)
    vm = psutil.virtual_memory()
    return SessionRecord(
        session_id=session_id,
        hostname=socket.gethostname(),
        os_version=platform.platform(),
        cpu_model=detect_cpu_model(),
        ram_total_bytes=int(vm.total),
        windows_boot_utc=format_utc_from_ns(boot_ns),
        engine_start_utc=format_utc_from_ns(engine_start_ns),
        engine_start_ns=engine_start_ns,
        boot_provenance=DataProvenance.MEASURED,
    )


class TelemetryCollector:
    """Produces synchronized TelemetryBatchItem snapshots on each tick."""

    def __init__(
        self,
        config: AppConfig,
        session_id: str,
        extra_sensor_provider: ExtraSensorProvider | None = None,
        gpu_monitor: GpuMonitor | None = None,
    ) -> None:
        self.config = config
        self.session_id = session_id
        self.extra_sensor_provider = extra_sensor_provider

        self.hardware = HardwareMonitor()
        self.gpu = (
            gpu_monitor
            if gpu_monitor is not None
            else GpuMonitor(enabled=config.engine.enable_gpu)
        )
        self.sensor_manager = SensorManager(config=config)
        self.processes = ProcessTracker(
            top_n=config.engine.process_top_n,
            cpu_threshold_percent=config.engine.process_cpu_threshold_percent,
            ram_threshold_mb=config.engine.process_ram_threshold_mb,
            io_threshold_kb_s=config.engine.process_io_threshold_kb_s,
            high_cpu_event_percent=config.alerts.process_cpu_high_percent,
            enable_network_mapping=config.engine.enable_network_process_mapping,
        )

        self._self_proc = psutil.Process(os.getpid())
        self._logical_cpus = max(1, psutil.cpu_count(logical=True) or 1)
        self._boot_epoch_s = psutil.boot_time()
        self._phase_lock = threading.Lock()
        self._override_phase: SessionPhase | None = None
        self._boot_phase_completed: bool = False
        self._last_process_mono_ns = 0

    def initialize(self) -> None:
        self.hardware.initialize()
        if self.config.engine.enable_gpu:
            self.gpu.initialize()
        if self.config.engine.enable_sensors:
            self.sensor_manager.initialize()
        try:
            self._self_proc.cpu_percent(interval=None)
        except Exception:
            pass

    def shutdown(self) -> None:
        self.sensor_manager.shutdown()
        self.gpu.shutdown()

    def set_phase_override(
        self,
        phase: SessionPhase | None,
        *,
        mark_boot_completed: bool | None = None,
    ) -> None:
        """Allow service/session coordinator to set explicit phases without BOOT regression."""
        with self._phase_lock:
            self._override_phase = phase
            if mark_boot_completed is not None:
                self._boot_phase_completed = bool(mark_boot_completed)

    def _classify_phase(
        self,
        now_epoch_s: float,
        cpu_pct: float,
        gpu_pct: float,
        disk_total_bytes_s: float,
    ) -> SessionPhase:
        with self._phase_lock:
            override = self._override_phase
            boot_done = self._boot_phase_completed
        if override is not None:
            return override

        uptime_s = max(0.0, now_epoch_s - self._boot_epoch_s)
        if uptime_s < 180.0 and not boot_done:
            return SessionPhase.BOOT
        if cpu_pct >= 70.0 or gpu_pct >= 70.0:
            return SessionPhase.HIGH_LOAD
        if cpu_pct < 8.0 and gpu_pct < 5.0 and disk_total_bytes_s < (2.0 * 1024 * 1024):
            return SessionPhase.IDLE
        return SessionPhase.NORMAL

    def collect_once(self) -> TelemetryBatchItem:
        timestamp_ns = time.time_ns()
        monotonic_ns = time.monotonic_ns()
        timestamp_utc = format_utc_from_ns(timestamp_ns)

        cpu_sample, cpu_sensors = self.hardware.collect_cpu()
        ram_sample = self.hardware.collect_ram()
        disk_samples = self.hardware.collect_disks()
        net_samples = self.hardware.collect_network()

        gpu_samples = []
        gpu_sensors: list[SensorReading] = []
        gpu_pid_vram: dict[int, int] = {}
        gpu_pid_by_adapter: dict[int, dict[str, dict[str, object]]] = {}
        try:
            gpu_samples, gpu_sensors, gpu_pid_vram, gpu_pid_by_adapter = self.gpu.collect_hybrid()
        except Exception as exc:
            logger.exception("GPU collection error: %s", exc)

        managed_sensors: list[SensorReading] = []
        if self.config.engine.enable_sensors:
            try:
                managed_sensors = self.sensor_manager.collect()
            except Exception as exc:
                logger.exception("SensorManager collection error: %s", exc)

        extra_sensors: list[SensorReading] = []
        if self.extra_sensor_provider is not None:
            try:
                extra_sensors = self.extra_sensor_provider.collect()
            except Exception as exc:
                logger.exception("Extra sensor provider error: %s", exc)

        # Populate CpuSample.temp_c from ASUS EC if available (origin stays in sensor_readings)
        ec_temp_c, ec_temp_status = SensorManager.extract_cpu_ec_temperature(managed_sensors)
        if ec_temp_status == SensorStatus.AVAILABLE and ec_temp_c is not None:
            cpu_sample.temp_c = ec_temp_c
            cpu_sample.temp_status = SensorStatus.AVAILABLE

        proc_interval_ns = int(self.config.engine.process_sample_interval_seconds * 1_000_000_000)
        proc_snapshots = []
        proc_events = []
        if (
            self._last_process_mono_ns == 0
            or (monotonic_ns - self._last_process_mono_ns) >= proc_interval_ns
        ):
            self._last_process_mono_ns = monotonic_ns
            try:
                proc_snapshots, proc_events = self.processes.collect(
                    timestamp_utc=timestamp_utc,
                    timestamp_ns=timestamp_ns,
                    monotonic_ns=monotonic_ns,
                    gpu_pid_vram=gpu_pid_vram,
                    gpu_pid_by_adapter=gpu_pid_by_adapter,
                )
            except Exception as exc:
                logger.exception("Process tracking error: %s", exc)

        # Measure MonitorEngine's own resource footprint
        try:
            self_rss_mb = round(self._self_proc.memory_info().rss / (1024.0 * 1024.0), 2)
            self_cpu_pct = round(
                self._self_proc.cpu_percent(interval=None) / self._logical_cpus, 2
            )
        except Exception:
            self_rss_mb = 0.0
            self_cpu_pct = 0.0

        max_gpu_util = max((g.util_gpu_percent or 0.0 for g in gpu_samples), default=0.0)
        disk_total_rate = sum(d.read_bytes_s + d.write_bytes_s for d in disk_samples)
        phase = self._classify_phase(
            now_epoch_s=timestamp_ns / 1_000_000_000.0,
            cpu_pct=cpu_sample.total_percent,
            gpu_pct=max_gpu_util,
            disk_total_bytes_s=disk_total_rate,
        )

        return TelemetryBatchItem(
            session_id=self.session_id,
            timestamp_utc=timestamp_utc,
            timestamp_ns=timestamp_ns,
            monotonic_ns=monotonic_ns,
            session_phase=phase,
            engine_rss_mb=self_rss_mb,
            engine_cpu_percent=self_cpu_pct,
            cpu=cpu_sample,
            ram=ram_sample,
            gpus=gpu_samples,
            disks=disk_samples,
            networks=net_samples,
            sensors=[*cpu_sensors, *gpu_sensors, *managed_sensors, *extra_sensors],
            processes=proc_snapshots,
            process_events=proc_events,
        )
