"""Core OS hardware metrics collector (CPU, RAM, Disk, Network) via psutil.

Calculates throughput rates from monotonic deltas without fabricating data.
"""

from __future__ import annotations

import logging
import time
from typing import Any

import psutil

from shared.constants import DataProvenance, SensorStatus
from shared.models import CpuSample, DiskSample, NetworkSample, RamSample, SensorReading

logger = logging.getLogger("wsm.hardware")


class HardwareMonitor:
    """Non-blocking collector for CPU, RAM, Disk I/O, and Network interfaces."""

    def __init__(self) -> None:
        self._last_disk_counters: dict[str, Any] = {}
        self._last_disk_mono_ns: int | None = None
        self._last_net_counters: dict[str, Any] = {}
        self._last_net_mono_ns: int | None = None
        self._swap_warned = False

    def initialize(self) -> None:
        """Prime delta counters so the first collected sample is immediately valid."""
        try:
            psutil.cpu_percent(interval=None, percpu=True)
        except Exception as exc:
            logger.warning("CPU prime failed: %s", exc)

        now_ns = time.monotonic_ns()
        try:
            self._last_disk_counters = psutil.disk_io_counters(perdisk=True) or {}
            self._last_disk_mono_ns = now_ns
        except Exception as exc:
            logger.warning("Disk counter prime failed: %s", exc)

        try:
            self._last_net_counters = psutil.net_io_counters(pernic=True) or {}
            self._last_net_mono_ns = now_ns
        except Exception as exc:
            logger.warning("Network counter prime failed: %s", exc)

    def collect_cpu(self) -> tuple[CpuSample, list[SensorReading]]:
        per_core = [round(float(v), 2) for v in psutil.cpu_percent(interval=None, percpu=True)]
        total_pct = round(sum(per_core) / len(per_core), 2) if per_core else 0.0

        freq_cur: float | None = None
        freq_max: float | None = None
        freq_status = SensorStatus.UNAVAILABLE
        try:
            freq = psutil.cpu_freq()
            if freq is not None:
                freq_cur = round(float(freq.current), 1)
                freq_max = round(float(freq.max), 1) if freq.max else None
                freq_status = SensorStatus.AVAILABLE
        except Exception as exc:
            logger.debug("cpu_freq unavailable: %s", exc)
            freq_status = SensorStatus.READ_ERROR

        cpu_sample = CpuSample(
            total_percent=total_pct,
            per_core_percent=per_core,
            freq_current_mhz=freq_cur,
            freq_max_mhz=freq_max,
            temp_c=None,
            temp_status=SensorStatus.UNAVAILABLE,
            power_w=None,
            power_status=SensorStatus.UNAVAILABLE,
            provenance=DataProvenance.MEASURED,
        )

        sensors = [
            SensorReading(
                hardware_name="CPU",
                hardware_type="cpu",
                sensor_name="CPU Frequency (OS)",
                sensor_type="clock",
                value=freq_cur,
                unit="MHz",
                status=freq_status,
                source_provider="psutil",
                provenance=DataProvenance.MEASURED,
            ),
            SensorReading(
                hardware_name="CPU",
                hardware_type="cpu",
                sensor_name="CPU Package Temperature (MSR)",
                sensor_type="temperature",
                value=None,
                unit="C",
                status=SensorStatus.UNAVAILABLE,
                source_provider="os_msr",
                provenance=DataProvenance.MEASURED,
                detail="Per-core/package MSR temperature unavailable without kernel driver (HVCI preserved)",
            ),
            SensorReading(
                hardware_name="CPU",
                hardware_type="cpu",
                sensor_name="CPU Package Power (RAPL MSR)",
                sensor_type="power",
                value=None,
                unit="W",
                status=SensorStatus.UNAVAILABLE,
                source_provider="os_msr",
                provenance=DataProvenance.MEASURED,
                detail="RAPL MSR power unavailable without kernel driver (HVCI preserved)",
            ),
        ]
        return cpu_sample, sensors

    def collect_ram(self) -> RamSample:
        vm = psutil.virtual_memory()
        swap_total: int | None = None
        swap_used: int | None = None
        swap_pct: float | None = None
        try:
            sm = psutil.swap_memory()
            swap_total = int(sm.total)
            swap_used = int(sm.used)
            swap_pct = round(float(sm.percent), 2)
        except Exception as exc:
            if not self._swap_warned:
                logger.warning("Swap metrics unavailable (PDH/OS restriction): %s", exc)
                self._swap_warned = True

        return RamSample(
            total_bytes=int(vm.total),
            available_bytes=int(vm.available),
            used_bytes=int(vm.used),
            percent=round(float(vm.percent), 2),
            swap_total_bytes=swap_total,
            swap_used_bytes=swap_used,
            swap_percent=swap_pct,
            provenance=DataProvenance.MEASURED,
        )

    def collect_disks(self) -> list[DiskSample]:
        now_ns = time.monotonic_ns()
        try:
            current = psutil.disk_io_counters(perdisk=True) or {}
        except Exception as exc:
            logger.debug("disk_io_counters failed: %s", exc)
            return []

        if not current:
            return []

        if self._last_disk_mono_ns is None or not self._last_disk_counters:
            self._last_disk_counters = current
            self._last_disk_mono_ns = now_ns
            return []

        dt_sec = (now_ns - self._last_disk_mono_ns) / 1_000_000_000.0
        if dt_sec <= 0.0:
            return []

        results: list[DiskSample] = []
        for device, cur in current.items():
            prev = self._last_disk_counters.get(device)
            if prev is None:
                continue

            d_read_b = max(0, int(cur.read_bytes) - int(prev.read_bytes))
            d_write_b = max(0, int(cur.write_bytes) - int(prev.write_bytes))
            d_read_c = max(0, int(cur.read_count) - int(prev.read_count))
            d_write_c = max(0, int(cur.write_count) - int(prev.write_count))

            busy_pct: float | None = None
            cur_rt = getattr(cur, "read_time", None)
            cur_wt = getattr(cur, "write_time", None)
            prev_rt = getattr(prev, "read_time", None)
            prev_wt = getattr(prev, "write_time", None)
            if (
                cur_rt is not None
                and cur_wt is not None
                and prev_rt is not None
                and prev_wt is not None
            ):
                active_ms = max(0, (int(cur_rt) - int(prev_rt)) + (int(cur_wt) - int(prev_wt)))
                busy_pct = round(min(100.0, (active_ms / (dt_sec * 1000.0)) * 100.0), 2)

            results.append(
                DiskSample(
                    device=device,
                    read_bytes_s=round(d_read_b / dt_sec, 2),
                    write_bytes_s=round(d_write_b / dt_sec, 2),
                    read_count_s=round(d_read_c / dt_sec, 2),
                    write_count_s=round(d_write_c / dt_sec, 2),
                    busy_percent=busy_pct,
                    provenance=DataProvenance.DERIVED,
                )
            )

        self._last_disk_counters = current
        self._last_disk_mono_ns = now_ns
        return results

    def collect_network(self) -> list[NetworkSample]:
        now_ns = time.monotonic_ns()
        try:
            current = psutil.net_io_counters(pernic=True) or {}
            stats = psutil.net_if_stats() or {}
        except Exception as exc:
            logger.debug("net_io_counters failed: %s", exc)
            return []

        if self._last_net_mono_ns is None or not self._last_net_counters:
            self._last_net_counters = current
            self._last_net_mono_ns = now_ns
            return []

        dt_sec = (now_ns - self._last_net_mono_ns) / 1_000_000_000.0
        if dt_sec <= 0.0:
            return []

        results: list[NetworkSample] = []
        for iface, cur in current.items():
            prev = self._last_net_counters.get(iface)
            if prev is None:
                continue

            st = stats.get(iface)
            is_up = bool(st.isup) if st is not None else False
            speed_mbps = int(st.speed) if (st is not None and st.speed > 0) else None

            d_recv_b = max(0, int(cur.bytes_recv) - int(prev.bytes_recv))
            d_sent_b = max(0, int(cur.bytes_sent) - int(prev.bytes_sent))
            d_recv_p = max(0, int(cur.packets_recv) - int(prev.packets_recv))
            d_sent_p = max(0, int(cur.packets_sent) - int(prev.packets_sent))

            # Skip disconnected interfaces with zero traffic to keep SQLite compact
            if not is_up and d_recv_b == 0 and d_sent_b == 0:
                continue

            results.append(
                NetworkSample(
                    interface_name=iface,
                    recv_bytes_s=round(d_recv_b / dt_sec, 2),
                    sent_bytes_s=round(d_sent_b / dt_sec, 2),
                    packets_recv_s=round(d_recv_p / dt_sec, 2),
                    packets_sent_s=round(d_sent_p / dt_sec, 2),
                    is_up=is_up,
                    speed_mbps=speed_mbps,
                    provenance=DataProvenance.DERIVED,
                )
            )

        self._last_net_counters = current
        self._last_net_mono_ns = now_ns
        return results
