"""NVIDIA GPU telemetry collector via official NVML (nvidia-ml-py / nvml.dll).

Relies on the system NVIDIA driver's nvml.dll (no proprietary DLL redistribution).
Explicitly reports SensorStatus for every metric and never fabricates values.
"""

from __future__ import annotations

import json
import logging
import time
from typing import Any

from shared.constants import DataProvenance, SensorStatus
from shared.models import GpuSample, SensorReading

logger = logging.getLogger("wsm.gpu")

try:
    import pynvml  # type: ignore[import-untyped]
except Exception:  # pragma: no cover - fallback when package absent
    pynvml = None


def _decode(val: Any) -> str:
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return str(val)


class GpuMonitor:
    """Collects NVIDIA GPU metrics and per-PID VRAM usage via NVML."""

    def __init__(self, enabled: bool = True, retry_interval_seconds: float = 30.0) -> None:
        self.enabled = enabled
        self.retry_interval_seconds = retry_interval_seconds
        self._initialized = False
        self._last_init_attempt = 0.0
        self._driver_version = ""
        self._device_count = 0
        self._last_error: str | None = None

    @property
    def is_available(self) -> bool:
        return self._initialized and self._device_count > 0

    def initialize(self) -> bool:
        if not self.enabled:
            return False
        if pynvml is None:
            self._last_error = "pynvml module not installed"
            return False

        self._last_init_attempt = time.monotonic()
        try:
            pynvml.nvmlInit()
            self._device_count = int(pynvml.nvmlDeviceGetCount())
            try:
                self._driver_version = _decode(pynvml.nvmlSystemGetDriverVersion())
            except Exception:
                self._driver_version = "unknown"
            self._initialized = True
            self._last_error = None
            logger.info(
                "NVML initialized: %d GPU(s), driver %s",
                self._device_count,
                self._driver_version,
            )
            return True
        except Exception as exc:
            self._initialized = False
            self._device_count = 0
            self._last_error = repr(exc)
            logger.warning("NVML initialization failed: %s", exc)
            return False

    def shutdown(self) -> None:
        if self._initialized and pynvml is not None:
            try:
                pynvml.nvmlShutdown()
            except Exception as exc:
                logger.debug("NVML shutdown warning: %s", exc)
        self._initialized = False
        self._device_count = 0

    def _safe_nvml_call(self, fn: Any, *args: Any) -> tuple[Any, SensorStatus, str]:
        try:
            return fn(*args), SensorStatus.AVAILABLE, ""
        except Exception as exc:
            err_name = type(exc).__name__
            if pynvml is not None and isinstance(exc, pynvml.NVMLError_NotSupported):
                return None, SensorStatus.NOT_SUPPORTED, "NVML_ERROR_NOT_SUPPORTED"
            return None, SensorStatus.READ_ERROR, f"{err_name}: {exc}"

    def collect(self) -> tuple[list[GpuSample], list[SensorReading], dict[int, int]]:
        """Collect all NVIDIA GPU samples, explicit sensor states, and PID->VRAM map."""
        if not self.enabled:
            return [], [], {}

        if not self._initialized:
            if (time.monotonic() - self._last_init_attempt) >= self.retry_interval_seconds:
                self.initialize()
            if not self._initialized:
                return [], [], {}

        assert pynvml is not None
        samples: list[GpuSample] = []
        sensors: list[SensorReading] = []
        pid_vram_map: dict[int, int] = {}

        for idx in range(self._device_count):
            try:
                handle = pynvml.nvmlDeviceGetHandleByIndex(idx)
                name = _decode(pynvml.nvmlDeviceGetName(handle))
            except Exception as exc:
                logger.warning("NVML handle error for GPU %d: %s", idx, exc)
                samples.append(
                    GpuSample(
                        gpu_index=idx,
                        name=f"NVIDIA GPU {idx}",
                        driver_version=self._driver_version,
                        status=SensorStatus.READ_ERROR,
                        provenance=DataProvenance.MEASURED,
                    )
                )
                continue

            util_obj, util_st, _ = self._safe_nvml_call(pynvml.nvmlDeviceGetUtilizationRates, handle)
            util_gpu = float(util_obj.gpu) if util_st == SensorStatus.AVAILABLE else None
            util_mem = float(util_obj.memory) if util_st == SensorStatus.AVAILABLE else None

            mem_obj, mem_st, _ = self._safe_nvml_call(pynvml.nvmlDeviceGetMemoryInfo, handle)
            vram_total = int(mem_obj.total) if mem_st == SensorStatus.AVAILABLE else None
            vram_used = int(mem_obj.used) if mem_st == SensorStatus.AVAILABLE else None

            temp_val, temp_st, temp_detail = self._safe_nvml_call(
                pynvml.nvmlDeviceGetTemperature, handle, pynvml.NVML_TEMPERATURE_GPU
            )
            temp_c = float(temp_val) if temp_st == SensorStatus.AVAILABLE else None

            pwr_mw, pwr_st, pwr_detail = self._safe_nvml_call(pynvml.nvmlDeviceGetPowerUsage, handle)
            power_w = round(float(pwr_mw) / 1000.0, 3) if pwr_st == SensorStatus.AVAILABLE else None

            plim_mw, plim_st, plim_detail = self._safe_nvml_call(
                pynvml.nvmlDeviceGetEnforcedPowerLimit, handle
            )
            power_limit_w = (
                round(float(plim_mw) / 1000.0, 3) if plim_st == SensorStatus.AVAILABLE else None
            )

            clk_gr, clk_gr_st, clk_gr_detail = self._safe_nvml_call(
                pynvml.nvmlDeviceGetClockInfo, handle, pynvml.NVML_CLOCK_GRAPHICS
            )
            clock_graphics_mhz = float(clk_gr) if clk_gr_st == SensorStatus.AVAILABLE else None

            clk_mem, clk_mem_st, clk_mem_detail = self._safe_nvml_call(
                pynvml.nvmlDeviceGetClockInfo, handle, pynvml.NVML_CLOCK_MEM
            )
            clock_memory_mhz = float(clk_mem) if clk_mem_st == SensorStatus.AVAILABLE else None

            fan_val, fan_st, fan_detail = self._safe_nvml_call(pynvml.nvmlDeviceGetFanSpeed, handle)
            fan_percent = float(fan_val) if fan_st == SensorStatus.AVAILABLE else None

            # Running GPU processes (graphics + compute)
            gpu_procs: dict[int, int] = {}
            for fn_name in (
                "nvmlDeviceGetGraphicsRunningProcesses",
                "nvmlDeviceGetComputeRunningProcesses",
            ):
                fn = getattr(pynvml, fn_name, None)
                if fn is None:
                    continue
                plist, pst, _ = self._safe_nvml_call(fn, handle)
                if pst == SensorStatus.AVAILABLE and plist:
                    for proc_info in plist:
                        pid = int(proc_info.pid)
                        used_mem = getattr(proc_info, "usedGpuMemory", None)
                        # NVML uses None or sentinel >= 2^62 when per-process VRAM is N/A
                        vram_b = (
                            int(used_mem)
                            if isinstance(used_mem, int) and 0 <= used_mem < (1 << 60)
                            else 0
                        )
                        gpu_procs[pid] = max(gpu_procs.get(pid, 0), vram_b)
                        pid_vram_map[pid] = max(pid_vram_map.get(pid, 0), vram_b)

            active_procs_list = [
                {"pid": pid, "vram_bytes": vram_b} for pid, vram_b in sorted(gpu_procs.items())
            ]

            samples.append(
                GpuSample(
                    gpu_index=idx,
                    name=name,
                    driver_version=self._driver_version,
                    status=SensorStatus.AVAILABLE,
                    util_gpu_percent=util_gpu,
                    util_mem_percent=util_mem,
                    vram_total_bytes=vram_total,
                    vram_used_bytes=vram_used,
                    temp_c=temp_c,
                    power_w=power_w,
                    power_limit_w=power_limit_w,
                    clock_graphics_mhz=clock_graphics_mhz,
                    clock_memory_mhz=clock_memory_mhz,
                    fan_percent=fan_percent,
                    fan_status=fan_st,
                    active_processes_json=json.dumps(active_procs_list, separators=(",", ":")),
                    provenance=DataProvenance.MEASURED,
                )
            )

            sensors.extend(
                [
                    SensorReading(
                        hardware_name=name,
                        hardware_type="gpu_nvidia",
                        sensor_name="GPU Core Temperature",
                        sensor_type="temperature",
                        value=temp_c,
                        unit="C",
                        status=temp_st,
                        source_provider="nvml",
                        provenance=DataProvenance.MEASURED,
                        detail=temp_detail,
                    ),
                    SensorReading(
                        hardware_name=name,
                        hardware_type="gpu_nvidia",
                        sensor_name="GPU Package Power",
                        sensor_type="power",
                        value=power_w,
                        unit="W",
                        status=pwr_st,
                        source_provider="nvml",
                        provenance=DataProvenance.MEASURED,
                        detail=pwr_detail,
                    ),
                    SensorReading(
                        hardware_name=name,
                        hardware_type="gpu_nvidia",
                        sensor_name="GPU Power Limit",
                        sensor_type="power",
                        value=power_limit_w,
                        unit="W",
                        status=plim_st,
                        source_provider="nvml",
                        provenance=DataProvenance.MEASURED,
                        detail=plim_detail,
                    ),
                    SensorReading(
                        hardware_name=name,
                        hardware_type="gpu_nvidia",
                        sensor_name="GPU Graphics Clock",
                        sensor_type="clock",
                        value=clock_graphics_mhz,
                        unit="MHz",
                        status=clk_gr_st,
                        source_provider="nvml",
                        provenance=DataProvenance.MEASURED,
                        detail=clk_gr_detail,
                    ),
                    SensorReading(
                        hardware_name=name,
                        hardware_type="gpu_nvidia",
                        sensor_name="GPU Memory Clock",
                        sensor_type="clock",
                        value=clock_memory_mhz,
                        unit="MHz",
                        status=clk_mem_st,
                        source_provider="nvml",
                        provenance=DataProvenance.MEASURED,
                        detail=clk_mem_detail,
                    ),
                    SensorReading(
                        hardware_name=name,
                        hardware_type="gpu_nvidia",
                        sensor_name="GPU Fan Speed (NVML)",
                        sensor_type="fan",
                        value=fan_percent,
                        unit="%",
                        status=fan_st,
                        source_provider="nvml",
                        provenance=DataProvenance.MEASURED,
                        detail=fan_detail,
                    ),
                ]
            )

        return samples, sensors, pid_vram_map
