"""Optional LibreHardwareMonitorLib provider — DISABLED by default.

Guarantees:
- Never imports pythonnet or loads CoreCLR unless explicitly enabled by config.
- Never installs PawnIO, WinRing0, or any kernel driver.
- Filters out known false-zero MSR power readings when running without a kernel driver.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from shared.constants import DataProvenance, SensorStatus
from shared.models import SensorReading

logger = logging.getLogger("wsm.lhm_optional")


class OptionalLhmProvider:
    """Plug-in LibreHardwareMonitor provider (off by default to keep Engine lightweight)."""

    def __init__(self, enabled: bool = False, dll_path: str | Path | None = None) -> None:
        self.enabled = enabled
        self.dll_path = Path(dll_path) if dll_path else None
        self._computer: Any = None
        self._initialized = False

    @property
    def is_loaded(self) -> bool:
        return self._initialized and self._computer is not None

    def initialize(self) -> bool:
        if not self.enabled:
            return False
        if self.dll_path is None or not self.dll_path.exists():
            logger.warning("Optional LHM enabled, but DLL path does not exist: %s", self.dll_path)
            return False

        try:
            # Lazy import only when explicitly opted-in; never loaded by default!
            from pythonnet import load  # type: ignore[import-untyped]

            load("coreclr")
            import clr  # type: ignore[import-untyped]

            clr.AddReference(str(self.dll_path.resolve()))
            from LibreHardwareMonitor import Hardware  # type: ignore[import-not-found]

            comp = Hardware.Computer()
            comp.IsCpuEnabled = False  # Avoid false-zero MSR power without driver
            comp.IsGpuEnabled = True
            comp.IsMemoryEnabled = False
            comp.IsMotherboardEnabled = False
            comp.IsControllerEnabled = False
            comp.IsNetworkEnabled = False
            comp.IsStorageEnabled = False
            comp.IsBatteryEnabled = True
            comp.IsPsuEnabled = False
            comp.Open()
            self._computer = comp
            self._initialized = True
            logger.info("Optional LibreHardwareMonitorLib initialized from %s", self.dll_path)
            return True
        except Exception as exc:
            logger.warning("Optional LibreHardwareMonitorLib failed to load: %s", exc)
            self._computer = None
            self._initialized = False
            return False

    def shutdown(self) -> None:
        if self._computer is not None:
            try:
                self._computer.Close()
            except Exception as exc:
                logger.debug("Optional LHM close warning: %s", exc)
        self._computer = None
        self._initialized = False

    def collect(self) -> list[SensorReading]:
        if not self.enabled or not self._initialized or self._computer is None:
            return []

        readings: list[SensorReading] = []
        unit_map = {
            "Temperature": "C",
            "Voltage": "V",
            "Clock": "MHz",
            "Power": "W",
            "Load": "%",
            "Fan": "RPM",
            "Level": "%",
            "Energy": "mWh",
        }

        try:
            for hw in self._computer.Hardware:
                hw.Update()
                hw_name = str(hw.Name)
                hw_type = str(hw.HardwareType).lower()
                for s in hw.Sensors:
                    stype = str(s.SensorType)
                    if stype not in ("Temperature", "Voltage", "Clock", "Level"):
                        continue
                    val = s.Value
                    readings.append(
                        SensorReading(
                            hardware_name=hw_name,
                            hardware_type=hw_type,
                            sensor_name=f"{s.Name} (LHM)",
                            sensor_type=stype.lower(),
                            value=round(float(val), 3) if val is not None else None,
                            unit=unit_map.get(stype, ""),
                            status=(
                                SensorStatus.AVAILABLE
                                if val is not None
                                else SensorStatus.UNAVAILABLE
                            ),
                            source_provider="lhm_optional",
                            provenance=DataProvenance.MEASURED,
                            detail=f"id={s.Identifier}",
                        )
                    )
        except Exception as exc:
            logger.warning("Optional LHM collect error: %s", exc)

        return readings
