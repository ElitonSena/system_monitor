"""Composite sensor manager coordinating ATKACPI, Windows Native, and optional LHM."""

from __future__ import annotations

import logging

from engine.asus_atkacpi import AsusAtkAcpiMonitor
from engine.config import AppConfig
from engine.lhm_optional import OptionalLhmProvider
from engine.windows_sensors import WindowsNativeSensorMonitor
from shared.constants import SensorStatus
from shared.models import SensorReading

logger = logging.getLogger("wsm.sensors")


class SensorManager:
    """Fault-isolated coordinator for all Stage 3 non-NVML sensor backends."""

    def __init__(self, config: AppConfig) -> None:
        self.config = config
        self.atkacpi = AsusAtkAcpiMonitor(
            enabled=config.engine.enable_sensors and config.engine.enable_asus_atkacpi,
            ioctl_timeout_seconds=config.engine.atkacpi_timeout_seconds,
        )
        self.windows_native = WindowsNativeSensorMonitor(
            enable_pdh_cpu_clock=config.engine.enable_sensors,
            enable_battery=config.engine.enable_sensors,
            enable_nvme_smart=config.engine.enable_sensors,
        )
        # Strictly disabled by default; CoreCLR is never loaded unless explicitly configured
        self.lhm_optional = OptionalLhmProvider(
            enabled=config.engine.enable_lhm_optional,
            dll_path=config.engine.lhm_dll_path or None,
        )

    def initialize(self) -> None:
        if not self.config.engine.enable_sensors:
            return
        try:
            self.atkacpi.initialize()
        except Exception as exc:
            logger.warning("ATKACPI init isolated error: %s", exc)
        try:
            self.windows_native.initialize()
        except Exception as exc:
            logger.warning("Windows native sensors init isolated error: %s", exc)
        if self.config.engine.enable_lhm_optional:
            try:
                self.lhm_optional.initialize()
            except Exception as exc:
                logger.warning("Optional LHM init isolated error: %s", exc)

    def shutdown(self) -> None:
        for provider in (self.atkacpi, self.windows_native, self.lhm_optional):
            try:
                provider.shutdown()
            except Exception as exc:
                logger.debug("Sensor provider shutdown warning: %s", exc)

    def collect(self) -> list[SensorReading]:
        if not self.config.engine.enable_sensors:
            return []

        readings: list[SensorReading] = []
        for name, provider in (
            ("atkacpi", self.atkacpi),
            ("windows_native", self.windows_native),
            ("lhm_optional", self.lhm_optional),
        ):
            try:
                readings.extend(provider.collect())
            except Exception as exc:
                logger.warning("Sensor provider '%s' failed (isolated): %s", name, exc)
        return readings

    @staticmethod
    def extract_cpu_ec_temperature(
        readings: list[SensorReading],
    ) -> tuple[float | None, SensorStatus]:
        for r in readings:
            if r.source_provider == "asus_atkacpi" and r.sensor_type == "temperature":
                return r.value, r.status
        return None, SensorStatus.UNAVAILABLE
