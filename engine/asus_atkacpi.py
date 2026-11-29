"""Read-only ASUS ATKACPI sensor monitor (\\\\.\\ATKACPI via DSTS IOCTL).

Strictly read-only:
- Opens \\\\.\\ATKACPI with GENERIC_READ only (never GENERIC_WRITE).
- Sends exclusively DSTS (0x53545344) queries; no DEVS or EC-write operation exists.
- Wraps IOCTLs with a bounded timeout so driver delays cannot stall MonitorEngine.
- Explicitly distinguishes 0 RPM (present_bit=1, status=AVAILABLE) from UNAVAILABLE / NOT_SUPPORTED.
- Records raw hex values alongside converted readings in SensorReading.detail.
"""

from __future__ import annotations

import ctypes
import logging
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeoutError
from dataclasses import dataclass
from typing import Protocol

from shared.constants import DataProvenance, SensorStatus
from shared.models import SensorReading

logger = logging.getLogger("wsm.atkacpi")

ATKACPI_DEVICE_PATH = r"\\.\ATKACPI"
ATKACPI_IOCTL_CODE = 0x0022240C
DSTS_MAGIC = 0x53545344  # ASCII 'DSTS' (Device Status — READ ONLY)

GENERIC_READ = 0x80000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
OPEN_EXISTING = 3
ERROR_INVALID_FUNCTION = 1
ERROR_FILE_NOT_FOUND = 2
ERROR_ACCESS_DENIED = 5


@dataclass(frozen=True, slots=True)
class AtkSensorSpec:
    sensor_name: str
    sensor_type: str
    device_id: int
    unit: str
    scale: float = 1.0
    min_valid: float | None = None
    max_valid: float | None = None


DEFAULT_ASUS_SENSORS: tuple[AtkSensorSpec, ...] = (
    AtkSensorSpec(
        sensor_name="CPU Fan RPM (ASUS EC)",
        sensor_type="fan",
        device_id=0x00110013,
        unit="RPM",
        scale=100.0,
        min_valid=0.0,
        max_valid=12000.0,
    ),
    AtkSensorSpec(
        sensor_name="GPU Fan RPM (ASUS EC)",
        sensor_type="fan",
        device_id=0x00110014,
        unit="RPM",
        scale=100.0,
        min_valid=0.0,
        max_valid=12000.0,
    ),
    AtkSensorSpec(
        sensor_name="Mid Fan RPM (ASUS EC)",
        sensor_type="fan",
        device_id=0x00110031,
        unit="RPM",
        scale=100.0,
        min_valid=0.0,
        max_valid=12000.0,
    ),
    AtkSensorSpec(
        sensor_name="CPU Temperature (ASUS EC)",
        sensor_type="temperature",
        device_id=0x00120094,
        unit="C",
        scale=1.0,
        min_valid=0.0,
        max_valid=125.0,
    ),
    AtkSensorSpec(
        sensor_name="Thermal Throttle Policy (ASUS EC)",
        sensor_type="state",
        device_id=0x00120075,
        unit="code",
        scale=1.0,
        min_valid=0.0,
        max_valid=255.0,
    ),
)


@dataclass(slots=True)
class RawDstsResult:
    ok: bool
    raw_value: int | None
    bytes_returned: int
    win32_error: int


class AtkAcpiTransport(Protocol):
    """Low-level transport abstraction for testing and Win32 isolation."""

    def open(self) -> tuple[bool, int]: ...
    def query_dsts(self, device_id: int) -> RawDstsResult: ...
    def close(self) -> None: ...


class Win32AtkAcpiTransport:
    """Win32 GENERIC_READ-only transport for \\\\.\\ATKACPI."""

    def __init__(self, device_path: str = ATKACPI_DEVICE_PATH) -> None:
        self.device_path = device_path
        self._handle: int | None = None
        self._invalid_handle = ctypes.c_void_p(-1).value
        self._k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._configure_signatures()

    def _configure_signatures(self) -> None:
        self._k32.CreateFileW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
        ]
        self._k32.CreateFileW.restype = ctypes.c_void_p

        self._k32.DeviceIoControl.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_void_p,
        ]
        self._k32.DeviceIoControl.restype = ctypes.c_int

        self._k32.CloseHandle.argtypes = [ctypes.c_void_p]
        self._k32.CloseHandle.restype = ctypes.c_int

    def open(self) -> tuple[bool, int]:
        if self._handle is not None:
            return True, 0
        h = self._k32.CreateFileW(
            self.device_path,
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            0,
            None,
        )
        err = ctypes.get_last_error()
        if h is None or h == 0 or h == self._invalid_handle:
            return False, int(err)
        self._handle = int(h)
        return True, 0

    def query_dsts(self, device_id: int) -> RawDstsResult:
        if self._handle is None:
            return RawDstsResult(ok=False, raw_value=None, bytes_returned=0, win32_error=6)

        # Strictly build a 12-byte DSTS (read-only) input packet
        inbuf = struct.pack("<III", DSTS_MAGIC, 4, int(device_id) & 0xFFFFFFFF)
        assert len(inbuf) == 12 and struct.unpack("<I", inbuf[:4])[0] == DSTS_MAGIC

        outbuf = ctypes.create_string_buffer(16)
        returned = ctypes.c_uint32(0)
        res = self._k32.DeviceIoControl(
            ctypes.c_void_p(self._handle),
            ATKACPI_IOCTL_CODE,
            inbuf,
            len(inbuf),
            outbuf,
            len(outbuf),
            ctypes.byref(returned),
            None,
        )
        err = int(ctypes.get_last_error())
        if res and returned.value >= 4:
            raw_val = struct.unpack("<I", outbuf.raw[:4])[0]
            return RawDstsResult(
                ok=True,
                raw_value=raw_val,
                bytes_returned=int(returned.value),
                win32_error=0,
            )
        return RawDstsResult(
            ok=False,
            raw_value=None,
            bytes_returned=int(returned.value),
            win32_error=err,
        )

    def close(self) -> None:
        if self._handle is not None:
            try:
                self._k32.CloseHandle(ctypes.c_void_p(self._handle))
            finally:
                self._handle = None


def decode_dsts_reading(spec: AtkSensorSpec, res: RawDstsResult) -> SensorReading:
    """Convert a raw DSTS response into a transparent SensorReading with raw metadata."""
    dev_hex = f"0x{spec.device_id:08X}"

    if not res.ok or res.raw_value is None:
        if res.win32_error == ERROR_INVALID_FUNCTION:
            status = SensorStatus.NOT_SUPPORTED
            detail = f"device_id={dev_hex} win32_error=1 (ERROR_INVALID_FUNCTION)"
        elif res.win32_error == ERROR_ACCESS_DENIED:
            status = SensorStatus.UNAVAILABLE
            detail = f"device_id={dev_hex} win32_error=5 (ERROR_ACCESS_DENIED)"
        else:
            status = SensorStatus.READ_ERROR
            detail = f"device_id={dev_hex} win32_error={res.win32_error}"
        return SensorReading(
            hardware_name="ASUS EC (ATKACPI)",
            hardware_type="embedded_controller",
            sensor_name=spec.sensor_name,
            sensor_type=spec.sensor_type,
            value=None,
            unit=spec.unit,
            status=status,
            source_provider="asus_atkacpi",
            provenance=DataProvenance.MEASURED,
            detail=detail,
        )

    raw = res.raw_value
    present = bool(raw & 0x00010000)
    low16 = raw & 0x0000FFFF
    raw_meta = f"device_id={dev_hex} raw=0x{raw:08X} present={int(present)} low16={low16}"

    if not present:
        return SensorReading(
            hardware_name="ASUS EC (ATKACPI)",
            hardware_type="embedded_controller",
            sensor_name=spec.sensor_name,
            sensor_type=spec.sensor_type,
            value=None,
            unit=spec.unit,
            status=SensorStatus.UNAVAILABLE,
            source_provider="asus_atkacpi",
            provenance=DataProvenance.MEASURED,
            detail=f"{raw_meta} state=not_present",
        )

    converted = round(float(low16) * spec.scale, 2)
    if (spec.min_valid is not None and converted < spec.min_valid) or (
        spec.max_valid is not None and converted > spec.max_valid
    ):
        return SensorReading(
            hardware_name="ASUS EC (ATKACPI)",
            hardware_type="embedded_controller",
            sensor_name=spec.sensor_name,
            sensor_type=spec.sensor_type,
            value=None,
            unit=spec.unit,
            status=SensorStatus.READ_ERROR,
            source_provider="asus_atkacpi",
            provenance=DataProvenance.MEASURED,
            detail=f"{raw_meta} state=out_of_range converted={converted}",
        )

    extra = ""
    if spec.sensor_type == "fan" and converted == 0.0:
        extra = " state=fan_stopped_0rpm"

    return SensorReading(
        hardware_name="ASUS EC (ATKACPI)",
        hardware_type="embedded_controller",
        sensor_name=spec.sensor_name,
        sensor_type=spec.sensor_type,
        value=converted,
        unit=spec.unit,
        status=SensorStatus.AVAILABLE,
        source_provider="asus_atkacpi",
        provenance=DataProvenance.MEASURED,
        detail=f"{raw_meta}{extra}",
    )


class AsusAtkAcpiMonitor:
    """Fault-isolated, timeout-bounded read-only ASUS ATKACPI sensor collector."""

    def __init__(
        self,
        enabled: bool = True,
        sensors: tuple[AtkSensorSpec, ...] = DEFAULT_ASUS_SENSORS,
        ioctl_timeout_seconds: float = 1.5,
        retry_interval_seconds: float = 30.0,
        transport: AtkAcpiTransport | None = None,
    ) -> None:
        self.enabled = enabled
        self.sensors = sensors
        self.ioctl_timeout_seconds = max(0.2, float(ioctl_timeout_seconds))
        self.retry_interval_seconds = max(5.0, float(retry_interval_seconds))
        self._transport: AtkAcpiTransport = transport or Win32AtkAcpiTransport()

        self._lock = threading.RLock()
        self._opened = False
        self._last_open_attempt = 0.0
        self._last_open_error: int | None = None
        self._unsupported_ids: dict[int, SensorReading] = {}
        self._consecutive_failures = 0
        self._executor: ThreadPoolExecutor | None = None
        self._pending_future = None

    @property
    def is_available(self) -> bool:
        return self._opened

    def initialize(self) -> bool:
        if not self.enabled:
            return False
        with self._lock:
            if self._executor is None:
                self._executor = ThreadPoolExecutor(
                    max_workers=1, thread_name_prefix="wsm-atkacpi"
                )
            self._last_open_attempt = time.monotonic()
            ok, err = self._transport.open()
            self._opened = ok
            self._last_open_error = None if ok else err
            if ok:
                self._consecutive_failures = 0
                logger.info("ASUS ATKACPI opened read-only (%s)", ATKACPI_DEVICE_PATH)
            else:
                logger.warning(
                    "ASUS ATKACPI unavailable (%s, win32_error=%d)",
                    ATKACPI_DEVICE_PATH,
                    err,
                )
            return ok

    def shutdown(self) -> None:
        with self._lock:
            self._opened = False
            try:
                self._transport.close()
            except Exception as exc:
                logger.debug("ATKACPI close warning: %s", exc)
            if self._executor is not None:
                self._executor.shutdown(wait=False, cancel_futures=True)
                self._executor = None
            self._pending_future = None

    def _query_all_sync(self) -> list[SensorReading]:
        readings: list[SensorReading] = []
        for spec in self.sensors:
            cached = self._unsupported_ids.get(spec.device_id)
            if cached is not None:
                readings.append(cached)
                continue
            raw_res = self._transport.query_dsts(spec.device_id)
            reading = decode_dsts_reading(spec, raw_res)
            if reading.status == SensorStatus.NOT_SUPPORTED:
                self._unsupported_ids[spec.device_id] = reading
            readings.append(reading)
        return readings

    def _make_unavailable_readings(self, status: SensorStatus, detail: str) -> list[SensorReading]:
        return [
            SensorReading(
                hardware_name="ASUS EC (ATKACPI)",
                hardware_type="embedded_controller",
                sensor_name=spec.sensor_name,
                sensor_type=spec.sensor_type,
                value=None,
                unit=spec.unit,
                status=status,
                source_provider="asus_atkacpi",
                provenance=DataProvenance.MEASURED,
                detail=detail,
            )
            for spec in self.sensors
        ]

    def collect(self) -> list[SensorReading]:
        """Query all configured ATKACPI sensors with timeout and fault isolation."""
        if not self.enabled:
            return []

        with self._lock:
            if not self._opened:
                if (time.monotonic() - self._last_open_attempt) >= self.retry_interval_seconds:
                    self.initialize()
                if not self._opened:
                    err = self._last_open_error
                    status = (
                        SensorStatus.NOT_SUPPORTED
                        if err == ERROR_FILE_NOT_FOUND
                        else SensorStatus.UNAVAILABLE
                    )
                    return self._make_unavailable_readings(
                        status,
                        f"ATKACPI unavailable (win32_error={err})",
                    )

            # Avoid piling up requests if a previous IOCTL timed out and is still stuck
            if self._pending_future is not None and not self._pending_future.done():
                return self._make_unavailable_readings(
                    SensorStatus.READ_ERROR,
                    "Previous ATKACPI IOCTL still pending",
                )

            assert self._executor is not None
            future = self._executor.submit(self._query_all_sync)
            self._pending_future = future

        try:
            readings = future.result(timeout=self.ioctl_timeout_seconds)
            with self._lock:
                self._pending_future = None
                self._consecutive_failures = 0
            return readings
        except FuturesTimeoutError:
            logger.warning(
                "ASUS ATKACPI IOCTL exceeded %.2fs timeout; isolating failure",
                self.ioctl_timeout_seconds,
            )
            with self._lock:
                self._consecutive_failures += 1
            return self._make_unavailable_readings(
                SensorStatus.READ_ERROR,
                f"ATKACPI IOCTL timeout (>{self.ioctl_timeout_seconds:.1f}s)",
            )
        except Exception as exc:
            logger.warning("ASUS ATKACPI read error: %s", exc)
            with self._lock:
                self._pending_future = None
                self._consecutive_failures += 1
                if self._consecutive_failures >= 3:
                    self._transport.close()
                    self._opened = False
                    self._last_open_attempt = time.monotonic()
            return self._make_unavailable_readings(
                SensorStatus.READ_ERROR,
                f"ATKACPI exception: {type(exc).__name__}: {exc}",
            )
