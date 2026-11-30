"""Windows native sensors without additional kernel drivers.

Provides:
- Derived CPU effective clock via persistent PDH query (explicitly tagged DataProvenance.DERIVED).
- Battery & AC status via Win32 GetSystemPowerStatus (zero WMI overhead).
- NVMe SMART temperature via IOCTL_STORAGE_QUERY_PROPERTY (only marked AVAILABLE when
  actually readable, e.g. under LocalSystem/Administrator; otherwise UNAVAILABLE).
"""

from __future__ import annotations

import ctypes
import logging
import struct
import time
from dataclasses import dataclass

from shared.constants import DataProvenance, SensorStatus
from shared.models import SensorReading

logger = logging.getLogger("wsm.win_sensors")

# PDH constants
PDH_FMT_DOUBLE = 0x00000200
PDH_CSTATUS_VALID_DATA = 0x00000000
PDH_CSTATUS_NEW_DATA = 0x00000001

# Storage IOCTL constants from Windows SDK winioctl.h (strictly read-only)
# Note: 49/50 are StorageAdapter/DeviceProtocolSpecificProperty and MUST NOT be parsed as temperature.
IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400
STORAGE_DEVICE_PROPERTY = 0
STORAGE_ADAPTER_TEMPERATURE_PROPERTY = 51
STORAGE_DEVICE_TEMPERATURE_PROPERTY = 52
PROPERTY_STANDARD_QUERY = 0
TEMP_DESCRIPTOR_HEADER_SIZE = 24
TEMP_INFO_ENTRY_SIZE = 16
METADATA_ACCESS_ONLY = 0
GENERIC_READ = 0x80000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
OPEN_EXISTING = 3
ERROR_INVALID_FUNCTION = 1
ERROR_FILE_NOT_FOUND = 2
ERROR_ACCESS_DENIED = 5
ERROR_NOT_SUPPORTED = 50
ERROR_INVALID_PARAMETER = 87

STORAGE_BUS_TYPES: dict[int, str] = {
    0: "Unknown",
    1: "SCSI",
    2: "ATAPI",
    3: "ATA",
    4: "1394",
    5: "SSA",
    6: "Fibre",
    7: "USB",
    8: "RAID",
    9: "iSCSI",
    10: "SAS",
    11: "SATA",
    12: "SD",
    13: "MMC",
    14: "Virtual",
    15: "FileBackedVirtual",
    16: "Spaces",
    17: "NVMe",
    18: "SCM",
    19: "UFS",
}


@dataclass(slots=True)
class StorageDeviceInfo:
    vendor: str = ""
    model: str = ""
    revision: str = ""
    bus_type_code: int = 0
    bus_type: str = "Unknown"
    win32_error: int = 0

    @property
    def display_model(self) -> str:
        parts = [p for p in (self.vendor, self.model) if p]
        if len(parts) == 2 and parts[1].lower().startswith(parts[0].lower()):
            return parts[1]
        return " ".join(parts)


@dataclass(slots=True)
class StorageTemperatureSensor:
    index: int
    temperature_c: int
    over_threshold_c: int
    under_threshold_c: int


@dataclass(slots=True)
class StorageTemperatureQueryResult:
    property_id: int
    property_name: str
    scope: str  # "device" or "adapter"
    access_mode: str
    win32_error: int
    status: SensorStatus
    temperature_c: float | None
    sensor_index: int | None
    info_count: int
    sensors: list[StorageTemperatureSensor]
    detail: str


@dataclass(slots=True)
class StorageProbeResult:
    device: str
    device_info: StorageDeviceInfo
    device_temp_query: StorageTemperatureQueryResult
    adapter_temp_query: StorageTemperatureQueryResult | None
    reading: SensorReading


def classify_storage_win32_error(
    err: int,
    *,
    bus_type: str | None = None,
    property_id: int | None = None,
    device_descriptor_ok: bool = False,
) -> SensorStatus:
    """Map Win32 storage IOCTL error codes to explicit SensorStatus values.

    ERROR_INVALID_PARAMETER (87) defaults to READ_ERROR and is mapped to
    NOT_SUPPORTED strictly when the device descriptor query already succeeded
    on a USB bus and the rejected query is a storage temperature property
    (PropertyId 51/52), which USB Mass Storage (USBSTOR) bridges commonly reject.
    """
    if err == ERROR_ACCESS_DENIED:
        return SensorStatus.UNAVAILABLE
    if err in (ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED):
        return SensorStatus.NOT_SUPPORTED
    if (
        err == ERROR_INVALID_PARAMETER
        and device_descriptor_ok
        and bus_type == "USB"
        and property_id
        in (STORAGE_DEVICE_TEMPERATURE_PROPERTY, STORAGE_ADAPTER_TEMPERATURE_PROPERTY)
    ):
        return SensorStatus.NOT_SUPPORTED
    return SensorStatus.READ_ERROR


def _extract_cstr(buf: bytes, offset: int, limit: int) -> str:
    if offset <= 0 or offset >= limit:
        return ""
    end = buf.find(b"\x00", offset, limit)
    if end == -1:
        end = limit
    return buf[offset:end].decode("ascii", errors="replace").strip()


def parse_storage_device_descriptor(buf: bytes, valid_len: int) -> StorageDeviceInfo:
    """Parse Win32 STORAGE_DEVICE_DESCRIPTOR returned by StorageDeviceProperty (0)."""
    if valid_len < 36 or len(buf) < 36:
        return StorageDeviceInfo(win32_error=-1)

    vendor_off = struct.unpack_from("<I", buf, 12)[0]
    product_off = struct.unpack_from("<I", buf, 16)[0]
    rev_off = struct.unpack_from("<I", buf, 20)[0]
    bus_code = struct.unpack_from("<I", buf, 28)[0]

    limit = min(valid_len, len(buf))
    return StorageDeviceInfo(
        vendor=_extract_cstr(buf, vendor_off, limit),
        model=_extract_cstr(buf, product_off, limit),
        revision=_extract_cstr(buf, rev_off, limit),
        bus_type_code=int(bus_code),
        bus_type=STORAGE_BUS_TYPES.get(int(bus_code), f"BusType({bus_code})"),
        win32_error=0,
    )


def parse_storage_temperature_descriptor(
    buf: bytes, valid_len: int
) -> tuple[float | None, int | None, int, list[StorageTemperatureSensor], SensorStatus, str]:
    """Parse Win32 STORAGE_TEMPERATURE_DATA_DESCRIPTOR + STORAGE_TEMPERATURE_INFO[] (winioctl.h).

    Header layout (24 bytes):
      0..3:   DWORD Version
      4..7:   DWORD Size
      8..9:   SHORT CriticalTemperature
      10..11: SHORT WarningTemperature
      12..13: WORD  InfoCount
      14..15: BYTE  Reserved0[2]
      16..23: DWORD Reserved1[2]

    Entry layout (16 bytes each starting at offset 24):
      +0..1:  WORD    Index
      +2..3:  SHORT   Temperature (signed Celsius)
      +4..5:  SHORT   OverThreshold
      +6..7:  SHORT   UnderThreshold
      +8..15: flags + reserved
    """
    limit = min(valid_len, len(buf))
    if limit < TEMP_DESCRIPTOR_HEADER_SIZE:
        return (
            None,
            None,
            0,
            [],
            SensorStatus.READ_ERROR,
            f"short_header bytes={limit}",
        )

    version, desc_size, critical_c, warning_c, info_count = struct.unpack_from("<IIhhH", buf, 0)
    if info_count < 1:
        return (
            None,
            None,
            0,
            [],
            SensorStatus.NOT_SUPPORTED,
            f"no_temperature_sensors version={version} size={desc_size} info_count=0",
        )

    max_entries = (limit - TEMP_DESCRIPTOR_HEADER_SIZE) // TEMP_INFO_ENTRY_SIZE
    if max_entries < 1:
        return (
            None,
            None,
            int(info_count),
            [],
            SensorStatus.READ_ERROR,
            f"truncated_entries bytes={limit} info_count={info_count}",
        )

    count_to_read = min(int(info_count), max_entries)
    sensors: list[StorageTemperatureSensor] = []
    for i in range(count_to_read):
        off = TEMP_DESCRIPTOR_HEADER_SIZE + (i * TEMP_INFO_ENTRY_SIZE)
        s_idx, temp_c, over_th, under_th = struct.unpack_from("<Hhhh", buf, off)
        sensors.append(
            StorageTemperatureSensor(
                index=int(s_idx),
                temperature_c=int(temp_c),
                over_threshold_c=int(over_th),
                under_threshold_c=int(under_th),
            )
        )

    valid_sensors = [s for s in sensors if 0 <= s.temperature_c <= 115]
    if not valid_sensors:
        first = sensors[0]
        return (
            None,
            first.index,
            int(info_count),
            sensors,
            SensorStatus.READ_ERROR,
            f"out_of_range info_count={info_count} idx={first.index} raw_c={first.temperature_c}",
        )

    # Prefer Index 0 (composite sensor per Microsoft winioctl.h) if present & valid
    primary = next((s for s in valid_sensors if s.index == 0), valid_sensors[0])
    return (
        float(primary.temperature_c),
        primary.index,
        int(info_count),
        sensors,
        SensorStatus.AVAILABLE,
        (
            f"info_count={info_count} parsed={len(sensors)} sensor_index={primary.index} "
            f"raw_c={primary.temperature_c} warn_c={warning_c} crit_c={critical_c}"
        ),
    )


class _PdhFmtCounterValue(ctypes.Structure):
    _fields_ = [
        ("CStatus", ctypes.c_uint32),
        ("doubleValue", ctypes.c_double),
    ]


class _SystemPowerStatus(ctypes.Structure):
    _fields_ = [
        ("ACLineStatus", ctypes.c_ubyte),
        ("BatteryFlag", ctypes.c_ubyte),
        ("BatteryLifePercent", ctypes.c_ubyte),
        ("SystemStatusFlag", ctypes.c_ubyte),
        ("BatteryLifeTime", ctypes.c_uint32),
        ("BatteryFullLifeTime", ctypes.c_uint32),
    ]


class WindowsNativeSensorMonitor:
    """Lightweight Win32/PDH sensor collector (zero third-party drivers, zero WMI spawning)."""

    def __init__(
        self,
        enable_pdh_cpu_clock: bool = True,
        enable_battery: bool = True,
        enable_nvme_smart: bool = True,
        nvme_poll_interval_seconds: float = 30.0,
        max_physical_drives: int = 4,
    ) -> None:
        self.enable_pdh_cpu_clock = enable_pdh_cpu_clock
        self.enable_battery = enable_battery
        self.enable_nvme_smart = enable_nvme_smart
        self.nvme_poll_interval_seconds = max(5.0, float(nvme_poll_interval_seconds))
        self.max_physical_drives = max(1, int(max_physical_drives))

        self._pdh: ctypes.WinDLL | None = None
        self._pdh_query = ctypes.c_void_p()
        self._pdh_perf_counter = ctypes.c_void_p()
        self._pdh_freq_counter = ctypes.c_void_p()
        self._pdh_ready = False
        self._pdh_primed = False
        self._pdh_error: str | None = None

        self._k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._configure_kernel32()

        self._last_nvme_mono = 0.0
        self._cached_nvme_readings: list[SensorReading] = []

    def _configure_kernel32(self) -> None:
        self._k32.GetSystemPowerStatus.argtypes = [ctypes.POINTER(_SystemPowerStatus)]
        self._k32.GetSystemPowerStatus.restype = ctypes.c_int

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

    def initialize(self) -> None:
        if self.enable_pdh_cpu_clock:
            self._init_pdh()

    def _init_pdh(self) -> None:
        try:
            pdh = ctypes.WinDLL("pdh")
            pdh.PdhOpenQueryW.argtypes = [
                ctypes.c_wchar_p,
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_void_p),
            ]
            pdh.PdhOpenQueryW.restype = ctypes.c_uint32
            pdh.PdhAddEnglishCounterW.argtypes = [
                ctypes.c_void_p,
                ctypes.c_wchar_p,
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_void_p),
            ]
            pdh.PdhAddEnglishCounterW.restype = ctypes.c_uint32
            pdh.PdhCollectQueryData.argtypes = [ctypes.c_void_p]
            pdh.PdhCollectQueryData.restype = ctypes.c_uint32
            pdh.PdhGetFormattedCounterValue.argtypes = [
                ctypes.c_void_p,
                ctypes.c_uint32,
                ctypes.POINTER(ctypes.c_uint32),
                ctypes.POINTER(_PdhFmtCounterValue),
            ]
            pdh.PdhGetFormattedCounterValue.restype = ctypes.c_uint32
            pdh.PdhCloseQuery.argtypes = [ctypes.c_void_p]
            pdh.PdhCloseQuery.restype = ctypes.c_uint32

            rc = pdh.PdhOpenQueryW(None, None, ctypes.byref(self._pdh_query))
            if rc != 0:
                self._pdh_error = f"PdhOpenQueryW rc=0x{rc:08X}"
                return

            rc1 = pdh.PdhAddEnglishCounterW(
                self._pdh_query,
                r"\Processor Information(_Total)\% Processor Performance",
                None,
                ctypes.byref(self._pdh_perf_counter),
            )
            rc2 = pdh.PdhAddEnglishCounterW(
                self._pdh_query,
                r"\Processor Information(_Total)\Processor Frequency",
                None,
                ctypes.byref(self._pdh_freq_counter),
            )
            if rc1 != 0 or rc2 != 0:
                pdh.PdhCloseQuery(self._pdh_query)
                self._pdh_query = ctypes.c_void_p()
                self._pdh_error = f"PdhAddEnglishCounterW rc1=0x{rc1:08X} rc2=0x{rc2:08X}"
                logger.warning("PDH CPU frequency counters unavailable: %s", self._pdh_error)
                return

            # First sample primes delta counters
            pdh.PdhCollectQueryData(self._pdh_query)
            self._pdh = pdh
            self._pdh_ready = True
            self._pdh_primed = True
            self._pdh_error = None
            logger.info("PDH CPU performance/frequency query initialized")
        except Exception as exc:
            self._pdh_error = f"{type(exc).__name__}: {exc}"
            self._pdh_ready = False
            logger.warning("PDH initialization error: %s", exc)

    def shutdown(self) -> None:
        if self._pdh is not None and self._pdh_query.value:
            try:
                self._pdh.PdhCloseQuery(self._pdh_query)
            except Exception as exc:
                logger.debug("PdhCloseQuery warning: %s", exc)
        self._pdh_query = ctypes.c_void_p()
        self._pdh_ready = False

    def _collect_pdh_cpu_clock(self) -> list[SensorReading]:
        if not self.enable_pdh_cpu_clock:
            return []

        if not self._pdh_ready or self._pdh is None:
            return [
                SensorReading(
                    hardware_name="CPU",
                    hardware_type="cpu",
                    sensor_name="CPU Effective Frequency (Derived)",
                    sensor_type="clock",
                    value=None,
                    unit="MHz",
                    status=SensorStatus.UNAVAILABLE,
                    source_provider="windows_pdh",
                    provenance=DataProvenance.DERIVED,
                    detail=self._pdh_error or "PDH counters unavailable",
                )
            ]

        rc = self._pdh.PdhCollectQueryData(self._pdh_query)
        if rc != 0:
            return [
                SensorReading(
                    hardware_name="CPU",
                    hardware_type="cpu",
                    sensor_name="CPU Effective Frequency (Derived)",
                    sensor_type="clock",
                    value=None,
                    unit="MHz",
                    status=SensorStatus.READ_ERROR,
                    source_provider="windows_pdh",
                    provenance=DataProvenance.DERIVED,
                    detail=f"PdhCollectQueryData rc=0x{rc:08X}",
                )
            ]

        perf_val = _PdhFmtCounterValue()
        freq_val = _PdhFmtCounterValue()
        rc_p = self._pdh.PdhGetFormattedCounterValue(
            self._pdh_perf_counter, PDH_FMT_DOUBLE, None, ctypes.byref(perf_val)
        )
        rc_f = self._pdh.PdhGetFormattedCounterValue(
            self._pdh_freq_counter, PDH_FMT_DOUBLE, None, ctypes.byref(freq_val)
        )

        valid_states = (PDH_CSTATUS_VALID_DATA, PDH_CSTATUS_NEW_DATA)
        if (
            rc_p != 0
            or rc_f != 0
            or perf_val.CStatus not in valid_states
            or freq_val.CStatus not in valid_states
            or freq_val.doubleValue <= 0.0
        ):
            return [
                SensorReading(
                    hardware_name="CPU",
                    hardware_type="cpu",
                    sensor_name="CPU Effective Frequency (Derived)",
                    sensor_type="clock",
                    value=None,
                    unit="MHz",
                    status=SensorStatus.UNAVAILABLE,
                    source_provider="windows_pdh",
                    provenance=DataProvenance.DERIVED,
                    detail=(
                        f"Counter not ready (rc_p=0x{rc_p:08X}, rc_f=0x{rc_f:08X}, "
                        f"st_p=0x{perf_val.CStatus:08X}, st_f=0x{freq_val.CStatus:08X})"
                    ),
                )
            ]

        base_mhz = round(float(freq_val.doubleValue), 1)
        pct_perf = round(float(perf_val.doubleValue), 2)
        effective_mhz = round(base_mhz * (pct_perf / 100.0), 1)

        return [
            SensorReading(
                hardware_name="CPU",
                hardware_type="cpu",
                sensor_name="CPU Performance % (PDH)",
                sensor_type="load",
                value=pct_perf,
                unit="%",
                status=SensorStatus.AVAILABLE,
                source_provider="windows_pdh",
                provenance=DataProvenance.MEASURED,
                detail=f"base_mhz={base_mhz} pct_perf={pct_perf}",
            ),
            SensorReading(
                hardware_name="CPU",
                hardware_type="cpu",
                sensor_name="CPU Effective Frequency (Derived)",
                sensor_type="clock",
                value=effective_mhz,
                unit="MHz",
                status=SensorStatus.AVAILABLE,
                source_provider="windows_pdh",
                provenance=DataProvenance.DERIVED,
                detail=(
                    f"Derived from base_mhz={base_mhz} * (pct_perf={pct_perf}/100); "
                    "not a direct per-core MSR measurement"
                ),
            ),
        ]

    def _collect_battery(self) -> list[SensorReading]:
        if not self.enable_battery:
            return []

        sps = _SystemPowerStatus()
        ok = self._k32.GetSystemPowerStatus(ctypes.byref(sps))
        if not ok:
            err = ctypes.get_last_error()
            return [
                SensorReading(
                    hardware_name="Battery",
                    hardware_type="battery",
                    sensor_name="Battery Charge Level",
                    sensor_type="level",
                    value=None,
                    unit="%",
                    status=SensorStatus.READ_ERROR,
                    source_provider="windows_power",
                    provenance=DataProvenance.MEASURED,
                    detail=f"GetSystemPowerStatus win32_error={err}",
                )
            ]

        if sps.BatteryFlag == 128:  # No system battery
            return [
                SensorReading(
                    hardware_name="Battery",
                    hardware_type="battery",
                    sensor_name="Battery Charge Level",
                    sensor_type="level",
                    value=None,
                    unit="%",
                    status=SensorStatus.NOT_SUPPORTED,
                    source_provider="windows_power",
                    provenance=DataProvenance.MEASURED,
                    detail="No system battery detected",
                )
            ]

        charge_pct = float(sps.BatteryLifePercent) if sps.BatteryLifePercent <= 100 else None
        charge_st = SensorStatus.AVAILABLE if charge_pct is not None else SensorStatus.UNAVAILABLE
        ac_online = float(sps.ACLineStatus) if sps.ACLineStatus in (0, 1) else None
        ac_st = SensorStatus.AVAILABLE if ac_online is not None else SensorStatus.UNAVAILABLE

        return [
            SensorReading(
                hardware_name="Battery",
                hardware_type="battery",
                sensor_name="Battery Charge Level",
                sensor_type="level",
                value=charge_pct,
                unit="%",
                status=charge_st,
                source_provider="windows_power",
                provenance=DataProvenance.MEASURED,
                detail=f"ac_line={sps.ACLineStatus} flag={sps.BatteryFlag}",
            ),
            SensorReading(
                hardware_name="Battery",
                hardware_type="battery",
                sensor_name="AC Power Connected",
                sensor_type="state",
                value=ac_online,
                unit="bool",
                status=ac_st,
                source_provider="windows_power",
                provenance=DataProvenance.MEASURED,
                detail="1=AC online, 0=On battery",
            ),
        ]

    def _open_drive_handle(self, drive_index: int, desired_access: int) -> tuple[int | None, int]:
        dev_path = rf"\\.\PhysicalDrive{drive_index}"
        invalid_handle = ctypes.c_void_p(-1).value
        h = self._k32.CreateFileW(
            dev_path,
            desired_access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            0,
            None,
        )
        err = int(ctypes.get_last_error())
        if h is None or h == 0 or h == invalid_handle:
            return None, err
        return int(h), 0

    def _ioctl_storage_query(
        self, handle: int, property_id: int, out_size: int = 1024
    ) -> tuple[bool, bytes, int, int]:
        query = struct.pack("<III", property_id, PROPERTY_STANDARD_QUERY, 0)
        outbuf = ctypes.create_string_buffer(out_size)
        returned = ctypes.c_uint32(0)
        ok = self._k32.DeviceIoControl(
            ctypes.c_void_p(handle),
            IOCTL_STORAGE_QUERY_PROPERTY,
            query,
            len(query),
            outbuf,
            len(outbuf),
            ctypes.byref(returned),
            None,
        )
        io_err = int(ctypes.get_last_error())
        return bool(ok), outbuf.raw, int(returned.value), io_err

    def _query_device_info(self, drive_index: int) -> tuple[StorageDeviceInfo | None, int]:
        """Query StorageDeviceProperty (0) read-only (metadata access first, then GENERIC_READ)."""
        for access in (METADATA_ACCESS_ONLY, GENERIC_READ):
            h, open_err = self._open_drive_handle(drive_index, access)
            if h is None:
                if open_err == ERROR_FILE_NOT_FOUND:
                    return None, ERROR_FILE_NOT_FOUND
                if open_err == ERROR_ACCESS_DENIED and access == METADATA_ACCESS_ONLY:
                    continue
                return StorageDeviceInfo(win32_error=open_err), open_err

            try:
                ok, raw, nbytes, io_err = self._ioctl_storage_query(h, STORAGE_DEVICE_PROPERTY, 1024)
                if ok and nbytes >= 36:
                    return parse_storage_device_descriptor(raw, nbytes), 0
                if io_err == ERROR_ACCESS_DENIED and access == METADATA_ACCESS_ONLY:
                    continue
                return StorageDeviceInfo(win32_error=io_err), io_err
            finally:
                self._k32.CloseHandle(ctypes.c_void_p(h))

        return StorageDeviceInfo(win32_error=ERROR_ACCESS_DENIED), ERROR_ACCESS_DENIED

    def _query_temperature_property(
        self,
        drive_index: int,
        property_id: int,
        property_name: str,
        scope: str,
        *,
        bus_type: str | None = None,
        device_descriptor_ok: bool = False,
    ) -> StorageTemperatureQueryResult:
        """Query PropertyId 52 (device) or 51 (adapter) read-only, trying metadata_0 then GENERIC_READ."""
        last_mode = "metadata_0"
        last_err = 0
        last_status = SensorStatus.UNAVAILABLE
        last_detail = ""

        for mode_name, access in (("metadata_0", METADATA_ACCESS_ONLY), ("generic_read", GENERIC_READ)):
            last_mode = mode_name
            h, open_err = self._open_drive_handle(drive_index, access)
            if h is None:
                last_err = open_err
                last_status = classify_storage_win32_error(open_err)
                last_detail = f"open_failed({mode_name}) win32_error={open_err}"
                if access == METADATA_ACCESS_ONLY:
                    continue
                break

            try:
                ok, raw, nbytes, io_err = self._ioctl_storage_query(h, property_id, 1024)
            finally:
                self._k32.CloseHandle(ctypes.c_void_p(h))

            if ok and nbytes >= TEMP_DESCRIPTOR_HEADER_SIZE:
                val, s_idx, info_cnt, sensors, st, parse_detail = (
                    parse_storage_temperature_descriptor(raw, nbytes)
                )
                return StorageTemperatureQueryResult(
                    property_id=property_id,
                    property_name=property_name,
                    scope=scope,
                    access_mode=mode_name,
                    win32_error=0,
                    status=st,
                    temperature_c=val,
                    sensor_index=s_idx,
                    info_count=info_cnt,
                    sensors=sensors,
                    detail=parse_detail,
                )

            last_err = io_err
            last_status = classify_storage_win32_error(
                io_err,
                bus_type=bus_type,
                property_id=property_id,
                device_descriptor_ok=device_descriptor_ok,
            )
            last_detail = f"ioctl({property_id},{mode_name})_failed win32_error={io_err} bytes={nbytes}"
            # If metadata_0 fails with ACCESS_DENIED or INVALID_PARAMETER, retry with GENERIC_READ
            if access == METADATA_ACCESS_ONLY and io_err in (
                ERROR_ACCESS_DENIED,
                ERROR_INVALID_PARAMETER,
            ):
                continue
            break

        return StorageTemperatureQueryResult(
            property_id=property_id,
            property_name=property_name,
            scope=scope,
            access_mode=last_mode,
            win32_error=last_err,
            status=last_status,
            temperature_c=None,
            sensor_index=None,
            info_count=0,
            sensors=[],
            detail=last_detail,
        )

    def probe_physical_drive(
        self, drive_index: int, query_adapter_fallback: bool = True
    ) -> StorageProbeResult | None:
        """Independently probe PhysicalDriveN: PropertyId 0 (device), 52 (device temp), 51 (adapter temp)."""
        dev_name = f"PhysicalDrive{drive_index}"
        dev_info, dev_err = self._query_device_info(drive_index)
        if dev_info is None and dev_err == ERROR_FILE_NOT_FOUND:
            return None
        assert dev_info is not None

        hw_label = f"{dev_name} ({dev_info.display_model})" if dev_info.display_model else dev_name
        dev_desc_ok = dev_err == 0

        # 1. Always query StorageDeviceTemperatureProperty (52) first
        dev_temp = self._query_temperature_property(
            drive_index=drive_index,
            property_id=STORAGE_DEVICE_TEMPERATURE_PROPERTY,
            property_name="StorageDeviceTemperatureProperty",
            scope="device",
            bus_type=dev_info.bus_type,
            device_descriptor_ok=dev_desc_ok,
        )

        # 2. Separately query StorageAdapterTemperatureProperty (51) if device temp unavailable
        adapter_temp: StorageTemperatureQueryResult | None = None
        if query_adapter_fallback and dev_temp.status != SensorStatus.AVAILABLE:
            adapter_temp = self._query_temperature_property(
                drive_index=drive_index,
                property_id=STORAGE_ADAPTER_TEMPERATURE_PROPERTY,
                property_name="StorageAdapterTemperatureProperty",
                scope="adapter",
                bus_type=dev_info.bus_type,
                device_descriptor_ok=dev_desc_ok,
            )

        # Choose active reading WITHOUT mislabeling adapter temperature as individual device temperature
        if dev_temp.status == SensorStatus.AVAILABLE:
            chosen = dev_temp
            sensor_name = f"Storage Temperature ({dev_name})"
        elif adapter_temp is not None and adapter_temp.status == SensorStatus.AVAILABLE:
            chosen = adapter_temp
            sensor_name = f"Storage Adapter Temperature ({dev_name})"
        else:
            chosen = dev_temp
            sensor_name = f"Storage Temperature ({dev_name})"

        detail = (
            f"device={dev_name} vendor={dev_info.vendor or 'unknown'} "
            f"model={dev_info.model or 'unknown'} rev={dev_info.revision or 'unknown'} "
            f"bus={dev_info.bus_type} dev_prop_err={dev_err} "
            f"prop_id={chosen.property_id} ({chosen.property_name}) scope={chosen.scope} "
            f"access={chosen.access_mode} win32_error={chosen.win32_error} {chosen.detail}"
        )
        reading = SensorReading(
            hardware_name=hw_label,
            hardware_type="storage",
            sensor_name=sensor_name,
            sensor_type="temperature",
            value=chosen.temperature_c,
            unit="C",
            status=chosen.status,
            source_provider="windows_storage_ioctl",
            provenance=DataProvenance.MEASURED,
            detail=detail,
        )
        return StorageProbeResult(
            device=dev_name,
            device_info=dev_info,
            device_temp_query=dev_temp,
            adapter_temp_query=adapter_temp,
            reading=reading,
        )

    def _query_drive_temperature(self, drive_index: int) -> SensorReading | None:
        """Attempt read-only StorageDeviceProperty (0) + Temperature (52, optional 51) on PhysicalDriveN."""
        result = self.probe_physical_drive(drive_index, query_adapter_fallback=True)
        return result.reading if result is not None else None

    def _collect_nvme_smart(self) -> list[SensorReading]:
        if not self.enable_nvme_smart:
            return []

        now_mono = time.monotonic()
        if (
            self._last_nvme_mono > 0.0
            and (now_mono - self._last_nvme_mono) < self.nvme_poll_interval_seconds
        ):
            return list(self._cached_nvme_readings)

        readings: list[SensorReading] = []
        for idx in range(self.max_physical_drives):
            r = self._query_drive_temperature(idx)
            if r is not None:
                readings.append(r)

        self._cached_nvme_readings = readings
        self._last_nvme_mono = now_mono
        return list(readings)

    def collect(self) -> list[SensorReading]:
        readings: list[SensorReading] = []
        readings.extend(self._collect_pdh_cpu_clock())
        readings.extend(self._collect_battery())
        readings.extend(self._collect_nvme_smart())
        return readings
