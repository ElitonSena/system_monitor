"""Unit and fault-isolation tests for Stage 3 sensors (ATKACPI, Windows native, optional LHM)."""

from __future__ import annotations

import struct
import sys
import time
from pathlib import Path

from engine.asus_atkacpi import (
    DEFAULT_ASUS_SENSORS,
    AsusAtkAcpiMonitor,
    RawDstsResult,
    decode_dsts_reading,
)
from engine.config import load_config
from engine.lhm_optional import OptionalLhmProvider
from engine.sensor_manager import SensorManager
from engine.windows_sensors import (
    STORAGE_ADAPTER_TEMPERATURE_PROPERTY,
    STORAGE_DEVICE_PROPERTY,
    STORAGE_DEVICE_TEMPERATURE_PROPERTY,
    WindowsNativeSensorMonitor,
    classify_storage_win32_error,
    parse_storage_device_descriptor,
    parse_storage_temperature_descriptor,
)
from shared.constants import DataProvenance, SensorStatus


class _FakeTransport:
    def __init__(self, responses: dict[int, RawDstsResult], delay_s: float = 0.0) -> None:
        self.responses = responses
        self.delay_s = delay_s
        self.closed = False

    def open(self) -> tuple[bool, int]:
        return True, 0

    def query_dsts(self, device_id: int) -> RawDstsResult:
        if self.delay_s > 0:
            time.sleep(self.delay_s)
        return self.responses.get(
            device_id,
            RawDstsResult(ok=False, raw_value=None, bytes_returned=0, win32_error=1),
        )

    def close(self) -> None:
        self.closed = True


def test_decode_dsts_distinguishes_zero_rpm_vs_unavailable_vs_not_supported() -> None:
    cpu_fan_spec = DEFAULT_ASUS_SENSORS[0]  # 0x00110013
    gpu_fan_spec = DEFAULT_ASUS_SENSORS[1]  # 0x00110014
    mid_fan_spec = DEFAULT_ASUS_SENSORS[2]  # 0x00110031
    cpu_temp_spec = DEFAULT_ASUS_SENSORS[3]  # 0x00120094

    # Active CPU fan: 0x0001002F -> 4700 RPM
    r_cpu = decode_dsts_reading(cpu_fan_spec, RawDstsResult(True, 0x0001002F, 16, 0))
    assert r_cpu.status == SensorStatus.AVAILABLE
    assert r_cpu.value == 4700.0
    assert "raw=0x0001002F" in r_cpu.detail
    assert "low16=47" in r_cpu.detail

    # Stopped GPU fan (0 RPM) with present_bit=1 -> AVAILABLE with 0.0 RPM
    r_gpu_zero = decode_dsts_reading(gpu_fan_spec, RawDstsResult(True, 0x00010000, 16, 0))
    assert r_gpu_zero.status == SensorStatus.AVAILABLE
    assert r_gpu_zero.value == 0.0
    assert "state=fan_stopped_0rpm" in r_gpu_zero.detail

    # Missing/unavailable GPU fan (present_bit=0) -> UNAVAILABLE with None
    r_gpu_unavail = decode_dsts_reading(gpu_fan_spec, RawDstsResult(True, 0x00000000, 16, 0))
    assert r_gpu_unavail.status == SensorStatus.UNAVAILABLE
    assert r_gpu_unavail.value is None

    # Mid fan ERROR_INVALID_FUNCTION (1) -> NOT_SUPPORTED
    r_mid = decode_dsts_reading(mid_fan_spec, RawDstsResult(False, None, 0, 1))
    assert r_mid.status == SensorStatus.NOT_SUPPORTED
    assert r_mid.value is None

    # Out-of-range EC temperature (500 C) -> READ_ERROR
    r_bad_temp = decode_dsts_reading(cpu_temp_spec, RawDstsResult(True, 0x000101F4, 16, 0))
    assert r_bad_temp.status == SensorStatus.READ_ERROR
    assert r_bad_temp.value is None


def test_atkacpi_monitor_timeout_isolation_and_clean_close() -> None:
    slow_transport = _FakeTransport(
        responses={0x00110013: RawDstsResult(True, 0x00010020, 16, 0)},
        delay_s=0.6,
    )
    monitor = AsusAtkAcpiMonitor(
        enabled=True,
        ioctl_timeout_seconds=0.2,
        transport=slow_transport,
    )
    assert monitor.initialize() is True

    t0 = time.monotonic()
    readings = monitor.collect()
    elapsed = time.monotonic() - t0

    assert elapsed < 0.55
    assert len(readings) == len(DEFAULT_ASUS_SENSORS)
    assert all(r.status == SensorStatus.READ_ERROR for r in readings)
    assert all("timeout" in r.detail.lower() for r in readings)

    monitor.shutdown()
    assert slow_transport.closed is True


def test_optional_lhm_disabled_by_default_never_loads_coreclr(tmp_path: Path) -> None:
    cfg = load_config(config_path=tmp_path / "missing.json", base_dir=tmp_path)
    assert cfg.engine.enable_lhm_optional is False

    lhm = OptionalLhmProvider(enabled=False)
    assert lhm.initialize() is False
    assert lhm.collect() == []
    assert lhm.is_loaded is False

    mgr = SensorManager(config=cfg)
    mgr.initialize()
    try:
        readings = mgr.collect()
        assert isinstance(readings, list)
        # Ensure CoreCLR / pythonnet is NOT loaded in the default engine configuration
        assert "pythonnet" not in sys.modules
        assert "clr_loader" not in sys.modules
    finally:
        mgr.shutdown()


def test_windows_native_sensors_derived_clock_provenance() -> None:
    mon = WindowsNativeSensorMonitor(
        enable_pdh_cpu_clock=True,
        enable_battery=True,
        enable_nvme_smart=True,
    )
    mon.initialize()
    try:
        time.sleep(0.2)
        readings = mon.collect()
        derived_clocks = [r for r in readings if r.sensor_name == "CPU Effective Frequency (Derived)"]
        assert len(derived_clocks) == 1
        assert derived_clocks[0].provenance == DataProvenance.DERIVED

        battery_readings = [r for r in readings if r.hardware_type == "battery"]
        assert len(battery_readings) >= 1
    finally:
        mon.shutdown()


def test_storage_win32_error_classification() -> None:
    assert classify_storage_win32_error(5) == SensorStatus.UNAVAILABLE
    assert classify_storage_win32_error(1) == SensorStatus.NOT_SUPPORTED
    assert classify_storage_win32_error(50) == SensorStatus.NOT_SUPPORTED
    assert classify_storage_win32_error(21) == SensorStatus.READ_ERROR
    assert classify_storage_win32_error(31) == SensorStatus.READ_ERROR
    assert classify_storage_win32_error(87) == SensorStatus.READ_ERROR


def test_parse_storage_device_and_temperature_descriptors() -> None:
    # Build synthetic STORAGE_DEVICE_DESCRIPTOR with vendor, model, revision, bus=17 (NVMe)
    vendor = b"WD\x00"
    model = b"WD PC SN740 SDDPNQD-512G-1002\x00"
    rev = b"73110000\x00"
    header_len = 36
    vendor_off = header_len
    model_off = vendor_off + len(vendor)
    rev_off = model_off + len(model)
    total_size = rev_off + len(rev)

    dev_buf = (
        struct.pack(
            "<IIBBBBIIIIII",
            header_len,
            total_size,
            0,
            0,
            0,
            1,
            vendor_off,
            model_off,
            rev_off,
            0,
            17,  # BusTypeNvme
            0,
        )
        + vendor
        + model
        + rev
    )
    info = parse_storage_device_descriptor(dev_buf, len(dev_buf))
    assert info.win32_error == 0
    assert info.vendor == "WD"
    assert info.model == "WD PC SN740 SDDPNQD-512G-1002"
    assert info.revision == "73110000"
    assert info.bus_type == "NVMe"
    assert info.display_model == "WD PC SN740 SDDPNQD-512G-1002"

    # Verify exact winioctl.h STORAGE_PROPERTY_ID constants (never 49/50 protocol-specific!)
    assert STORAGE_DEVICE_PROPERTY == 0
    assert STORAGE_ADAPTER_TEMPERATURE_PROPERTY == 51
    assert STORAGE_DEVICE_TEMPERATURE_PROPERTY == 52

    # Build synthetic STORAGE_TEMPERATURE_DATA_DESCRIPTOR with InfoCount=2 (24 + 2*16 = 56 bytes)
    temp_buf = bytearray(56)
    struct.pack_into("<IIhhH", temp_buf, 0, 24, 56, 85, 80, 2)
    struct.pack_into("<Hhhh", temp_buf, 24, 0, 41, 80, 0)
    struct.pack_into("<Hhhh", temp_buf, 40, 1, 46, 82, 0)
    val, s_idx, info_cnt, sensors, st, detail = parse_storage_temperature_descriptor(
        bytes(temp_buf), len(temp_buf)
    )
    assert st == SensorStatus.AVAILABLE
    assert val == 41.0
    assert s_idx == 0
    assert info_cnt == 2
    assert len(sensors) == 2
    assert sensors[1].index == 1 and sensors[1].temperature_c == 46
    assert "raw_c=41" in detail

    # Truncated buffer (header OK, InfoCount=1, but no 16-byte entry) -> READ_ERROR
    trunc_buf = bytearray(30)
    struct.pack_into("<IIhhH", trunc_buf, 0, 24, 40, 85, 80, 1)
    val_t, _, _, _, st_t, _ = parse_storage_temperature_descriptor(bytes(trunc_buf), len(trunc_buf))
    assert st_t == SensorStatus.READ_ERROR
    assert val_t is None

    # InfoCount = 0 -> NOT_SUPPORTED
    zero_buf = bytearray(temp_buf)
    struct.pack_into("<H", zero_buf, 12, 0)
    val0, _, _, _, st0, _ = parse_storage_temperature_descriptor(bytes(zero_buf), len(zero_buf))
    assert st0 == SensorStatus.NOT_SUPPORTED
    assert val0 is None

    # Out-of-range temperature (200 C) -> READ_ERROR
    bad_buf = bytearray(40)
    struct.pack_into("<IIhhH", bad_buf, 0, 24, 40, 85, 80, 1)
    struct.pack_into("<Hhhh", bad_buf, 24, 0, 200, 80, 0)
    val_bad, _, _, _, st_bad, _ = parse_storage_temperature_descriptor(bytes(bad_buf), len(bad_buf))
    assert st_bad == SensorStatus.READ_ERROR
    assert val_bad is None

