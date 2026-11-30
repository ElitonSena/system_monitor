"""Passive hybrid GPU topology discovery via DXGI + Win32 CfgMgr32 PnP.

Design invariants (Stage 4.7 / Etapa 2A):
- Strictly read-only and passive: enumerates physical adapters via DXGI
  ``IDXGIFactory1::EnumAdapters1`` (never creates a D3D device) and reads
  PnP device metadata + ``DEVPKEY_Device_PowerData`` via ``cfgmgr32.dll``
  (never sends IRPs/NVML RPCs to the GPU driver, preserving NVIDIA D3 suspend).
- Explicitly excludes software/WARP adapters (``DXGI_ADAPTER_FLAG_SOFTWARE``
  and Microsoft Basic Render Driver ``0x1414:0x008C``) from physical inventory.
- Represents ``CM_POWER_DATA.PD_MostRecentPowerState`` honestly as a passive
  kernel-reported most-recent state (``is_live_verified=False``), never
  conflating it with a live hardware-verified register probe.
"""

from __future__ import annotations

import ctypes
import re
import struct
from collections.abc import Callable
from ctypes import wintypes
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

# DXGI constants
DXGI_ERROR_NOT_FOUND = 0x887A0002
DXGI_ADAPTER_FLAG_NONE = 0x0
DXGI_ADAPTER_FLAG_REMOTE = 0x1
DXGI_ADAPTER_FLAG_SOFTWARE = 0x2

# Well-known PCI Vendor IDs
VENDOR_INTEL = 0x8086
VENDOR_NVIDIA = 0x10DE
VENDOR_AMD = 0x1002
VENDOR_MICROSOFT = 0x1414
VENDOR_QUALCOMM = 0x5143
DEVICE_MICROSOFT_WARP = 0x008C

KNOWN_VENDORS: dict[int, str] = {
    VENDOR_INTEL: "Intel",
    VENDOR_NVIDIA: "NVIDIA",
    VENDOR_AMD: "AMD",
    VENDOR_MICROSOFT: "Microsoft",
    VENDOR_QUALCOMM: "Qualcomm",
}

# CfgMgr32 constants
CR_SUCCESS = 0x00000000
CR_BUFFER_SMALL = 0x0000001A
CR_NO_SUCH_DEVNODE = 0x0000000D
CR_NO_SUCH_VALUE = 0x00000025
CM_GETIDLIST_FILTER_PRESENT = 0x00000100
CM_GETIDLIST_FILTER_CLASS = 0x00000200
CM_LOCATE_DEVNODE_NORMAL = 0x00000000
DN_STARTED = 0x00000008
DISPLAY_CLASS_GUID_STR = "{4d36e968-e325-11ce-bfc1-08002be10318}"

# CM_POWER_DATA / DEVICE_POWER_STATE values (wdm.h)
POWER_DEVICE_UNSPECIFIED = 0
POWER_DEVICE_D0 = 1
POWER_DEVICE_D1 = 2
POWER_DEVICE_D2 = 3
POWER_DEVICE_D3 = 4
POWER_DEVICE_MAXIMUM = 5

_PCI_ID_RE = re.compile(
    r"VEN_(?P<ven>[0-9A-Fa-f]{4})&DEV_(?P<dev>[0-9A-Fa-f]{4})"
    r"(?:&SUBSYS_(?P<subsys>[0-9A-Fa-f]{8}))?"
    r"(?:&REV_(?P<rev>[0-9A-Fa-f]{2}))?"
)


class PciDevicePowerState(StrEnum):
    """Kernel-reported PCI device power state from CM_POWER_DATA.PD_MostRecentPowerState."""

    D0 = "D0"
    D1 = "D1"
    D2 = "D2"
    D3 = "D3"
    UNSPECIFIED = "UNSPECIFIED"
    UNKNOWN = "UNKNOWN"
    UNAVAILABLE = "UNAVAILABLE"
    ERROR = "ERROR"


class PowerStateSemantics(StrEnum):
    """Explicitly distinguishes passive kernel-recorded state from live hardware verification."""

    PNP_MOST_RECENT_REPORTED = "pnp_most_recent_reported"
    UNAVAILABLE = "unavailable"
    ERROR = "error"


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class DEVPROPKEY(ctypes.Structure):
    _fields_ = [
        ("fmtid", GUID),
        ("pid", wintypes.ULONG),
    ]


class LUID(ctypes.Structure):
    _fields_ = [
        ("LowPart", wintypes.DWORD),
        ("HighPart", wintypes.LONG),
    ]


class DXGI_ADAPTER_DESC1(ctypes.Structure):
    _fields_ = [
        ("Description", ctypes.c_wchar * 128),
        ("VendorId", wintypes.UINT),
        ("DeviceId", wintypes.UINT),
        ("SubSysId", wintypes.UINT),
        ("Revision", wintypes.UINT),
        ("DedicatedVideoMemory", ctypes.c_size_t),
        ("DedicatedSystemMemory", ctypes.c_size_t),
        ("SharedSystemMemory", ctypes.c_size_t),
        ("AdapterLuid", LUID),
        ("Flags", wintypes.UINT),
    ]


# IID_IDXGIFactory1 = {770aae78-f26f-4dba-a829-253c83d1b387}
IID_IDXGIFactory1 = GUID(
    0x770AAE78,
    0xF26F,
    0x4DBA,
    (ctypes.c_ubyte * 8)(0xA8, 0x29, 0x25, 0x3C, 0x83, 0xD1, 0xB3, 0x87),
)

# DEVPKEY GUIDs (devpkey.h)
_DEVPKEY_DEV_GUID = GUID(
    0xA45C254E,
    0xDF1C,
    0x4EFD,
    (ctypes.c_ubyte * 8)(0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0),
)
_DEVPKEY_DRV_GUID = GUID(
    0xA8B865DD,
    0x2E3D,
    0x4094,
    (ctypes.c_ubyte * 8)(0xAD, 0x97, 0xE5, 0x93, 0xA7, 0x0C, 0x75, 0xD6),
)

DEVPKEY_Device_DeviceDesc = DEVPROPKEY(_DEVPKEY_DEV_GUID, 2)
DEVPKEY_Device_HardwareIds = DEVPROPKEY(_DEVPKEY_DEV_GUID, 3)
DEVPKEY_Device_FriendlyName = DEVPROPKEY(_DEVPKEY_DEV_GUID, 14)
DEVPKEY_Device_LocationInfo = DEVPROPKEY(_DEVPKEY_DEV_GUID, 15)
DEVPKEY_Device_BusNumber = DEVPROPKEY(_DEVPKEY_DEV_GUID, 23)
DEVPKEY_Device_Address = DEVPROPKEY(_DEVPKEY_DEV_GUID, 30)
DEVPKEY_Device_PowerData = DEVPROPKEY(_DEVPKEY_DEV_GUID, 32)
DEVPKEY_Device_DriverVersion = DEVPROPKEY(_DEVPKEY_DRV_GUID, 3)


@dataclass(slots=True)
class DevicePowerStateInfo:
    """Power state reported passively by PnP, never misrepresented as a live hardware probe."""

    reported_state: PciDevicePowerState
    semantics: PowerStateSemantics
    raw_code: int | None = None
    capabilities_mask: int | None = None
    is_live_verified: bool = False
    error_code: int = 0
    detail: str = ""


@dataclass(slots=True)
class DxgiAdapterRecord:
    """Normalized physical or software adapter record parsed from DXGI_ADAPTER_DESC1."""

    dxgi_index: int
    description: str
    vendor_id: int
    vendor_name: str
    device_id: int
    subsys_id: int
    revision: int
    dedicated_vram_bytes: int
    dedicated_system_bytes: int
    shared_system_bytes: int
    luid_high: int
    luid_low: int
    adapter_luid: str
    flags: int
    is_software: bool
    is_remote: bool
    gpu_role: str


@dataclass(slots=True)
class PnpDisplayDeviceRecord:
    """Display device record enumerated passively via CfgMgr32 PnP APIs."""

    instance_id: str
    friendly_name: str
    driver_version: str
    location_info: str
    vendor_id: int | None
    device_id: int | None
    subsys_id: int | None
    revision: int | None
    pci_bus: int | None
    pci_device: int | None
    pci_function: int | None
    is_started: bool
    problem_code: int
    power_state: DevicePowerStateInfo
    hardware_ids: list[str] = field(default_factory=list)


@dataclass(slots=True)
class PhysicalGpuAdapter:
    """Correlated physical GPU identity combining DXGI adapter and PnP display device."""

    dxgi: DxgiAdapterRecord
    pnp: PnpDisplayDeviceRecord | None
    pnp_matched: bool
    match_confidence: str
    driver_version: str
    power_state: DevicePowerStateInfo

    @property
    def adapter_luid(self) -> str:
        return self.dxgi.adapter_luid

    @property
    def vendor_name(self) -> str:
        return self.dxgi.vendor_name

    @property
    def model_name(self) -> str:
        return self.dxgi.description

    @property
    def gpu_role(self) -> str:
        return self.dxgi.gpu_role


@dataclass(slots=True)
class GpuTopologySnapshot:
    """Complete passive GPU topology snapshot with explicit error and exclusion accounting."""

    adapters: list[PhysicalGpuAdapter] = field(default_factory=list)
    excluded_software_adapters: list[DxgiAdapterRecord] = field(default_factory=list)
    unmatched_pnp_devices: list[PnpDisplayDeviceRecord] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def format_luid(high_part: int, low_part: int) -> str:
    """Format a Win32 LUID into canonical lowercase hex matching WDDM PDH instance names."""
    hi = int(high_part) & 0xFFFFFFFF
    lo = int(low_part) & 0xFFFFFFFF
    return f"luid_0x{hi:08x}_0x{lo:08x}"


def identify_vendor(vendor_id: int) -> str:
    """Resolve a 16-bit PCI Vendor ID into a readable manufacturer name."""
    vid = int(vendor_id) & 0xFFFF
    return KNOWN_VENDORS.get(vid, f"Unknown (0x{vid:04X})")


def is_software_or_warp_adapter(vendor_id: int, device_id: int, flags: int) -> bool:
    """Return True if DXGI reports a software adapter or Microsoft Basic Render Driver (WARP)."""
    if int(flags) & DXGI_ADAPTER_FLAG_SOFTWARE:
        return True
    return (int(vendor_id) & 0xFFFF) == VENDOR_MICROSOFT and (
        int(device_id) & 0xFFFF
    ) == DEVICE_MICROSOFT_WARP


def infer_gpu_role(vendor_id: int, dedicated_vram_bytes: int, is_software: bool) -> str:
    """Infer coarse adapter role (igpu / dgpu / software / unknown) from PCI vendor + VRAM."""
    if is_software:
        return "software"
    vid = int(vendor_id) & 0xFFFF
    if vid == VENDOR_NVIDIA:
        return "dgpu"
    if vid == VENDOR_INTEL:
        # Intel integrated UHD/Iris typically exposes <= 512 MB dedicated; Arc dGPUs expose >= 4 GB
        return "igpu" if int(dedicated_vram_bytes) <= 512 * 1024 * 1024 else "dgpu"
    if vid == VENDOR_AMD:
        return "igpu" if int(dedicated_vram_bytes) <= 1024 * 1024 * 1024 else "dgpu"
    if int(dedicated_vram_bytes) >= 1024 * 1024 * 1024:
        return "dgpu"
    return "unknown"


def parse_dxgi_adapter_desc1(desc: DXGI_ADAPTER_DESC1, *, dxgi_index: int) -> DxgiAdapterRecord:
    """Parse a Win32 DXGI_ADAPTER_DESC1 struct into an immutable normalized record."""
    vendor_id = int(desc.VendorId) & 0xFFFF
    device_id = int(desc.DeviceId) & 0xFFFF
    subsys_id = int(desc.SubSysId) & 0xFFFFFFFF
    revision = int(desc.Revision) & 0xFF
    flags = int(desc.Flags)
    is_sw = is_software_or_warp_adapter(vendor_id, device_id, flags)
    is_remote = bool(flags & DXGI_ADAPTER_FLAG_REMOTE)
    ded_vram = int(desc.DedicatedVideoMemory)
    luid_hi = int(desc.AdapterLuid.HighPart)
    luid_lo = int(desc.AdapterLuid.LowPart)
    return DxgiAdapterRecord(
        dxgi_index=int(dxgi_index),
        description=str(desc.Description).strip(),
        vendor_id=vendor_id,
        vendor_name=identify_vendor(vendor_id),
        device_id=device_id,
        subsys_id=subsys_id,
        revision=revision,
        dedicated_vram_bytes=ded_vram,
        dedicated_system_bytes=int(desc.DedicatedSystemMemory),
        shared_system_bytes=int(desc.SharedSystemMemory),
        luid_high=luid_hi,
        luid_low=luid_lo,
        adapter_luid=format_luid(luid_hi, luid_lo),
        flags=flags,
        is_software=is_sw,
        is_remote=is_remote,
        gpu_role=infer_gpu_role(vendor_id, ded_vram, is_sw),
    )


def parse_pci_hardware_id(text: str) -> tuple[int | None, int | None, int | None, int | None]:
    """Extract (vendor_id, device_id, subsys_id, revision) from a PnP PCI InstanceId/HardwareId."""
    m = _PCI_ID_RE.search(text or "")
    if not m:
        return None, None, None, None
    ven = int(m.group("ven"), 16)
    dev = int(m.group("dev"), 16)
    subsys = int(m.group("subsys"), 16) if m.group("subsys") else None
    rev = int(m.group("rev"), 16) if m.group("rev") else None
    return ven, dev, subsys, rev


def decode_cm_power_data(raw: bytes | None, *, error_code: int = 0) -> DevicePowerStateInfo:
    """Decode Win32 CM_POWER_DATA (DEVPKEY_Device_PowerData) without claiming live verification.

    CM_POWER_DATA layout (wdm.h / cfgmgr32.h, little-endian):
    - offset 0 (uint32): PD_Size (56 bytes on Windows)
    - offset 4 (uint32): PD_MostRecentPowerState (DEVICE_POWER_STATE: 0=Unspecified, 1=D0..4=D3)
    - offset 8 (uint32): PD_Capabilities (optional bitmask when buffer >= 12 bytes)
    """
    if error_code != 0:
        if error_code in (CR_NO_SUCH_VALUE, CR_NO_SUCH_DEVNODE):
            return DevicePowerStateInfo(
                reported_state=PciDevicePowerState.UNAVAILABLE,
                semantics=PowerStateSemantics.UNAVAILABLE,
                is_live_verified=False,
                error_code=error_code,
                detail=f"pnp_power_data_unavailable cr=0x{error_code:08X}",
            )
        return DevicePowerStateInfo(
            reported_state=PciDevicePowerState.ERROR,
            semantics=PowerStateSemantics.ERROR,
            is_live_verified=False,
            error_code=error_code,
            detail=f"pnp_power_data_query_failed cr=0x{error_code:08X}",
        )

    if raw is None or len(raw) < 8:
        return DevicePowerStateInfo(
            reported_state=PciDevicePowerState.ERROR,
            semantics=PowerStateSemantics.ERROR,
            is_live_verified=False,
            error_code=0,
            detail=f"cm_power_data_truncated len={0 if raw is None else len(raw)}",
        )

    pd_size, raw_state = struct.unpack_from("<II", raw, 0)
    if pd_size < 8:
        return DevicePowerStateInfo(
            reported_state=PciDevicePowerState.ERROR,
            semantics=PowerStateSemantics.ERROR,
            raw_code=raw_state,
            is_live_verified=False,
            detail=f"cm_power_data_invalid_size pd_size={pd_size}",
        )

    caps: int | None = struct.unpack_from("<I", raw, 8)[0] if len(raw) >= 12 else None
    state_map = {
        POWER_DEVICE_UNSPECIFIED: PciDevicePowerState.UNSPECIFIED,
        POWER_DEVICE_D0: PciDevicePowerState.D0,
        POWER_DEVICE_D1: PciDevicePowerState.D1,
        POWER_DEVICE_D2: PciDevicePowerState.D2,
        POWER_DEVICE_D3: PciDevicePowerState.D3,
    }
    mapped = state_map.get(raw_state, PciDevicePowerState.UNKNOWN)
    return DevicePowerStateInfo(
        reported_state=mapped,
        semantics=PowerStateSemantics.PNP_MOST_RECENT_REPORTED,
        raw_code=int(raw_state),
        capabilities_mask=int(caps) if caps is not None else None,
        is_live_verified=False,
        error_code=0,
        detail=(
            f"cm_power_data pd_size={pd_size} most_recent={mapped.value} "
            f"raw={raw_state} live_verified=False"
        ),
    )


def enumerate_dxgi_adapters(
    *,
    dxgi_dll: Any = None,
) -> tuple[list[DxgiAdapterRecord], list[str]]:
    """Enumerate all DXGI adapters via IDXGIFactory1::EnumAdapters1 without creating D3D devices."""
    errors: list[str] = []
    adapters: list[DxgiAdapterRecord] = []
    try:
        dxgi = dxgi_dll if dxgi_dll is not None else ctypes.WinDLL("dxgi")
    except OSError as exc:
        return [], [f"dxgi_load_failed: {exc}"]

    try:
        dxgi.CreateDXGIFactory1.argtypes = [
            ctypes.POINTER(GUID),
            ctypes.POINTER(ctypes.c_void_p),
        ]
        dxgi.CreateDXGIFactory1.restype = ctypes.c_long
    except AttributeError as exc:
        return [], [f"dxgi_missing_export: {exc}"]

    factory_ptr = ctypes.c_void_p()
    hr = int(dxgi.CreateDXGIFactory1(ctypes.byref(IID_IDXGIFactory1), ctypes.byref(factory_ptr)))
    if hr != 0 or not factory_ptr.value:
        return [], [f"CreateDXGIFactory1 failed hr=0x{hr & 0xFFFFFFFF:08X}"]

    vtbl_ptr = ctypes.cast(factory_ptr, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))).contents
    release_factory = ctypes.WINFUNCTYPE(wintypes.ULONG, ctypes.c_void_p)(vtbl_ptr[2])
    enum_adapters1 = ctypes.WINFUNCTYPE(
        ctypes.c_long, ctypes.c_void_p, wintypes.UINT, ctypes.POINTER(ctypes.c_void_p)
    )(vtbl_ptr[12])

    try:
        idx = 0
        while True:
            ad_ptr = ctypes.c_void_p()
            ahr = int(enum_adapters1(factory_ptr, idx, ctypes.byref(ad_ptr)))
            if (ahr & 0xFFFFFFFF) == DXGI_ERROR_NOT_FOUND:
                break
            if ahr != 0 or not ad_ptr.value:
                errors.append(f"EnumAdapters1({idx}) failed hr=0x{ahr & 0xFFFFFFFF:08X}")
                break

            ad_vtbl = ctypes.cast(ad_ptr, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))).contents
            release_adapter = ctypes.WINFUNCTYPE(wintypes.ULONG, ctypes.c_void_p)(ad_vtbl[2])
            get_desc1 = ctypes.WINFUNCTYPE(
                ctypes.c_long, ctypes.c_void_p, ctypes.POINTER(DXGI_ADAPTER_DESC1)
            )(ad_vtbl[10])
            try:
                desc = DXGI_ADAPTER_DESC1()
                dhr = int(get_desc1(ad_ptr, ctypes.byref(desc)))
                if dhr != 0:
                    errors.append(f"IDXGIAdapter1::GetDesc1({idx}) failed hr=0x{dhr & 0xFFFFFFFF:08X}")
                else:
                    adapters.append(parse_dxgi_adapter_desc1(desc, dxgi_index=idx))
            finally:
                release_adapter(ad_ptr)
            idx += 1
    finally:
        release_factory(factory_ptr)

    return adapters, errors


def _cm_get_devnode_property(
    cfgmgr32: Any,
    devinst: int,
    prop_key: DEVPROPKEY,
) -> tuple[bytes | None, int, int]:
    """Read a raw DEVPROPKEY buffer via CM_Get_DevNode_PropertyW. Returns (bytes, prop_type, cr)."""
    prop_type = wintypes.ULONG(0)
    buf_size = wintypes.ULONG(0)
    cr = int(
        cfgmgr32.CM_Get_DevNode_PropertyW(
            wintypes.DWORD(devinst),
            ctypes.byref(prop_key),
            ctypes.byref(prop_type),
            None,
            ctypes.byref(buf_size),
            0,
        )
    )
    if cr not in (CR_SUCCESS, CR_BUFFER_SMALL) or buf_size.value == 0:
        return None, int(prop_type.value), cr

    buf = ctypes.create_string_buffer(buf_size.value)
    cr = int(
        cfgmgr32.CM_Get_DevNode_PropertyW(
            wintypes.DWORD(devinst),
            ctypes.byref(prop_key),
            ctypes.byref(prop_type),
            buf,
            ctypes.byref(buf_size),
            0,
        )
    )
    if cr != CR_SUCCESS:
        return None, int(prop_type.value), cr
    return buf.raw[: buf_size.value], int(prop_type.value), CR_SUCCESS


def _decode_utf16_str(raw: bytes | None) -> str:
    if not raw:
        return ""
    return raw.decode("utf-16-le", errors="replace").rstrip("\x00").strip()


def _decode_utf16_multi_sz(raw: bytes | None) -> list[str]:
    if not raw:
        return []
    text = raw.decode("utf-16-le", errors="replace")
    return [part.strip() for part in text.split("\x00") if part.strip()]


def _decode_uint32(raw: bytes | None) -> int | None:
    if raw is None or len(raw) < 4:
        return None
    return int(struct.unpack_from("<I", raw, 0)[0])


def enumerate_pnp_display_devices(
    *,
    cfgmgr32_dll: Any = None,
) -> tuple[list[PnpDisplayDeviceRecord], list[str]]:
    """Enumerate present Display-class PnP devices via cfgmgr32.dll without waking suspended GPUs."""
    errors: list[str] = []
    devices: list[PnpDisplayDeviceRecord] = []
    try:
        cm = cfgmgr32_dll if cfgmgr32_dll is not None else ctypes.WinDLL("cfgmgr32")
    except OSError as exc:
        return [], [f"cfgmgr32_load_failed: {exc}"]

    try:
        cm.CM_Get_Device_ID_List_SizeW.argtypes = [
            ctypes.POINTER(wintypes.ULONG),
            wintypes.LPCWSTR,
            wintypes.ULONG,
        ]
        cm.CM_Get_Device_ID_List_SizeW.restype = wintypes.DWORD

        cm.CM_Get_Device_ID_ListW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.LPWSTR,
            wintypes.ULONG,
            wintypes.ULONG,
        ]
        cm.CM_Get_Device_ID_ListW.restype = wintypes.DWORD

        cm.CM_Locate_DevNodeW.argtypes = [
            ctypes.POINTER(wintypes.DWORD),
            wintypes.LPCWSTR,
            wintypes.ULONG,
        ]
        cm.CM_Locate_DevNodeW.restype = wintypes.DWORD

        cm.CM_Get_DevNode_Status.argtypes = [
            ctypes.POINTER(wintypes.ULONG),
            ctypes.POINTER(wintypes.ULONG),
            wintypes.DWORD,
            wintypes.ULONG,
        ]
        cm.CM_Get_DevNode_Status.restype = wintypes.DWORD

        cm.CM_Get_DevNode_PropertyW.argtypes = [
            wintypes.DWORD,
            ctypes.POINTER(DEVPROPKEY),
            ctypes.POINTER(wintypes.ULONG),
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.ULONG),
            wintypes.ULONG,
        ]
        cm.CM_Get_DevNode_PropertyW.restype = wintypes.DWORD
    except AttributeError as exc:
        return [], [f"cfgmgr32_missing_export: {exc}"]

    flags = CM_GETIDLIST_FILTER_CLASS | CM_GETIDLIST_FILTER_PRESENT
    list_len = wintypes.ULONG(0)
    cr = int(cm.CM_Get_Device_ID_List_SizeW(ctypes.byref(list_len), DISPLAY_CLASS_GUID_STR, flags))
    if cr != CR_SUCCESS:
        return [], [f"CM_Get_Device_ID_List_SizeW failed cr=0x{cr:08X}"]
    if list_len.value <= 1:
        return [], []

    id_buf = ctypes.create_unicode_buffer(list_len.value)
    cr = int(cm.CM_Get_Device_ID_ListW(DISPLAY_CLASS_GUID_STR, id_buf, list_len.value, flags))
    if cr != CR_SUCCESS:
        return [], [f"CM_Get_Device_ID_ListW failed cr=0x{cr:08X}"]

    raw_ids = ctypes.wstring_at(id_buf, list_len.value)
    instance_ids = [s.strip() for s in raw_ids.split("\x00") if s.strip()]

    for inst_id in instance_ids:
        devinst = wintypes.DWORD(0)
        cr_loc = int(cm.CM_Locate_DevNodeW(ctypes.byref(devinst), inst_id, CM_LOCATE_DEVNODE_NORMAL))
        if cr_loc != CR_SUCCESS:
            errors.append(f"CM_Locate_DevNodeW({inst_id}) failed cr=0x{cr_loc:08X}")
            continue

        status_flags = wintypes.ULONG(0)
        problem_num = wintypes.ULONG(0)
        cr_st = int(
            cm.CM_Get_DevNode_Status(
                ctypes.byref(status_flags),
                ctypes.byref(problem_num),
                devinst.value,
                0,
            )
        )
        is_started = bool(status_flags.value & DN_STARTED) if cr_st == CR_SUCCESS else False
        problem_code = int(problem_num.value) if cr_st == CR_SUCCESS else -1

        fn_raw, _, _ = _cm_get_devnode_property(cm, devinst.value, DEVPKEY_Device_FriendlyName)
        friendly = _decode_utf16_str(fn_raw)
        if not friendly:
            desc_raw, _, _ = _cm_get_devnode_property(cm, devinst.value, DEVPKEY_Device_DeviceDesc)
            friendly = _decode_utf16_str(desc_raw)

        drv_raw, _, _ = _cm_get_devnode_property(cm, devinst.value, DEVPKEY_Device_DriverVersion)
        loc_raw, _, _ = _cm_get_devnode_property(cm, devinst.value, DEVPKEY_Device_LocationInfo)
        bus_raw, _, _ = _cm_get_devnode_property(cm, devinst.value, DEVPKEY_Device_BusNumber)
        addr_raw, _, _ = _cm_get_devnode_property(cm, devinst.value, DEVPKEY_Device_Address)
        hw_raw, _, _ = _cm_get_devnode_property(cm, devinst.value, DEVPKEY_Device_HardwareIds)
        pwr_raw, _, cr_pwr = _cm_get_devnode_property(cm, devinst.value, DEVPKEY_Device_PowerData)

        hw_ids = _decode_utf16_multi_sz(hw_raw)
        ven, dev, subsys, rev = parse_pci_hardware_id(inst_id)
        if ven is None:
            for hid in hw_ids:
                ven, dev, subsys, rev = parse_pci_hardware_id(hid)
                if ven is not None:
                    break

        addr_val = _decode_uint32(addr_raw)
        pci_dev = ((addr_val >> 16) & 0xFFFF) if addr_val is not None else None
        pci_fn = (addr_val & 0xFFFF) if addr_val is not None else None

        devices.append(
            PnpDisplayDeviceRecord(
                instance_id=inst_id,
                friendly_name=friendly,
                driver_version=_decode_utf16_str(drv_raw),
                location_info=_decode_utf16_str(loc_raw),
                vendor_id=ven,
                device_id=dev,
                subsys_id=subsys,
                revision=rev,
                pci_bus=_decode_uint32(bus_raw),
                pci_device=pci_dev,
                pci_function=pci_fn,
                is_started=is_started,
                problem_code=problem_code,
                power_state=decode_cm_power_data(pwr_raw, error_code=cr_pwr),
                hardware_ids=hw_ids,
            )
        )

    return devices, errors


def _match_pnp_for_dxgi(
    dxgi: DxgiAdapterRecord,
    pnp_devices: list[PnpDisplayDeviceRecord],
    claimed_indices: set[int],
) -> tuple[PnpDisplayDeviceRecord | None, int | None, str]:
    """Correlate a single physical DXGI adapter to an unclaimed PnP display device."""
    # Tier 1: Exact PCI 4-tuple (VendorId, DeviceId, SubSysId, Revision)
    for idx, p in enumerate(pnp_devices):
        if idx in claimed_indices:
            continue
        if (
            p.vendor_id == dxgi.vendor_id
            and p.device_id == dxgi.device_id
            and p.subsys_id == dxgi.subsys_id
            and p.revision == dxgi.revision
        ):
            return p, idx, "exact_pci_4tuple"

    # Tier 2: PCI 3-tuple (VendorId, DeviceId, SubSysId)
    for idx, p in enumerate(pnp_devices):
        if idx in claimed_indices:
            continue
        if (
            p.vendor_id == dxgi.vendor_id
            and p.device_id == dxgi.device_id
            and p.subsys_id == dxgi.subsys_id
        ):
            return p, idx, "pci_vendor_device_subsys"

    # Tier 3: PCI 2-tuple (VendorId, DeviceId), preferring matching friendly name
    candidates = [
        (idx, p)
        for idx, p in enumerate(pnp_devices)
        if idx not in claimed_indices
        and p.vendor_id == dxgi.vendor_id
        and p.device_id == dxgi.device_id
    ]
    if candidates:
        dxgi_norm = dxgi.description.lower()
        for idx, p in candidates:
            if p.friendly_name.lower() == dxgi_norm:
                return p, idx, "pci_vendor_device_name"
        idx, p = candidates[0]
        return p, idx, "pci_vendor_device"

    return None, None, "unmatched"


def correlate_dxgi_and_pnp(
    dxgi_adapters: list[DxgiAdapterRecord],
    pnp_devices: list[PnpDisplayDeviceRecord],
    *,
    exclude_software: bool = True,
) -> GpuTopologySnapshot:
    """Filter software/WARP adapters and correlate physical DXGI adapters with PnP devices."""
    physical: list[PhysicalGpuAdapter] = []
    excluded_sw: list[DxgiAdapterRecord] = []
    warnings: list[str] = []
    claimed: set[int] = set()

    for ad in dxgi_adapters:
        if exclude_software and ad.is_software:
            excluded_sw.append(ad)
            continue

        matched, idx, confidence = _match_pnp_for_dxgi(ad, pnp_devices, claimed)
        if matched is not None and idx is not None:
            claimed.add(idx)
            physical.append(
                PhysicalGpuAdapter(
                    dxgi=ad,
                    pnp=matched,
                    pnp_matched=True,
                    match_confidence=confidence,
                    driver_version=matched.driver_version,
                    power_state=matched.power_state,
                )
            )
        else:
            warnings.append(
                f"no_pnp_match_for_dxgi adapter='{ad.description}' "
                f"ven=0x{ad.vendor_id:04X} dev=0x{ad.device_id:04X} luid={ad.adapter_luid}"
            )
            physical.append(
                PhysicalGpuAdapter(
                    dxgi=ad,
                    pnp=None,
                    pnp_matched=False,
                    match_confidence="unmatched",
                    driver_version="",
                    power_state=DevicePowerStateInfo(
                        reported_state=PciDevicePowerState.UNAVAILABLE,
                        semantics=PowerStateSemantics.UNAVAILABLE,
                        is_live_verified=False,
                        detail="no_matching_pnp_display_device",
                    ),
                )
            )

    unmatched_pnp = [p for idx, p in enumerate(pnp_devices) if idx not in claimed]
    return GpuTopologySnapshot(
        adapters=physical,
        excluded_software_adapters=excluded_sw,
        unmatched_pnp_devices=unmatched_pnp,
        warnings=warnings,
    )


def discover_gpu_topology(
    *,
    exclude_software: bool = True,
    dxgi_enumerator: Callable[[], tuple[list[DxgiAdapterRecord], list[str]]] | None = None,
    pnp_enumerator: Callable[[], tuple[list[PnpDisplayDeviceRecord], list[str]]] | None = None,
) -> GpuTopologySnapshot:
    """Discover physical GPU topology passively (DXGI + CfgMgr32 PnP, zero dGPU wake)."""
    dxgi_fn = dxgi_enumerator if dxgi_enumerator is not None else enumerate_dxgi_adapters
    pnp_fn = pnp_enumerator if pnp_enumerator is not None else enumerate_pnp_display_devices

    dxgi_adapters, dxgi_errors = dxgi_fn()
    pnp_devices, pnp_errors = pnp_fn()

    snap = correlate_dxgi_and_pnp(dxgi_adapters, pnp_devices, exclude_software=exclude_software)
    snap.errors.extend(dxgi_errors)
    snap.errors.extend(pnp_errors)
    return snap
