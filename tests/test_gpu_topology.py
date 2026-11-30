"""Isolated unit tests for engine.gpu_topology (DXGI + CfgMgr32 PnP, zero hardware calls)."""

from __future__ import annotations

import struct
from typing import Any

from engine.gpu_topology import (
    CR_NO_SUCH_DEVNODE,
    CR_NO_SUCH_VALUE,
    CR_SUCCESS,
    DEVICE_MICROSOFT_WARP,
    DXGI_ADAPTER_DESC1,
    DXGI_ADAPTER_FLAG_NONE,
    DXGI_ADAPTER_FLAG_REMOTE,
    DXGI_ADAPTER_FLAG_SOFTWARE,
    LUID,
    POWER_DEVICE_D0,
    POWER_DEVICE_D1,
    POWER_DEVICE_D2,
    POWER_DEVICE_D3,
    POWER_DEVICE_UNSPECIFIED,
    VENDOR_AMD,
    VENDOR_INTEL,
    VENDOR_MICROSOFT,
    VENDOR_NVIDIA,
    DevicePowerStateInfo,
    DxgiAdapterRecord,
    PciDevicePowerState,
    PnpDisplayDeviceRecord,
    PowerStateSemantics,
    correlate_dxgi_and_pnp,
    decode_cm_power_data,
    discover_gpu_topology,
    enumerate_dxgi_adapters,
    enumerate_pnp_display_devices,
    format_luid,
    identify_vendor,
    infer_gpu_role,
    parse_dxgi_adapter_desc1,
    parse_pci_hardware_id,
)


def _mk_cm_power_data(state_code: int, *, pd_size: int = 56, caps: int = 0x1B) -> bytes:
    buf = bytearray(max(pd_size, 12))
    struct.pack_into("<III", buf, 0, pd_size, state_code, caps)
    return bytes(buf)


def _mk_dxgi_desc1(
    *,
    description: str,
    vendor_id: int,
    device_id: int,
    subsys_id: int = 0,
    revision: int = 0,
    ded_vram_mb: int = 0,
    shared_sys_mb: int = 3909,
    luid_hi: int = 0,
    luid_lo: int = 0x1024E,
    flags: int = DXGI_ADAPTER_FLAG_NONE,
) -> DXGI_ADAPTER_DESC1:
    desc = DXGI_ADAPTER_DESC1()
    desc.Description = description
    desc.VendorId = vendor_id
    desc.DeviceId = device_id
    desc.SubSysId = subsys_id
    desc.Revision = revision
    desc.DedicatedVideoMemory = ded_vram_mb * 1024 * 1024
    desc.DedicatedSystemMemory = 0
    desc.SharedSystemMemory = shared_sys_mb * 1024 * 1024
    desc.AdapterLuid = LUID(LowPart=luid_lo, HighPart=luid_hi)
    desc.Flags = flags
    return desc


def _mk_pnp_record(
    *,
    instance_id: str,
    friendly_name: str,
    driver_version: str,
    power_state_code: int,
    pci_bus: int = 0,
    pci_device: int = 2,
    pci_function: int = 0,
) -> PnpDisplayDeviceRecord:
    ven, dev, subsys, rev = parse_pci_hardware_id(instance_id)
    return PnpDisplayDeviceRecord(
        instance_id=instance_id,
        friendly_name=friendly_name,
        driver_version=driver_version,
        location_info=f"PCI bus {pci_bus}, device {pci_device}, function {pci_function}",
        vendor_id=ven,
        device_id=dev,
        subsys_id=subsys,
        revision=rev,
        pci_bus=pci_bus,
        pci_device=pci_device,
        pci_function=pci_function,
        is_started=True,
        problem_code=0,
        power_state=decode_cm_power_data(_mk_cm_power_data(power_state_code)),
    )


def test_parse_dxgi_adapter_desc1_and_luid_formatting() -> None:
    intel_desc = _mk_dxgi_desc1(
        description="Intel(R) UHD Graphics",
        vendor_id=VENDOR_INTEL,
        device_id=0xA7A8,
        subsys_id=0x14A31043,
        revision=0x04,
        ded_vram_mb=128,
        shared_sys_mb=3909,
        luid_hi=0,
        luid_lo=0x0001024E,
        flags=DXGI_ADAPTER_FLAG_NONE,
    )
    intel = parse_dxgi_adapter_desc1(intel_desc, dxgi_index=0)
    assert intel.dxgi_index == 0
    assert intel.description == "Intel(R) UHD Graphics"
    assert intel.vendor_id == 0x8086
    assert intel.vendor_name == "Intel"
    assert intel.device_id == 0xA7A8
    assert intel.subsys_id == 0x14A31043
    assert intel.revision == 0x04
    assert intel.dedicated_vram_bytes == 128 * 1024 * 1024
    assert intel.adapter_luid == "luid_0x00000000_0x0001024e"
    assert intel.is_software is False
    assert intel.is_remote is False
    assert intel.gpu_role == "igpu"

    nvidia_desc = _mk_dxgi_desc1(
        description="NVIDIA GeForce RTX 4050 Laptop GPU",
        vendor_id=VENDOR_NVIDIA,
        device_id=0x28E1,
        subsys_id=0x14A31043,
        revision=0xA1,
        ded_vram_mb=5920,
        shared_sys_mb=3909,
        luid_hi=0,
        luid_lo=0x000119CC,
        flags=DXGI_ADAPTER_FLAG_NONE,
    )
    nvidia = parse_dxgi_adapter_desc1(nvidia_desc, dxgi_index=1)
    assert nvidia.vendor_id == 0x10DE
    assert nvidia.vendor_name == "NVIDIA"
    assert nvidia.adapter_luid == "luid_0x00000000_0x000119cc"
    assert nvidia.is_software is False
    assert nvidia.gpu_role == "dgpu"

    # LUID formatting edge cases: zero-padding and negative signed HighPart masked to 32-bit unsigned
    assert format_luid(0, 0x1A) == "luid_0x00000000_0x0000001a"
    assert format_luid(-1, 0xDEADBEEF) == "luid_0xffffffff_0xdeadbeef"


def test_vendor_identification_role_and_warp_exclusion() -> None:
    assert identify_vendor(VENDOR_INTEL) == "Intel"
    assert identify_vendor(VENDOR_NVIDIA) == "NVIDIA"
    assert identify_vendor(VENDOR_AMD) == "AMD"
    assert identify_vendor(VENDOR_MICROSOFT) == "Microsoft"
    assert identify_vendor(0x1234) == "Unknown (0x1234)"

    assert infer_gpu_role(VENDOR_INTEL, 128 * 1024 * 1024, False) == "igpu"
    assert infer_gpu_role(VENDOR_INTEL, 8 * 1024 * 1024 * 1024, False) == "dgpu"
    assert infer_gpu_role(VENDOR_NVIDIA, 6 * 1024 * 1024 * 1024, False) == "dgpu"
    assert infer_gpu_role(VENDOR_MICROSOFT, 0, True) == "software"

    # WARP flagged by DXGI_ADAPTER_FLAG_SOFTWARE
    warp_flagged = parse_dxgi_adapter_desc1(
        _mk_dxgi_desc1(
            description="Microsoft Basic Render Driver",
            vendor_id=VENDOR_MICROSOFT,
            device_id=DEVICE_MICROSOFT_WARP,
            flags=DXGI_ADAPTER_FLAG_SOFTWARE,
            luid_lo=0x11997,
        ),
        dxgi_index=2,
    )
    assert warp_flagged.is_software is True
    assert warp_flagged.gpu_role == "software"

    # WARP even if Flags=0 (defensive VEN=0x1414 DEV=0x008C check)
    warp_unflagged = parse_dxgi_adapter_desc1(
        _mk_dxgi_desc1(
            description="Microsoft Basic Render Driver",
            vendor_id=VENDOR_MICROSOFT,
            device_id=DEVICE_MICROSOFT_WARP,
            flags=DXGI_ADAPTER_FLAG_REMOTE,
            luid_lo=0x11998,
        ),
        dxgi_index=3,
    )
    assert warp_unflagged.is_software is True
    assert warp_unflagged.is_remote is True

    snap = correlate_dxgi_and_pnp([warp_flagged, warp_unflagged], [], exclude_software=True)
    assert snap.adapters == []
    assert len(snap.excluded_software_adapters) == 2


def test_decode_cm_power_data_states_and_non_live_semantics() -> None:
    expected = [
        (POWER_DEVICE_UNSPECIFIED, PciDevicePowerState.UNSPECIFIED),
        (POWER_DEVICE_D0, PciDevicePowerState.D0),
        (POWER_DEVICE_D1, PciDevicePowerState.D1),
        (POWER_DEVICE_D2, PciDevicePowerState.D2),
        (POWER_DEVICE_D3, PciDevicePowerState.D3),
        (99, PciDevicePowerState.UNKNOWN),
    ]
    for raw_code, exp_state in expected:
        info = decode_cm_power_data(_mk_cm_power_data(raw_code, caps=0x1B))
        assert info.reported_state == exp_state
        assert info.raw_code == raw_code
        assert info.capabilities_mask == 0x1B
        # CRITICAL: Must NEVER claim passive CM_POWER_DATA is live-verified
        assert info.semantics == PowerStateSemantics.PNP_MOST_RECENT_REPORTED
        assert info.is_live_verified is False
        assert "live_verified=False" in info.detail

    # Missing property / devnode -> UNAVAILABLE (not ERROR)
    unavail_val = decode_cm_power_data(None, error_code=CR_NO_SUCH_VALUE)
    assert unavail_val.reported_state == PciDevicePowerState.UNAVAILABLE
    assert unavail_val.semantics == PowerStateSemantics.UNAVAILABLE
    assert unavail_val.is_live_verified is False

    unavail_node = decode_cm_power_data(None, error_code=CR_NO_SUCH_DEVNODE)
    assert unavail_node.reported_state == PciDevicePowerState.UNAVAILABLE

    # Unexpected CfgMgr32 failure -> ERROR
    err_cr = decode_cm_power_data(None, error_code=0x0000001F)
    assert err_cr.reported_state == PciDevicePowerState.ERROR
    assert err_cr.semantics == PowerStateSemantics.ERROR
    assert err_cr.error_code == 0x1F

    # Truncated or malformed CM_POWER_DATA buffer -> ERROR
    trunc = decode_cm_power_data(b"\x38\x00\x00")
    assert trunc.reported_state == PciDevicePowerState.ERROR
    bad_size = decode_cm_power_data(struct.pack("<II", 4, POWER_DEVICE_D0))
    assert bad_size.reported_state == PciDevicePowerState.ERROR


def test_correlate_dxgi_and_pnp_exact_fallback_and_unmatched() -> None:
    intel_dxgi = parse_dxgi_adapter_desc1(
        _mk_dxgi_desc1(
            description="Intel(R) UHD Graphics",
            vendor_id=VENDOR_INTEL,
            device_id=0xA7A8,
            subsys_id=0x14A31043,
            revision=0x04,
            ded_vram_mb=128,
            luid_lo=0x1024E,
        ),
        dxgi_index=0,
    )
    nvidia_dxgi = parse_dxgi_adapter_desc1(
        _mk_dxgi_desc1(
            description="NVIDIA GeForce RTX 4050 Laptop GPU",
            vendor_id=VENDOR_NVIDIA,
            device_id=0x28E1,
            subsys_id=0x14A31043,
            revision=0xA1,
            ded_vram_mb=5920,
            luid_lo=0x119CC,
        ),
        dxgi_index=1,
    )
    orphan_dxgi = parse_dxgi_adapter_desc1(
        _mk_dxgi_desc1(
            description="Orphan External GPU",
            vendor_id=VENDOR_AMD,
            device_id=0x73DF,
            subsys_id=0x00000000,
            revision=0x01,
            ded_vram_mb=8192,
            luid_lo=0x22222,
        ),
        dxgi_index=2,
    )
    warp_dxgi = parse_dxgi_adapter_desc1(
        _mk_dxgi_desc1(
            description="Microsoft Basic Render Driver",
            vendor_id=VENDOR_MICROSOFT,
            device_id=DEVICE_MICROSOFT_WARP,
            flags=DXGI_ADAPTER_FLAG_SOFTWARE,
            luid_lo=0x11997,
        ),
        dxgi_index=3,
    )

    pnp_intel = _mk_pnp_record(
        instance_id=r"PCI\VEN_8086&DEV_A7A8&SUBSYS_14A31043&REV_04\3&11583659&0&10",
        friendly_name="Intel(R) UHD Graphics",
        driver_version="32.0.101.6790",
        power_state_code=POWER_DEVICE_D0,
        pci_bus=0,
        pci_device=2,
        pci_function=0,
    )
    pnp_nvidia = _mk_pnp_record(
        instance_id=r"PCI\VEN_10DE&DEV_28E1&SUBSYS_14A31043&REV_A1\4&14A10B37&0&0008",
        friendly_name="NVIDIA GeForce RTX 4050 Laptop GPU",
        driver_version="32.0.16.2140",
        power_state_code=POWER_DEVICE_D3,
        pci_bus=1,
        pci_device=0,
        pci_function=0,
    )
    pnp_extra = _mk_pnp_record(
        instance_id=r"PCI\VEN_1002&DEV_1638&SUBSYS_11112222&REV_C5\4&AAA&0&0000",
        friendly_name="Disabled Extra Display",
        driver_version="1.0.0.0",
        power_state_code=POWER_DEVICE_D3,
    )

    snap = correlate_dxgi_and_pnp(
        [intel_dxgi, nvidia_dxgi, orphan_dxgi, warp_dxgi],
        [pnp_nvidia, pnp_intel, pnp_extra],
        exclude_software=True,
    )
    assert len(snap.excluded_software_adapters) == 1
    assert len(snap.adapters) == 3

    a_intel, a_nvidia, a_orphan = snap.adapters
    assert a_intel.pnp_matched is True
    assert a_intel.match_confidence == "exact_pci_4tuple"
    assert a_intel.driver_version == "32.0.101.6790"
    assert a_intel.power_state.reported_state == PciDevicePowerState.D0
    assert a_intel.power_state.is_live_verified is False

    assert a_nvidia.pnp_matched is True
    assert a_nvidia.match_confidence == "exact_pci_4tuple"
    assert a_nvidia.driver_version == "32.0.16.2140"
    assert a_nvidia.power_state.reported_state == PciDevicePowerState.D3
    assert a_nvidia.power_state.semantics == PowerStateSemantics.PNP_MOST_RECENT_REPORTED
    assert a_nvidia.power_state.is_live_verified is False

    # Missing PnP device -> explicit unmatched status + warning
    assert a_orphan.pnp_matched is False
    assert a_orphan.pnp is None
    assert a_orphan.match_confidence == "unmatched"
    assert a_orphan.power_state.reported_state == PciDevicePowerState.UNAVAILABLE
    assert any("no_pnp_match_for_dxgi" in w for w in snap.warnings)

    # Unclaimed PnP device surfaced explicitly
    assert len(snap.unmatched_pnp_devices) == 1
    assert snap.unmatched_pnp_devices[0].friendly_name == "Disabled Extra Display"


def test_parse_pci_hardware_id_variants() -> None:
    assert parse_pci_hardware_id(
        r"PCI\VEN_10DE&DEV_28E1&SUBSYS_14A31043&REV_A1\4&14A10B37&0&0008"
    ) == (0x10DE, 0x28E1, 0x14A31043, 0xA1)
    assert parse_pci_hardware_id(r"PCI\VEN_8086&DEV_A7A8") == (0x8086, 0xA7A8, None, None)
    assert parse_pci_hardware_id("ROOT\\BASICDISPLAY\\0000") == (None, None, None, None)


def test_win32_api_failures_handled_explicitly() -> None:
    # 1. DXGI CreateDXGIFactory1 returns E_FAIL (0x80004005)
    class _FailFactoryFn:
        def __init__(self) -> None:
            self.argtypes: list[Any] = []
            self.restype: Any = None

        def __call__(self, _iid: Any, _out: Any) -> int:
            return -2147467259  # 0x80004005

    class _FailDxgi:
        def __init__(self) -> None:
            self.CreateDXGIFactory1 = _FailFactoryFn()

    ads, errs = enumerate_dxgi_adapters(dxgi_dll=_FailDxgi())
    assert ads == []
    assert any("0x80004005" in e for e in errs)

    # 2. CfgMgr32 CM_Get_Device_ID_List_SizeW returns CR_FAILURE (0x13)
    class _CmFn:
        def __init__(self, rc: int) -> None:
            self.argtypes: list[Any] = []
            self.restype: Any = None
            self._rc = rc

        def __call__(self, *_args: Any) -> int:
            return self._rc

    class _FailCfgMgr:
        def __init__(self) -> None:
            self.CM_Get_Device_ID_List_SizeW = _CmFn(0x13)
            self.CM_Get_Device_ID_ListW = _CmFn(CR_SUCCESS)
            self.CM_Locate_DevNodeW = _CmFn(CR_SUCCESS)
            self.CM_Get_DevNode_Status = _CmFn(CR_SUCCESS)
            self.CM_Get_DevNode_PropertyW = _CmFn(CR_SUCCESS)

    pnp_devs, pnp_errs = enumerate_pnp_display_devices(cfgmgr32_dll=_FailCfgMgr())
    assert pnp_devs == []
    assert any("0x00000013" in e for e in pnp_errs)

    # 3. Missing export on DLL surfaces cleanly in errors
    ads2, errs2 = enumerate_dxgi_adapters(dxgi_dll=object())
    assert ads2 == []
    assert any("dxgi_missing_export" in e for e in errs2)

    pnp2, perrs2 = enumerate_pnp_display_devices(cfgmgr32_dll=object())
    assert pnp2 == []
    assert any("cfgmgr32_missing_export" in e for e in perrs2)

    # 4. discover_gpu_topology propagates errors from injected enumerators cleanly
    sample_dxgi: list[DxgiAdapterRecord] = []
    snap = discover_gpu_topology(
        dxgi_enumerator=lambda: (sample_dxgi, ["dxgi_err_1"]),
        pnp_enumerator=lambda: ([], ["pnp_err_1"]),
    )
    assert snap.adapters == []
    assert snap.errors == ["dxgi_err_1", "pnp_err_1"]
    assert isinstance(
        DevicePowerStateInfo(PciDevicePowerState.UNAVAILABLE, PowerStateSemantics.UNAVAILABLE),
        DevicePowerStateInfo,
    )
