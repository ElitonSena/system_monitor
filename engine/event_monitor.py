"""Native Windows Event Log and Boot Monitor via wevtapi.dll (ctypes).

Strictly uses native Windows Event Log APIs (EvtQuery / EvtNext / EvtRender / EvtCancel /
EvtOpenLog / EvtGetLogInfo / EvtClose):
- Zero PowerShell, zero wevtutil, zero external subprocesses, zero log file polling.
- Never fabricates events or assumes root cause for unexpected shutdowns (e.g. Event ID 41 / 6008).
- Explicitly differentiates event timestamp, collection timestamp, and persistence timestamp.
- Distinguishes empty query results from access denied / channel missing / cancelled / stalled.
- Non-blocking single-flight background polling (at most one active Future, zero task pile-up)
  with cooperative EvtCancel on timeout and honest stall reporting if native call blocks.
- Detects Event Log channel clears/resets via EvtGetLogInfo and resets in-memory cursor.
- Separates SCM service errors into monitor, core Windows, and third-party configurable categories.
"""

from __future__ import annotations

import ctypes
import datetime
import json
import logging
import threading
import time
import xml.etree.ElementTree as ET
from concurrent.futures import Future, ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeoutError
from dataclasses import dataclass, field
from typing import Protocol

from engine.database import format_utc_from_ns
from shared.constants import DataProvenance
from shared.models import SystemEventRecord

logger = logging.getLogger("wsm.eventlog")

# wevtapi.dll flags & Win32 error codes
EVT_QUERY_CHANNEL_PATH = 0x1
EVT_QUERY_REVERSE_DIRECTION = 0x200
EVT_OPEN_CHANNEL_PATH = 0x1
EVT_RENDER_EVENT_XML = 1

# EVT_LOG_PROPERTY_ID (winevt.h)
EVT_LOG_CREATION_TIME = 0
EVT_LOG_OLDEST_RECORD_NUMBER = 4
EVT_LOG_NUMBER_OF_LOG_RECORDS = 5

ERROR_ACCESS_DENIED = 5
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_NO_MORE_ITEMS = 259
ERROR_CANCELLED = 1223
ERROR_TIMEOUT = 1460
ERROR_EVT_CHANNEL_NOT_FOUND = 15007

# Level mapping per Windows Event Log schema
EVENT_LEVEL_MAP: dict[int, str] = {
    0: "INFO",
    1: "CRITICAL",
    2: "ERROR",
    3: "WARNING",
    4: "INFO",
    5: "VERBOSE",
}

# Monitored channels and XPath filters (server-side filtered by Windows Event Log service)
SYSTEM_CHANNEL = "System"
DIAG_PERF_CHANNEL = "Microsoft-Windows-Diagnostics-Performance/Operational"

SYSTEM_XPATH_QUERY = (
    "*[System["
    "(Provider[@Name='Microsoft-Windows-Kernel-General'] and (EventID=12 or EventID=13)) or "
    "(Provider[@Name='Microsoft-Windows-Kernel-Power'] and "
    "(EventID=41 or EventID=42 or EventID=107 or EventID=507)) or "
    "(Provider[@Name='Microsoft-Windows-Power-Troubleshooter'] and EventID=1) or "
    "(Provider[@Name='EventLog'] and (EventID=6005 or EventID=6006 or EventID=6008)) or "
    "(Provider[@Name='Microsoft-Windows-Eventlog'] and EventID=104) or "
    "(Provider[@Name='User32'] and EventID=1074) or "
    "(Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting'] and EventID=1001) or "
    "(Provider[@Name='BugCheck'] and EventID=1001) or "
    "(Provider[@Name='Service Control Manager'] and "
    "(EventID=7000 or EventID=7001 or EventID=7023 or EventID=7024 or "
    "EventID=7031 or EventID=7034 or EventID=7036 or EventID=7040))"
    "]]"
)

DIAG_PERF_XPATH_QUERY = (
    "*[System["
    "Provider[@Name='Microsoft-Windows-Diagnostics-Performance'] and "
    "(EventID=100 or EventID=200)"
    "]]"
)

DEFAULT_MONITOR_SERVICES: tuple[str, ...] = (
    "windowssystemmonitor",
    "monitorengine",
)

# Configurable baseline of essential Windows core services (matched case-insensitively by name/prefix)
DEFAULT_CORE_WINDOWS_SERVICES: tuple[str, ...] = (
    "eventlog",
    "windows event log",
    "rpcss",
    "remote procedure call",
    "dcomlaunch",
    "winlogon",
    "lsm",
    "samss",
    "plugplay",
    "power",
    "bfe",
    "base filtering engine",
    "mpssvc",
    "windows defender firewall",
    "windefend",
    "microsoft defender antivirus",
    "dhcp",
    "dnscache",
    "schedule",
    "task scheduler",
    "profsvc",
    "user profile service",
    "cryptsvc",
    "wuauserv",
    "windows update",
    "trustedinstaller",
    "winmgmt",
    "windows management instrumentation",
    "brokerinfrastructure",
    "systemeventsbroker",
    "netman",
    "nsi",
    "w32time",
)


class _EvtVariantValue(ctypes.Union):
    _fields_ = [
        ("UInt64Val", ctypes.c_uint64),
        ("Int64Val", ctypes.c_int64),
        ("FileTimeVal", ctypes.c_uint64),
    ]


class _EvtVariant(ctypes.Structure):
    _fields_ = [
        ("Val", _EvtVariantValue),
        ("Count", ctypes.c_uint32),
        ("Type", ctypes.c_uint32),
    ]


@dataclass(slots=True)
class ChannelLogInfo:
    channel: str
    creation_filetime: int | None = None
    oldest_record_number: int | None = None
    newest_record_number: int | None = None
    record_count: int | None = None

    @property
    def current_max_record_id(self) -> int | None:
        """Exact highest EventRecordID in channel (avoids oldest+count bug on circular logs)."""
        if self.record_count == 0:
            return 0
        return self.newest_record_number


@dataclass(slots=True)
class ChannelQueryStatus:
    channel: str
    # "ok", "empty", "access_denied", "channel_not_found", "timeout",
    # "cancelled", "stalled_waiting_native", "backoff_skipped", "read_error"
    status: str
    events_found: int = 0
    win32_error: int = 0
    detail: str = ""
    log_cleared_detected: bool = False


@dataclass(slots=True)
class EventCollectionResult:
    collected_utc: str
    events: list[SystemEventRecord] = field(default_factory=list)
    channel_statuses: list[ChannelQueryStatus] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class ScmClassificationConfig:
    monitor_services: tuple[str, ...] = DEFAULT_MONITOR_SERVICES
    core_windows_services: tuple[str, ...] = DEFAULT_CORE_WINDOWS_SERVICES


class EventLogReader(Protocol):
    """Abstraction over wevtapi.dll for deterministic unit testing."""

    def query_channel_xml(
        self,
        channel: str,
        xpath: str,
        max_events: int,
        timeout_ms: int,
    ) -> tuple[list[str], ChannelQueryStatus]: ...

    def get_channel_log_info(self, channel: str) -> ChannelLogInfo | None: ...

    def cancel_active_query(self) -> bool: ...


class Win32WevtApiReader:
    """Direct ctypes reader over native wevtapi.dll with cooperative EvtCancel support."""

    def __init__(self) -> None:
        self._wevt = ctypes.WinDLL("wevtapi", use_last_error=True)
        self._configure_signatures()
        self._handle_lock = threading.Lock()
        self._active_query_handle: int | None = None

    def _configure_signatures(self) -> None:
        self._wevt.EvtQuery.argtypes = [
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_uint32,
        ]
        self._wevt.EvtQuery.restype = ctypes.c_void_p

        self._wevt.EvtNext.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        self._wevt.EvtNext.restype = ctypes.c_int

        self._wevt.EvtRender.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.POINTER(ctypes.c_uint32),
        ]
        self._wevt.EvtRender.restype = ctypes.c_int

        self._wevt.EvtCancel.argtypes = [ctypes.c_void_p]
        self._wevt.EvtCancel.restype = ctypes.c_int

        self._wevt.EvtOpenLog.argtypes = [
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.c_uint32,
        ]
        self._wevt.EvtOpenLog.restype = ctypes.c_void_p

        self._wevt.EvtGetLogInfo.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        self._wevt.EvtGetLogInfo.restype = ctypes.c_int

        self._wevt.EvtClose.argtypes = [ctypes.c_void_p]
        self._wevt.EvtClose.restype = ctypes.c_int

    def cancel_active_query(self) -> bool:
        """Issue native EvtCancel on the active query handle if one exists.

        Returns True only when EvtCancel was actually dispatched to an active handle.
        Does NOT guarantee immediate termination if a call is blocked before handle creation.
        """
        with self._handle_lock:
            handle = self._active_query_handle
        if not handle:
            return False
        try:
            return bool(self._wevt.EvtCancel(ctypes.c_void_p(handle)))
        except Exception:
            return False

    def _read_log_uint64_prop(self, log_handle: int, prop_id: int) -> int | None:
        variant = _EvtVariant()
        used = ctypes.c_uint32(0)
        ok = self._wevt.EvtGetLogInfo(
            ctypes.c_void_p(log_handle),
            prop_id,
            ctypes.sizeof(variant),
            ctypes.byref(variant),
            ctypes.byref(used),
        )
        if not ok:
            return None
        return int(variant.Val.UInt64Val)

    def _query_newest_record_id(self, channel: str) -> int | None:
        """Read the exact newest EventRecordID in a channel via a 1-item reverse EvtQuery."""
        xmls, st = self.query_channel_xml(channel, "*", max_events=1, timeout_ms=500)
        if not xmls or st.status != "ok":
            return None
        try:
            root = ET.fromstring(xmls[0])
            for child in root:
                if _strip_ns(child.tag) == "System":
                    for sub in child:
                        if _strip_ns(sub.tag) == "EventRecordID" and sub.text:
                            return int(sub.text.strip())
        except (ET.ParseError, ValueError):
            return None
        return None

    def get_channel_log_info(self, channel: str) -> ChannelLogInfo | None:
        """Read channel metadata (creation time, oldest, newest RecordID, count) via wevtapi.dll."""
        h_log = self._wevt.EvtOpenLog(None, channel, EVT_OPEN_CHANNEL_PATH)
        if not h_log:
            return None
        try:
            creation = self._read_log_uint64_prop(int(h_log), EVT_LOG_CREATION_TIME)
            oldest = self._read_log_uint64_prop(int(h_log), EVT_LOG_OLDEST_RECORD_NUMBER)
            count = self._read_log_uint64_prop(int(h_log), EVT_LOG_NUMBER_OF_LOG_RECORDS)
        finally:
            self._wevt.EvtClose(ctypes.c_void_p(h_log))

        newest = 0 if count == 0 else self._query_newest_record_id(channel)
        return ChannelLogInfo(
            channel=channel,
            creation_filetime=creation,
            oldest_record_number=oldest,
            newest_record_number=newest,
            record_count=count,
        )

    def _render_event_xml(self, event_handle: int) -> str | None:
        buf_size = 8192
        buf = ctypes.create_unicode_buffer(buf_size // 2)
        buf_used = ctypes.c_uint32(0)
        prop_count = ctypes.c_uint32(0)

        ok = self._wevt.EvtRender(
            None,
            ctypes.c_void_p(event_handle),
            EVT_RENDER_EVENT_XML,
            buf_size,
            buf,
            ctypes.byref(buf_used),
            ctypes.byref(prop_count),
        )
        if not ok:
            err = ctypes.get_last_error()
            if err == ERROR_INSUFFICIENT_BUFFER and 0 < buf_used.value <= 262144:
                buf_size = int(buf_used.value) + 4
                buf = ctypes.create_unicode_buffer(buf_size // 2)
                ok = self._wevt.EvtRender(
                    None,
                    ctypes.c_void_p(event_handle),
                    EVT_RENDER_EVENT_XML,
                    buf_size,
                    buf,
                    ctypes.byref(buf_used),
                    ctypes.byref(prop_count),
                )
        if not ok:
            return None
        return buf.value

    def query_channel_xml(
        self,
        channel: str,
        xpath: str,
        max_events: int = 200,
        timeout_ms: int = 1000,
    ) -> tuple[list[str], ChannelQueryStatus]:
        flags = EVT_QUERY_CHANNEL_PATH | EVT_QUERY_REVERSE_DIRECTION
        query_handle = self._wevt.EvtQuery(None, channel, xpath, flags)
        if not query_handle:
            err = int(ctypes.get_last_error())
            if err == ERROR_ACCESS_DENIED:
                return [], ChannelQueryStatus(
                    channel=channel,
                    status="access_denied",
                    win32_error=err,
                    detail="EvtQuery returned ERROR_ACCESS_DENIED (5)",
                )
            if err == ERROR_EVT_CHANNEL_NOT_FOUND:
                return [], ChannelQueryStatus(
                    channel=channel,
                    status="channel_not_found",
                    win32_error=err,
                    detail="EvtQuery returned ERROR_EVT_CHANNEL_NOT_FOUND (15007)",
                )
            return [], ChannelQueryStatus(
                channel=channel,
                status="read_error",
                win32_error=err,
                detail=f"EvtQuery failed with win32_error={err}",
            )

        with self._handle_lock:
            self._active_query_handle = int(query_handle)

        xml_items: list[str] = []
        batch_size = min(32, max(1, max_events))
        handle_arr = (ctypes.c_void_p * batch_size)()
        returned = ctypes.c_uint32(0)

        try:
            while len(xml_items) < max_events:
                to_fetch = min(batch_size, max_events - len(xml_items))
                returned.value = 0
                ok = self._wevt.EvtNext(
                    ctypes.c_void_p(query_handle),
                    to_fetch,
                    handle_arr,
                    timeout_ms,
                    0,
                    ctypes.byref(returned),
                )
                err = 0 if ok else int(ctypes.get_last_error())
                count = int(returned.value)

                for i in range(count):
                    h_evt = handle_arr[i]
                    if not h_evt:
                        continue
                    try:
                        xml_str = self._render_event_xml(int(h_evt))
                        if xml_str:
                            xml_items.append(xml_str)
                    finally:
                        self._wevt.EvtClose(ctypes.c_void_p(h_evt))
                        handle_arr[i] = None

                if not ok:
                    if err == ERROR_NO_MORE_ITEMS:
                        break
                    if err == ERROR_CANCELLED:
                        return xml_items, ChannelQueryStatus(
                            channel=channel,
                            status="cancelled",
                            events_found=len(xml_items),
                            win32_error=err,
                            detail="EvtNext cancelled via EvtCancel (ERROR_CANCELLED)",
                        )
                    if err == ERROR_TIMEOUT:
                        return xml_items, ChannelQueryStatus(
                            channel=channel,
                            status="timeout",
                            events_found=len(xml_items),
                            win32_error=err,
                            detail=f"EvtNext timed out after {timeout_ms} ms",
                        )
                    return xml_items, ChannelQueryStatus(
                        channel=channel,
                        status="read_error",
                        events_found=len(xml_items),
                        win32_error=err,
                        detail=f"EvtNext failed with win32_error={err}",
                    )

                if count == 0:
                    break
        finally:
            with self._handle_lock:
                self._active_query_handle = None
            self._wevt.EvtClose(ctypes.c_void_p(query_handle))

        status_label = "ok" if xml_items else "empty"
        return xml_items, ChannelQueryStatus(
            channel=channel,
            status=status_label,
            events_found=len(xml_items),
            win32_error=0,
            detail="No matching events in queried window" if not xml_items else "",
        )


def parse_windows_iso_to_ns(iso_str: str) -> tuple[str, int]:
    """Parse Windows Event Log SystemTime ISO-8601 UTC timestamp to (utc_iso, epoch_ns)."""
    cleaned = iso_str.strip()
    if not cleaned:
        now_ns = time.time_ns()
        return format_utc_from_ns(now_ns), now_ns

    base = cleaned[:-1] if cleaned.endswith("Z") else cleaned
    extra_ns = 0
    if "." in base:
        head, frac = base.split(".", 1)
        frac_digits = "".join(ch for ch in frac if ch.isdigit())
        frac_9 = (frac_digits + "000000000")[:9]
        us = frac_9[:6]
        extra_ns = int(frac_9[6:9])
        dt = datetime.datetime.fromisoformat(f"{head}.{us}+00:00")
    else:
        dt = datetime.datetime.fromisoformat(f"{base}+00:00")

    epoch_ns = int(dt.timestamp() * 1_000_000) * 1000 + extra_ns
    return format_utc_from_ns(epoch_ns), epoch_ns


def _strip_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def classify_scm_service_scope(
    service_name: str,
    scm_config: ScmClassificationConfig = ScmClassificationConfig(),
) -> str:
    """Classify a Service Control Manager service into monitor, windows_core, or third_party."""
    low = service_name.strip().lower()
    if not low:
        return "third_party"
    if any(k.lower() in low for k in scm_config.monitor_services if k):
        return "monitor"
    for core in scm_config.core_windows_services:
        c_low = core.strip().lower()
        if not c_low:
            continue
        if low == c_low or low.startswith(f"{c_low} ") or c_low in low:
            return "windows_core"
    return "third_party"


def classify_event(
    provider: str,
    event_id: int,
    event_data: dict[str, str],
    raw_level: str = "INFO",
    scm_config: ScmClassificationConfig = ScmClassificationConfig(),
) -> tuple[str, str, str, str | None, bool]:
    """Return (category, neutral_description, effective_level, service_scope, should_keep).

    - Never claims a definitive root cause for unexpected shutdowns (e.g. Event ID 41 or 6008).
    - Separates SCM events into monitor, core Windows, and third-party services so third-party
      service errors are never misclassified as critical OS failures.
    """
    if provider == "Microsoft-Windows-Kernel-General":
        if event_id == 12:
            return "boot", "Windows kernel started (Event ID 12)", raw_level, None, True
        if event_id == 13:
            return (
                "shutdown",
                "Windows kernel shutting down normally (Event ID 13)",
                raw_level,
                None,
                True,
            )

    if provider == "Microsoft-Windows-Kernel-Power":
        if event_id == 41:
            bugcheck = event_data.get("BugcheckCode", "unknown")
            return (
                "unexpected_shutdown",
                (
                    "System rebooted without a clean shutdown first (Kernel-Power 41; "
                    f"BugcheckCode={bugcheck}; root cause not assumed from Event ID alone)"
                ),
                raw_level,
                None,
                True,
            )
        if event_id == 42:
            reason = event_data.get("Reason", "")
            suffix = f" (Reason={reason})" if reason else ""
            return "sleep", f"System entering sleep/standby{suffix}", raw_level, None, True
        if event_id in (107, 507):
            return (
                "resume",
                f"System resumed from sleep/Modern Standby (Event ID {event_id})",
                raw_level,
                None,
                True,
            )

    if provider == "Microsoft-Windows-Power-Troubleshooter" and event_id == 1:
        wake_src = event_data.get("WakeSourceText") or event_data.get("WakeSourceType") or "unknown"
        return (
            "resume",
            f"System resumed from low-power state (WakeSource={wake_src})",
            raw_level,
            None,
            True,
        )

    if provider == "EventLog":
        if event_id == 6005:
            return (
                "eventlog_start",
                "Windows Event Log service started (boot indicator)",
                raw_level,
                None,
                True,
            )
        if event_id == 6006:
            return (
                "eventlog_stop",
                "Windows Event Log service stopped (clean shutdown indicator)",
                raw_level,
                None,
                True,
            )
        if event_id == 6008:
            return (
                "unexpected_shutdown",
                "Previous system shutdown was unexpected (EventLog 6008; cause not inferred)",
                raw_level,
                None,
                True,
            )

    if provider == "Microsoft-Windows-Eventlog" and event_id == 104:
        cleared_ch = event_data.get("Channel", "unknown")
        return (
            "eventlog_cleared",
            f"Windows Event Log channel cleared ({cleared_ch}; Record IDs may reset)",
            "WARNING",
            None,
            True,
        )

    if provider == "User32" and event_id == 1074:
        action = event_data.get("param5") or event_data.get("Action") or "shutdown/restart"
        proc = event_data.get("param1") or event_data.get("Process") or "unknown"
        reason = event_data.get("param3") or event_data.get("Reason") or ""
        cat = "restart" if "restart" in action.lower() or "reinic" in action.lower() else "shutdown"
        return (
            cat,
            f"Planned {action} initiated by {proc}" + (f" ({reason})" if reason else ""),
            raw_level,
            None,
            True,
        )

    if provider in ("BugCheck", "Microsoft-Windows-WER-SystemErrorReporting") and event_id == 1001:
        param1 = event_data.get("param1", "")
        return (
            "critical_system_error",
            f"System BugCheck/error report recorded (Event ID 1001) {param1}".strip(),
            "CRITICAL",
            None,
            True,
        )

    if provider == "Service Control Manager":
        svc_name = event_data.get("param1", "")
        scope = classify_scm_service_scope(svc_name, scm_config)
        if event_id in (7036, 7040):
            if scope != "monitor":
                return "service_lifecycle", "", raw_level, scope, False
            state = event_data.get("param2", "")
            return (
                "monitor_service_lifecycle",
                f"Monitor service '{svc_name}' transitioned state ({state or event_id})",
                "INFO",
                scope,
                True,
            )
        if event_id in (7000, 7001, 7023, 7024, 7031, 7034):
            if scope == "monitor":
                return (
                    "monitor_service_error",
                    f"Monitor service '{svc_name or 'unknown'}' SCM event {event_id}",
                    "ERROR",
                    scope,
                    True,
                )
            if scope == "windows_core":
                return (
                    "core_windows_service_error",
                    f"Core Windows service '{svc_name}' SCM event {event_id}",
                    "ERROR",
                    scope,
                    True,
                )
            # Third-party/optional service errors are NEVER escalated as critical OS failures
            return (
                "third_party_service_error",
                f"Third-party/optional service '{svc_name or 'unknown'}' SCM event {event_id}",
                "WARNING",
                scope,
                True,
            )

    if provider == "Microsoft-Windows-Diagnostics-Performance":
        if event_id == 100:
            boot_ms = event_data.get("BootTime", "unknown")
            return (
                "boot_performance",
                f"Windows boot completed (BootTime={boot_ms} ms)",
                raw_level,
                None,
                True,
            )
        if event_id == 200:
            shut_ms = event_data.get("ShutdownTime", "unknown")
            return (
                "shutdown_performance",
                f"Windows shutdown completed (ShutdownTime={shut_ms} ms)",
                raw_level,
                None,
                True,
            )

    return "system_event", f"{provider} Event ID {event_id}", raw_level, None, True


def parse_event_xml(
    xml_str: str,
    collected_utc: str,
    scm_config: ScmClassificationConfig = ScmClassificationConfig(),
) -> SystemEventRecord | None:
    """Parse a Windows Event XML string into a normalized SystemEventRecord."""
    try:
        root = ET.fromstring(xml_str)
    except ET.ParseError:
        return None

    system_el = None
    event_data_el = None
    for child in root:
        name = _strip_ns(child.tag)
        if name == "System":
            system_el = child
        elif name == "EventData":
            event_data_el = child

    if system_el is None:
        return None

    provider = ""
    event_id: int | None = None
    record_id: int | None = None
    channel = ""
    level_num = 4
    system_time = ""

    for child in system_el:
        tag = _strip_ns(child.tag)
        if tag == "Provider":
            provider = str(child.attrib.get("Name") or "")
        elif tag == "EventID" and child.text:
            try:
                event_id = int(child.text.strip())
            except ValueError:
                return None
        elif tag == "EventRecordID" and child.text:
            try:
                record_id = int(child.text.strip())
            except ValueError:
                return None
        elif tag == "Channel" and child.text:
            channel = child.text.strip()
        elif tag == "Level" and child.text:
            try:
                level_num = int(child.text.strip())
            except ValueError:
                level_num = 4
        elif tag == "TimeCreated":
            system_time = str(child.attrib.get("SystemTime") or "")

    if not provider or event_id is None or record_id is None or not channel:
        return None

    event_data: dict[str, str] = {}
    if event_data_el is not None:
        unnamed_idx = 1
        for data_el in event_data_el:
            if _strip_ns(data_el.tag) != "Data":
                continue
            key = data_el.attrib.get("Name") or f"param{unnamed_idx}"
            unnamed_idx += 1
            val = (data_el.text or "").strip()
            if val:
                event_data[key] = val[:200]

    raw_level = EVENT_LEVEL_MAP.get(level_num, "INFO")
    category, description, effective_level, service_scope, should_keep = classify_event(
        provider, event_id, event_data, raw_level=raw_level, scm_config=scm_config
    )
    if not should_keep:
        return None

    event_utc, event_ns = parse_windows_iso_to_ns(system_time)

    meta_payload: dict[str, object] = {
        "event_time_utc": event_utc,
        "collected_utc": collected_utc,
        "raw_level": raw_level,
        "event_data": event_data,
    }
    if service_scope is not None:
        meta_payload["service_scope"] = service_scope

    return SystemEventRecord(
        timestamp_utc=event_utc,
        timestamp_ns=event_ns,
        channel=channel,
        provider_name=provider,
        event_id=event_id,
        event_record_id=record_id,
        category=category,
        level=effective_level,
        description=description,
        raw_excerpt=json.dumps(meta_payload, ensure_ascii=False, separators=(",", ":")),
        provenance=DataProvenance.EVENT_LOG_RECONSTRUCTED,
    )


def build_channel_xpath(base_xpath: str, min_record_id: int | None, lookback_ms: int | None) -> str:
    """Attach optional incremental EventRecordID or lookback time filter to base XPath."""
    conditions: list[str] = []
    if min_record_id is not None and min_record_id > 0:
        conditions.append(f"EventRecordID > {int(min_record_id)}")
    elif lookback_ms is not None and lookback_ms > 0:
        conditions.append(f"TimeCreated[timediff(@SystemTime) <= {int(lookback_ms)}]")

    if not conditions:
        return base_xpath

    assert base_xpath.startswith("*[System[") and base_xpath.endswith("]]")
    inner = base_xpath[len("*[System[") : -2]
    extra = " and ".join(conditions)
    return f"*[System[({inner}) and {extra}]]"


class EventLogMonitor:
    """Non-blocking Windows Event Log monitor with single-flight guard, EvtCancel, and log-clear detection."""

    def __init__(
        self,
        enabled: bool = True,
        lookback_days: int = 7,
        max_events_per_channel: int = 200,
        poll_interval_seconds: float = 60.0,
        query_timeout_seconds: float = 3.0,
        channel_backoff_seconds: float = 180.0,
        reader: EventLogReader | None = None,
        initial_cursors: dict[str, int] | None = None,
        scm_config: ScmClassificationConfig | None = None,
    ) -> None:
        self.enabled = enabled
        self.lookback_days = max(1, int(lookback_days))
        self.max_events_per_channel = max(10, int(max_events_per_channel))
        self.poll_interval_seconds = max(5.0, float(poll_interval_seconds))
        self.query_timeout_seconds = max(0.5, float(query_timeout_seconds))
        self.channel_backoff_seconds = max(10.0, float(channel_backoff_seconds))
        self.scm_config = scm_config or ScmClassificationConfig()
        self._reader: EventLogReader = reader or Win32WevtApiReader()

        self._lock = threading.RLock()
        self._cursors: dict[str, int] = dict(initial_cursors or {})
        self._channel_backoff_until: dict[str, float] = {}
        self._last_poll_mono = 0.0
        self._executor: ThreadPoolExecutor | None = None
        self._inflight: Future[EventCollectionResult] | None = None
        self._inflight_started_mono: float = 0.0
        self._inflight_cancel_attempted: bool = False
        self.inflight_stalled: bool = False
        self.last_statuses: list[ChannelQueryStatus] = []

    def initialize(self, initial_cursors: dict[str, int] | None = None) -> None:
        if not self.enabled:
            return
        with self._lock:
            if initial_cursors:
                self._cursors.update(initial_cursors)
            if self._executor is None:
                self._executor = ThreadPoolExecutor(
                    max_workers=1, thread_name_prefix="wsm-eventlog"
                )

    def shutdown(self) -> None:
        with self._lock:
            if self._inflight is not None and not self._inflight.done():
                self._reader.cancel_active_query()
            if self._executor is not None:
                self._executor.shutdown(wait=False, cancel_futures=True)
                self._executor = None
            self._inflight = None
            self._inflight_started_mono = 0.0
            self._inflight_cancel_attempted = False
            self.inflight_stalled = False

    def _detect_channel_clear_and_adjust_cursor(
        self, channel: str, min_rec_id: int | None
    ) -> tuple[int | None, bool]:
        """Detect if a channel was cleared (Record IDs reset below stored cursor)."""
        if min_rec_id is None or min_rec_id <= 0:
            return min_rec_id, False

        log_info = self._reader.get_channel_log_info(channel)
        if log_info is None:
            return min_rec_id, False

        current_max = log_info.current_max_record_id
        if current_max is not None and current_max < min_rec_id:
            logger.warning(
                "EventLog channel '%s' appears cleared/reset (stored_cursor=%d > current_max=%d); "
                "resetting in-memory cursor to 0",
                channel,
                min_rec_id,
                current_max,
            )
            with self._lock:
                self._cursors[channel] = 0
            return None, True

        return min_rec_id, False

    def collect_sync(self) -> EventCollectionResult:
        """Execute a bounded synchronous collection pass across configured channels."""
        collected_utc = format_utc_from_ns(time.time_ns())
        if not self.enabled:
            return EventCollectionResult(collected_utc=collected_utc)

        lookback_ms = self.lookback_days * 86_400_000
        timeout_ms = max(250, int(self.query_timeout_seconds * 1000 / 2))
        now_mono = time.monotonic()

        channels = (
            (SYSTEM_CHANNEL, SYSTEM_XPATH_QUERY),
            (DIAG_PERF_CHANNEL, DIAG_PERF_XPATH_QUERY),
        )

        collected_events: list[SystemEventRecord] = []
        statuses: list[ChannelQueryStatus] = []

        for channel, base_xpath in channels:
            with self._lock:
                backoff_until = self._channel_backoff_until.get(channel, 0.0)
                min_rec_id = self._cursors.get(channel)

            if now_mono < backoff_until:
                statuses.append(
                    ChannelQueryStatus(
                        channel=channel,
                        status="backoff_skipped",
                        detail=(
                            f"Channel in backoff for {backoff_until - now_mono:.0f}s "
                            "after prior timeout/error"
                        ),
                    )
                )
                continue

            min_rec_id, log_cleared = self._detect_channel_clear_and_adjust_cursor(
                channel, min_rec_id
            )
            xpath = build_channel_xpath(base_xpath, min_rec_id, lookback_ms)
            xml_list, ch_status = self._reader.query_channel_xml(
                channel=channel,
                xpath=xpath,
                max_events=self.max_events_per_channel,
                timeout_ms=timeout_ms,
            )
            ch_status.log_cleared_detected = log_cleared

            if ch_status.status in ("timeout", "cancelled", "read_error"):
                with self._lock:
                    self._channel_backoff_until[channel] = (
                        time.monotonic() + self.channel_backoff_seconds
                    )

            max_seen_id = min_rec_id or 0
            parsed_for_channel: list[SystemEventRecord] = []
            for xml_str in xml_list:
                rec = parse_event_xml(
                    xml_str, collected_utc=collected_utc, scm_config=self.scm_config
                )
                if rec is not None:
                    parsed_for_channel.append(rec)
                    if rec.event_record_id > max_seen_id:
                        max_seen_id = rec.event_record_id

            if max_seen_id > (min_rec_id or 0):
                with self._lock:
                    self._cursors[channel] = max_seen_id

            ch_status.events_found = len(parsed_for_channel)
            statuses.append(ch_status)
            collected_events.extend(parsed_for_channel)

        collected_events.sort(key=lambda e: (e.timestamp_ns, e.event_record_id))
        with self._lock:
            self.last_statuses = statuses
        return EventCollectionResult(
            collected_utc=collected_utc,
            events=collected_events,
            channel_statuses=statuses,
        )

    def poll_nonblocking(self) -> EventCollectionResult | None:
        """Single-flight non-blocking Event Log poller with cooperative EvtCancel on stall.

        Guarantees:
        - At most ONE Future is ever in flight (no unbounded queue/Future accumulation).
        - If a native call exceeds query_timeout_seconds, attempts cooperative EvtCancel once.
        - Never falsely claims cancellation while the native worker thread is still executing;
          keeps MonitorEngine running smoothly while reporting stalled status transparently.
        """
        if not self.enabled:
            return None

        with self._lock:
            if self._executor is None:
                self.initialize()

            now_mono = time.monotonic()

            if self._inflight is not None:
                if not self._inflight.done():
                    elapsed = now_mono - self._inflight_started_mono
                    if elapsed >= self.query_timeout_seconds and not self._inflight_cancel_attempted:
                        self._inflight_cancel_attempted = True
                        self.inflight_stalled = True
                        cancel_dispatched = self._reader.cancel_active_query()
                        detail = (
                            f"Background EventLog query exceeded {self.query_timeout_seconds:.1f}s "
                            f"(elapsed={elapsed:.2f}s, evt_cancel_dispatched={cancel_dispatched}); "
                            "native call still running — not queuing new Futures"
                        )
                        logger.warning(detail)
                        self.last_statuses = [
                            ChannelQueryStatus(
                                channel="*",
                                status="stalled_waiting_native",
                                detail=detail,
                            )
                        ]
                    return None

                fut = self._inflight
                self._inflight = None
                self._inflight_started_mono = 0.0
                self._inflight_cancel_attempted = False
                self.inflight_stalled = False
                try:
                    return fut.result(timeout=0.01)
                except FuturesTimeoutError:
                    return None
                except Exception as exc:
                    logger.warning("Background Event Log query failed: %s", exc)
                    return None

            if self._last_poll_mono > 0.0 and (
                now_mono - self._last_poll_mono
            ) < self.poll_interval_seconds:
                return None

            self._last_poll_mono = now_mono
            self._inflight_started_mono = now_mono
            self._inflight_cancel_attempted = False
            self.inflight_stalled = False
            assert self._executor is not None
            self._inflight = self._executor.submit(self.collect_sync)
            return None
