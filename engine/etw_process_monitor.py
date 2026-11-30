"""Native ETW real-time process monitor for Microsoft-Windows-Kernel-Process.

Uses advapi32.dll and tdh.dll directly via ctypes (zero third-party ETW libraries,
zero new kernel drivers):
- Provider: Microsoft-Windows-Kernel-Process {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}
- Keyword:  WINEVENT_KEYWORD_PROCESS (0x10) -> Event IDs 1 (Start), 2 (Stop), 15 (Rundown)
- Dynamic field extraction via TdhGetEventInformation + TdhGetProperty across all versions
  validated on Windows 11 Build 26300 (Event 1 v0..v4, Event 2 v0..v2, Event 15 v0..v2).
- Never collects CommandLine (privacy by design).
- Correlates process lifecycles with PID + CreateTime + ProcessSequenceNumber to resist PID reuse.
- Seeds preexisting processes without fabricating retroactive CREATED events.
- Explicitly separates kernel ETW drops (etw_events_lost, etw_buffers_lost) from application
  queue drops (app_queue_dropped) and persists health snapshots to etw_stats.
"""

from __future__ import annotations

import ctypes
import logging
import os
import queue
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass
from typing import Protocol

import psutil

from engine.database import format_utc_from_ns
from shared.constants import DataProvenance, ProcessEventType
from shared.models import EtwStatsRecord, ProcessEvent

logger = logging.getLogger("wsm.etw")

# Microsoft-Windows-Kernel-Process provider GUID & keyword
KERNEL_PROCESS_PROVIDER_GUID = "22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716"
# Exclusive ownership GUID stamped into EVENT_TRACE_PROPERTIES.Wnode.Guid so we
# only ever stop an orphaned session verified to belong to WindowsSystemMonitor.
WSM_ETW_SESSION_GUID = "8B6F2E41-9A34-4D7E-B6C1-3F8C2A901E54"
WINEVENT_KEYWORD_PROCESS = 0x10
DEFAULT_ETW_SESSION_NAME = "WindowsSystemMonitor_KernelProcess"

# Event IDs validated via TdhGetManifestEventInformation on Windows 11 Build 26300
EVENT_ID_PROCESS_START = 1
EVENT_ID_PROCESS_STOP = 2
EVENT_ID_PROCESS_RUNDOWN = 15

# ETW control & mode constants (evntrace.h / evntcons.h)
EVENT_TRACE_REAL_TIME_MODE = 0x00000100
EVENT_TRACE_CONTROL_QUERY = 0
EVENT_TRACE_CONTROL_STOP = 1
EVENT_CONTROL_CODE_DISABLE_PROVIDER = 0
EVENT_CONTROL_CODE_ENABLE_PROVIDER = 1
EVENT_CONTROL_CODE_CAPTURE_STATE = 2
TRACE_LEVEL_INFORMATION = 4
WNODE_FLAG_TRACED_GUID = 0x00020000
PROCESS_TRACE_MODE_REAL_TIME = 0x00000100
PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000
INVALID_PROCESSTRACE_HANDLE = 0xFFFFFFFFFFFFFFFF

# TDH InType constants (tdh.h)
TDH_INTYPE_UNICODESTRING = 1
TDH_INTYPE_ANSISTRING = 2
TDH_INTYPE_UINT32 = 8
TDH_INTYPE_UINT64 = 10
TDH_INTYPE_FILETIME = 17

# Win32 error codes
ERROR_SUCCESS = 0
ERROR_ACCESS_DENIED = 5
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_ALREADY_EXISTS = 183
ERROR_WMI_INSTANCE_NOT_FOUND = 4201

# FILETIME epoch (1601-01-01) to Unix epoch (1970-01-01) in 100-ns ticks
FILETIME_UNIX_EPOCH_TICKS = 116444736000000000


def filetime_to_epoch_ns(filetime_val: int) -> int:
    """Convert a Windows 64-bit FILETIME (100-ns ticks since 1601-01-01) to Unix epoch ns."""
    if filetime_val <= FILETIME_UNIX_EPOCH_TICKS:
        return 0
    return (filetime_val - FILETIME_UNIX_EPOCH_TICKS) * 100


def basename_from_image_path(image_name: str | None) -> str:
    if not image_name:
        return ""
    cleaned = image_name.strip().rstrip("\x00")
    if not cleaned:
        return ""
    # Handle NT device paths (\Device\HarddiskVolume3\Windows\System32\cmd.exe) or Win32 paths
    return cleaned.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]


def build_process_instance_key(
    pid: int,
    create_time_ns: int,
    process_sequence_number: int | None,
) -> str:
    """Build a stable instance key resilient to Windows PID reuse."""
    seq = int(process_sequence_number) if process_sequence_number else 0
    return f"{int(pid)}:{int(create_time_ns)}:{seq}"


@dataclass(slots=True)
class RawEtwProcessEvent:
    """Normalized ETW payload extracted by TDH (or synthetic in tests)."""

    event_id: int  # 1=ProcessStart, 2=ProcessStop, 15=ProcessRundown
    version: int
    event_timestamp_ns: int
    pid: int
    ppid: int | None = None
    process_sequence_number: int | None = None
    parent_sequence_number: int | None = None
    create_time_ns: int = 0
    exit_time_ns: int = 0
    exit_code: int | None = None
    session_num: int | None = None
    image_name: str | None = None
    commit_peak_bytes: int | None = None
    cpu_cycles: int | None = None
    read_kb: int | None = None
    write_kb: int | None = None


@dataclass(slots=True)
class _ActiveProcessState:
    instance_key: str
    pid: int
    ppid: int | None
    process_sequence_number: int | None
    create_time_ns: int
    session_num: int | None
    name: str
    image_path: str | None
    is_preexisting: bool


@dataclass(slots=True)
class KernelLossCounters:
    etw_events_lost: int = 0
    etw_buffers_lost: int = 0


class EtwProcessCorrelator:
    """Stateful correlator for ETW ProcessStart / ProcessStop / ProcessRundown events.

    Resists PID reuse via (pid, create_time_ns, process_sequence_number), tracks preexisting
    processes without fabricating CREATED events, detects short-lived processes, and bounds
    in-memory state for 8 GB RAM hosts.
    """

    def __init__(
        self,
        short_lived_threshold_ms: float = 2500.0,
        max_dedup_history: int = 10000,
    ) -> None:
        self.short_lived_threshold_ms = max(50.0, float(short_lived_threshold_ms))
        self._max_dedup_history = max(100, int(max_dedup_history))

        self._lock = threading.RLock()
        self._active_by_key: dict[str, _ActiveProcessState] = {}
        self._active_by_seq: dict[int, str] = {}
        self._active_keys_by_pid: dict[int, list[str]] = {}
        self._emitted_create_keys: set[str] = set()
        self._emitted_create_order: deque[str] = deque()
        self._emitted_stop_keys: set[str] = set()
        self._emitted_stop_order: deque[str] = deque()

        self.events_processed: int = 0
        self.rundown_received: int = 0
        self.short_lived_detected: int = 0

    @property
    def active_count(self) -> int:
        with self._lock:
            return len(self._active_by_key)

    def _remember_key(self, key: str, store: set[str], order: deque[str]) -> bool:
        """Return True if key is newly added; False if already seen (deduplicated)."""
        if key in store:
            return False
        store.add(key)
        order.append(key)
        while len(order) > self._max_dedup_history:
            oldest = order.popleft()
            store.discard(oldest)
        return True

    def _register_active(self, state: _ActiveProcessState) -> None:
        self._active_by_key[state.instance_key] = state
        if state.process_sequence_number:
            self._active_by_seq[state.process_sequence_number] = state.instance_key
        pid_keys = self._active_keys_by_pid.setdefault(state.pid, [])
        if state.instance_key not in pid_keys:
            pid_keys.append(state.instance_key)

    def _remove_active(self, instance_key: str) -> _ActiveProcessState | None:
        state = self._active_by_key.pop(instance_key, None)
        if state is None:
            return None
        if state.process_sequence_number:
            self._active_by_seq.pop(state.process_sequence_number, None)
        pid_keys = self._active_keys_by_pid.get(state.pid)
        if pid_keys:
            if instance_key in pid_keys:
                pid_keys.remove(instance_key)
            if not pid_keys:
                self._active_keys_by_pid.pop(state.pid, None)
        return state

    def seed_preexisting_from_psutil(self) -> int:
        """Register currently active OS processes as preexisting without emitting CREATED events."""
        seeded = 0
        for proc in psutil.process_iter(attrs=["pid", "ppid", "name", "create_time"]):
            info = proc.info
            pid = int(info.get("pid") or 0)
            if pid == 0:
                continue
            ctime_s = info.get("create_time")
            create_ns = (
                int(ctime_s * 1_000_000_000)
                if isinstance(ctime_s, (int, float)) and ctime_s > 0
                else 0
            )
            name = str(info.get("name") or f"pid_{pid}")
            ppid = int(info["ppid"]) if info.get("ppid") is not None else None
            exe_path: str | None = None
            try:
                exe_path = proc.exe() or None
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
                pass
            if self.seed_preexisting(
                pid=pid,
                ppid=ppid,
                create_time_ns=create_ns,
                name=name,
                image_path=exe_path,
                process_sequence_number=None,
                session_num=None,
            ):
                seeded += 1
        return seeded

    def seed_preexisting(
        self,
        pid: int,
        ppid: int | None,
        create_time_ns: int,
        name: str,
        image_path: str | None = None,
        process_sequence_number: int | None = None,
        session_num: int | None = None,
    ) -> bool:
        """Register a preexisting process directly (from ProcessRundown or psutil snapshot)."""
        if pid <= 0:
            return False
        key = build_process_instance_key(pid, create_time_ns, process_sequence_number)
        with self._lock:
            if key in self._active_by_key:
                return False
            # If psutil seeded this PID earlier without sequence number, upgrade it with ETW Rundown data
            if process_sequence_number:
                for existing_key in list(self._active_keys_by_pid.get(pid, [])):
                    existing = self._active_by_key.get(existing_key)
                    if (
                        existing is not None
                        and existing.is_preexisting
                        and existing.process_sequence_number is None
                        and (
                            existing.create_time_ns == 0
                            or abs(existing.create_time_ns - create_time_ns) <= 2_000_000_000
                        )
                    ):
                        self._remove_active(existing_key)
                        break

            state = _ActiveProcessState(
                instance_key=key,
                pid=pid,
                ppid=ppid,
                process_sequence_number=process_sequence_number,
                create_time_ns=create_time_ns,
                session_num=session_num,
                name=name or basename_from_image_path(image_path) or f"pid_{pid}",
                image_path=image_path,
                is_preexisting=True,
            )
            self._register_active(state)
            return True

    def _find_matching_active_for_stop(self, raw: RawEtwProcessEvent) -> _ActiveProcessState | None:
        # 1. Exact process_instance_key match
        exact_key = build_process_instance_key(
            raw.pid, raw.create_time_ns, raw.process_sequence_number
        )
        if exact_key in self._active_by_key:
            return self._remove_active(exact_key)

        # 2. Exact ProcessSequenceNumber match (globally unique per Windows boot on Win11!)
        if raw.process_sequence_number and raw.process_sequence_number in self._active_by_seq:
            matched_key = self._active_by_seq[raw.process_sequence_number]
            return self._remove_active(matched_key)

        # 3. Same PID with compatible CreateTime (within 2 s tolerance for psutil-seeded preexisting)
        #    NEVER match a newly started process that reused the PID with a different sequence/CreateTime!
        candidates = list(self._active_keys_by_pid.get(raw.pid, []))
        for cand_key in candidates:
            cand = self._active_by_key.get(cand_key)
            if cand is None:
                continue
            if (
                raw.process_sequence_number
                and cand.process_sequence_number
                and raw.process_sequence_number != cand.process_sequence_number
            ):
                continue
            if raw.create_time_ns > 0 and cand.create_time_ns > 0:
                if abs(raw.create_time_ns - cand.create_time_ns) <= 2_000_000_000:
                    return self._remove_active(cand_key)
            elif cand.is_preexisting and cand.create_time_ns == 0:
                return self._remove_active(cand_key)

        return None

    def process_raw_event(self, raw: RawEtwProcessEvent) -> list[ProcessEvent]:
        """Correlate a raw ETW event into zero or more ProcessEvent records."""
        if raw.pid <= 0:
            return []

        with self._lock:
            self.events_processed += 1

            # Event 15: ProcessRundown -> register preexisting process, do NOT fabricate CREATED
            if raw.event_id == EVENT_ID_PROCESS_RUNDOWN:
                self.rundown_received += 1
                self.seed_preexisting(
                    pid=raw.pid,
                    ppid=raw.ppid,
                    create_time_ns=raw.create_time_ns or raw.event_timestamp_ns,
                    name=basename_from_image_path(raw.image_name) or f"pid_{raw.pid}",
                    image_path=raw.image_name,
                    process_sequence_number=raw.process_sequence_number,
                    session_num=raw.session_num,
                )
                return []

            if raw.event_id == EVENT_ID_PROCESS_START:
                create_ns = raw.create_time_ns or raw.event_timestamp_ns
                key = build_process_instance_key(raw.pid, create_ns, raw.process_sequence_number)
                name = basename_from_image_path(raw.image_name) or f"pid_{raw.pid}"

                state = _ActiveProcessState(
                    instance_key=key,
                    pid=raw.pid,
                    ppid=raw.ppid,
                    process_sequence_number=raw.process_sequence_number,
                    create_time_ns=create_ns,
                    session_num=raw.session_num,
                    name=name,
                    image_path=raw.image_name,
                    is_preexisting=False,
                )
                self._register_active(state)

                if not self._remember_key(key, self._emitted_create_keys, self._emitted_create_order):
                    return []

                ts_ns = raw.event_timestamp_ns or create_ns
                detail_parts = [f"etw_v{raw.version}"]
                if raw.parent_sequence_number is not None:
                    detail_parts.append(f"parent_seq={raw.parent_sequence_number}")
                return [
                    ProcessEvent(
                        timestamp_utc=format_utc_from_ns(ts_ns),
                        timestamp_ns=ts_ns,
                        pid=raw.pid,
                        ppid=raw.ppid,
                        name=name,
                        exe_path=raw.image_name,
                        username=None,
                        event_type=ProcessEventType.CREATED,
                        detail=" ".join(detail_parts),
                        provenance=DataProvenance.ETW_EVENT,
                        process_instance_key=key,
                        session_num=raw.session_num,
                        etw_sequence=raw.process_sequence_number,
                        is_preexisting=False,
                    )
                ]

            if raw.event_id == EVENT_ID_PROCESS_STOP:
                matched = self._find_matching_active_for_stop(raw)
                create_ns = (
                    raw.create_time_ns
                    or (matched.create_time_ns if matched is not None else 0)
                )
                seq = (
                    raw.process_sequence_number
                    or (matched.process_sequence_number if matched is not None else None)
                )
                key = (
                    matched.instance_key
                    if matched is not None
                    else build_process_instance_key(raw.pid, create_ns, seq)
                )

                if not self._remember_key(key, self._emitted_stop_keys, self._emitted_stop_order):
                    return []

                exit_ns = raw.exit_time_ns or raw.event_timestamp_ns
                duration_ms: float | None = None
                if create_ns > 0 and exit_ns >= create_ns:
                    duration_ms = round((exit_ns - create_ns) / 1_000_000.0, 2)

                name = (
                    (matched.name if matched is not None else "")
                    or basename_from_image_path(raw.image_name)
                    or f"pid_{raw.pid}"
                )
                image_path = (matched.image_path if matched is not None else None) or raw.image_name
                ppid = matched.ppid if matched is not None else raw.ppid
                sess_num = (
                    matched.session_num if matched is not None else raw.session_num
                )
                # Preserve preexisting flag from rundown/seed correlation
                is_preexisting = matched.is_preexisting if matched is not None else False

                detail_parts = [f"etw_v{raw.version}"]
                if raw.exit_code is not None:
                    detail_parts.append(f"exit_code={raw.exit_code}")
                if raw.cpu_cycles is not None:
                    detail_parts.append(f"cpu_cycles={raw.cpu_cycles}")
                if raw.read_kb is not None or raw.write_kb is not None:
                    detail_parts.append(f"io_kb=r:{raw.read_kb or 0}/w:{raw.write_kb or 0}")
                detail_str = " ".join(detail_parts)

                ts_ns = raw.event_timestamp_ns or exit_ns
                ts_utc = format_utc_from_ns(ts_ns)

                emitted: list[ProcessEvent] = [
                    ProcessEvent(
                        timestamp_utc=ts_utc,
                        timestamp_ns=ts_ns,
                        pid=raw.pid,
                        ppid=ppid,
                        name=name,
                        exe_path=image_path,
                        username=None,
                        event_type=ProcessEventType.TERMINATED,
                        duration_ms=duration_ms,
                        ram_rss_bytes=raw.commit_peak_bytes,
                        detail=detail_str,
                        provenance=DataProvenance.ETW_EVENT,
                        process_instance_key=key,
                        session_num=sess_num,
                        exit_code=raw.exit_code,
                        etw_sequence=seq,
                        is_preexisting=is_preexisting,
                    )
                ]

                if (
                    not is_preexisting
                    and duration_ms is not None
                    and duration_ms <= self.short_lived_threshold_ms
                ):
                    self.short_lived_detected += 1
                    emitted.append(
                        ProcessEvent(
                            timestamp_utc=ts_utc,
                            timestamp_ns=ts_ns,
                            pid=raw.pid,
                            ppid=ppid,
                            name=name,
                            exe_path=image_path,
                            username=None,
                            event_type=ProcessEventType.SHORT_LIVED,
                            duration_ms=duration_ms,
                            ram_rss_bytes=raw.commit_peak_bytes,
                            detail=(
                                f"Short-lived ETW process ({duration_ms:.1f} ms <= "
                                f"{self.short_lived_threshold_ms:.0f} ms) {detail_str}"
                            ),
                            provenance=DataProvenance.ETW_EVENT,
                            process_instance_key=key,
                            session_num=sess_num,
                            exit_code=raw.exit_code,
                            etw_sequence=seq,
                            is_preexisting=False,
                        )
                    )

                return emitted

        return []


# ---------------------------------------------------------------------------
# Native Win32 ETW structures (advapi32.dll + tdh.dll)
# ---------------------------------------------------------------------------


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_ubyte * 8),
    ]


def _uuid_to_guid(guid_str: str) -> _GUID:
    return _GUID.from_buffer_copy(uuid.UUID(guid_str).bytes_le)


def _guid_to_uuid_str(guid: _GUID) -> str:
    return str(uuid.UUID(bytes_le=bytes(guid))).upper()


class _WNODE_HEADER(ctypes.Structure):
    _fields_ = [
        ("BufferSize", ctypes.c_uint32),
        ("ProviderId", ctypes.c_uint32),
        ("HistoricalContext", ctypes.c_uint64),
        ("TimeStamp", ctypes.c_int64),
        ("Guid", _GUID),
        ("ClientContext", ctypes.c_uint32),
        ("Flags", ctypes.c_uint32),
    ]


class _EVENT_TRACE_PROPERTIES(ctypes.Structure):
    _fields_ = [
        ("Wnode", _WNODE_HEADER),
        ("BufferSize", ctypes.c_uint32),
        ("MinimumBuffers", ctypes.c_uint32),
        ("MaximumBuffers", ctypes.c_uint32),
        ("MaximumFileSize", ctypes.c_uint32),
        ("LogFileMode", ctypes.c_uint32),
        ("FlushTimer", ctypes.c_uint32),
        ("EnableFlags", ctypes.c_uint32),
        ("AgeLimit", ctypes.c_int32),
        ("NumberOfBuffers", ctypes.c_uint32),
        ("FreeBuffers", ctypes.c_uint32),
        ("EventsLost", ctypes.c_uint32),
        ("BuffersWritten", ctypes.c_uint32),
        ("LogBuffersLost", ctypes.c_uint32),
        ("RealTimeBuffersLost", ctypes.c_uint32),
        ("LoggerThreadId", ctypes.c_void_p),
        ("LogFileNameOffset", ctypes.c_uint32),
        ("LoggerNameOffset", ctypes.c_uint32),
    ]


class _EVENT_DESCRIPTOR(ctypes.Structure):
    _fields_ = [
        ("Id", ctypes.c_uint16),
        ("Version", ctypes.c_ubyte),
        ("Channel", ctypes.c_ubyte),
        ("Level", ctypes.c_ubyte),
        ("Opcode", ctypes.c_ubyte),
        ("Task", ctypes.c_uint16),
        ("Keyword", ctypes.c_uint64),
    ]


class _EVENT_HEADER(ctypes.Structure):
    _fields_ = [
        ("Size", ctypes.c_uint16),
        ("HeaderType", ctypes.c_uint16),
        ("Flags", ctypes.c_uint16),
        ("EventProperty", ctypes.c_uint16),
        ("ThreadId", ctypes.c_uint32),
        ("ProcessId", ctypes.c_uint32),
        ("TimeStamp", ctypes.c_int64),
        ("ProviderId", _GUID),
        ("EventDescriptor", _EVENT_DESCRIPTOR),
        ("KernelTime", ctypes.c_uint32),
        ("UserTime", ctypes.c_uint32),
        ("ActivityId", _GUID),
    ]


class _ETW_BUFFER_CONTEXT(ctypes.Structure):
    _fields_ = [
        ("ProcessorIndex", ctypes.c_uint16),
        ("LoggerId", ctypes.c_uint16),
    ]


class _EVENT_RECORD(ctypes.Structure):
    _fields_ = [
        ("EventHeader", _EVENT_HEADER),
        ("BufferContext", _ETW_BUFFER_CONTEXT),
        ("ExtendedDataCount", ctypes.c_uint16),
        ("UserDataLength", ctypes.c_uint16),
        ("ExtendedData", ctypes.c_void_p),
        ("UserData", ctypes.c_void_p),
        ("UserContext", ctypes.c_void_p),
    ]


class _EVENT_TRACE_HEADER(ctypes.Structure):
    _fields_ = [
        ("Size", ctypes.c_uint16),
        ("HeaderType", ctypes.c_ubyte),
        ("MarkerFlags", ctypes.c_ubyte),
        ("Type", ctypes.c_ubyte),
        ("Level", ctypes.c_ubyte),
        ("Version", ctypes.c_uint16),
        ("ThreadId", ctypes.c_uint32),
        ("ProcessId", ctypes.c_uint32),
        ("TimeStamp", ctypes.c_int64),
        ("Guid", _GUID),
        ("KernelTime", ctypes.c_uint32),
        ("UserTime", ctypes.c_uint32),
    ]


class _EVENT_TRACE(ctypes.Structure):
    _fields_ = [
        ("Header", _EVENT_TRACE_HEADER),
        ("InstanceId", ctypes.c_uint32),
        ("ParentInstanceId", ctypes.c_uint32),
        ("ParentGuid", _GUID),
        ("MofData", ctypes.c_void_p),
        ("MofLength", ctypes.c_uint32),
        ("ClientContext", ctypes.c_uint32),
    ]


class _SYSTEMTIME(ctypes.Structure):
    _fields_ = [
        ("wYear", ctypes.c_uint16),
        ("wMonth", ctypes.c_uint16),
        ("wDayOfWeek", ctypes.c_uint16),
        ("wDay", ctypes.c_uint16),
        ("wHour", ctypes.c_uint16),
        ("wMinute", ctypes.c_uint16),
        ("wSecond", ctypes.c_uint16),
        ("wMilliseconds", ctypes.c_uint16),
    ]


class _TIME_ZONE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("Bias", ctypes.c_int32),
        ("StandardName", ctypes.c_wchar * 32),
        ("StandardDate", _SYSTEMTIME),
        ("StandardBias", ctypes.c_int32),
        ("DaylightName", ctypes.c_wchar * 32),
        ("DaylightDate", _SYSTEMTIME),
        ("DaylightBias", ctypes.c_int32),
    ]


class _TRACE_LOGFILE_HEADER(ctypes.Structure):
    _fields_ = [
        ("BufferSize", ctypes.c_uint32),
        ("Version", ctypes.c_uint32),
        ("ProviderVersion", ctypes.c_uint32),
        ("NumberOfProcessors", ctypes.c_uint32),
        ("EndTime", ctypes.c_int64),
        ("TimerResolution", ctypes.c_uint32),
        ("MaximumFileSize", ctypes.c_uint32),
        ("LogFileMode", ctypes.c_uint32),
        ("BuffersWritten", ctypes.c_uint32),
        ("LogInstanceGuid", _GUID),
        ("LoggerName", ctypes.c_wchar_p),
        ("LogFileName", ctypes.c_wchar_p),
        ("TimeZone", _TIME_ZONE_INFORMATION),
        ("BootTime", ctypes.c_int64),
        ("PerfFreq", ctypes.c_int64),
        ("StartTime", ctypes.c_int64),
        ("ReservedFlags", ctypes.c_uint32),
        ("BuffersLost", ctypes.c_uint32),
    ]


_EVENT_RECORD_CALLBACK = ctypes.WINFUNCTYPE(None, ctypes.POINTER(_EVENT_RECORD))
_BUFFER_CALLBACK = ctypes.WINFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p)


class _EVENT_TRACE_LOGFILEW(ctypes.Structure):
    _fields_ = [
        ("LogFileName", ctypes.c_wchar_p),
        ("LoggerName", ctypes.c_wchar_p),
        ("CurrentTime", ctypes.c_int64),
        ("BuffersRead", ctypes.c_uint32),
        ("ProcessTraceMode", ctypes.c_uint32),
        ("CurrentEvent", _EVENT_TRACE),
        ("LogfileHeader", _TRACE_LOGFILE_HEADER),
        ("BufferCallback", _BUFFER_CALLBACK),
        ("BufferSize", ctypes.c_uint32),
        ("Filled", ctypes.c_uint32),
        ("EventsLost", ctypes.c_uint32),
        ("EventRecordCallback", _EVENT_RECORD_CALLBACK),
        ("IsKernelTrace", ctypes.c_uint32),
        ("Context", ctypes.c_void_p),
    ]


class _PROPERTY_DATA_DESCRIPTOR(ctypes.Structure):
    _fields_ = [
        ("PropertyName", ctypes.c_uint64),
        ("ArrayIndex", ctypes.c_uint32),
        ("Reserved", ctypes.c_uint32),
    ]


class EtwSessionBackend(Protocol):
    """Abstraction over native Win32 ETW session APIs for testing."""

    def start(self, on_event: object) -> tuple[bool, int, str]: ...
    def query_loss_counters(self) -> KernelLossCounters: ...
    def stop(self) -> None: ...


# Track active ETW session names in-process to prevent same-process instances from stealing
# each other's live ETW session.
_IN_PROCESS_ETW_GUARD = threading.Lock()
_IN_PROCESS_ETW_SESSIONS: set[str] = set()

_SYNCHRONIZE = 0x00100000
_WAIT_OBJECT_0 = 0x00000000
_WAIT_ABANDONED = 0x00000080
_WAIT_TIMEOUT = 0x00000102
_ETW_MUTEX_SDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100000;;;AU)"


class _SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", ctypes.c_uint32),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", ctypes.c_int),
    ]


class _EtwSessionOwnershipGuard:
    """Prevents a second live MonitorEngine instance from stopping an active ETW session.

    Uses both an in-process registry and a kernel Global\\ mutex (with SYNCHRONIZE granted
    to Authenticated Users) so an elevated CLI in another data directory degrades cleanly
    to polling instead of stopping the Windows Service's active ETW session.
    """

    def __init__(self, session_name: str) -> None:
        self.session_name = session_name
        self._key = session_name.strip().lower()
        safe = "".join(ch if (ch.isalnum() or ch in ("_", "-")) else "_" for ch in self._key)
        self._mutex_name = f"Global\\WSM_ETW_Session_{safe}"
        self._handle: int | None = None
        self._held = False
        self._owner_thread_id: int | None = None
        self._k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._a32 = ctypes.WinDLL("advapi32", use_last_error=True)

        self._k32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
        self._k32.CreateMutexW.restype = ctypes.c_void_p
        self._k32.OpenMutexW.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_wchar_p]
        self._k32.OpenMutexW.restype = ctypes.c_void_p
        self._k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        self._k32.WaitForSingleObject.restype = ctypes.c_uint32
        self._k32.ReleaseMutex.argtypes = [ctypes.c_void_p]
        self._k32.ReleaseMutex.restype = ctypes.c_int
        self._k32.CloseHandle.argtypes = [ctypes.c_void_p]
        self._k32.CloseHandle.restype = ctypes.c_int
        self._k32.LocalFree.argtypes = [ctypes.c_void_p]
        self._k32.LocalFree.restype = ctypes.c_void_p
        self._a32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_void_p,
        ]
        self._a32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = ctypes.c_int

    def acquire(self) -> tuple[bool, int, str]:
        if self._held:
            return True, ERROR_SUCCESS, "already_held"

        with _IN_PROCESS_ETW_GUARD:
            if self._key in _IN_PROCESS_ETW_SESSIONS:
                return (
                    False,
                    ERROR_ALREADY_EXISTS,
                    f"ETW session '{self.session_name}' is actively owned in-process; "
                    "degrading to polling fallback",
                )
            _IN_PROCESS_ETW_SESSIONS.add(self._key)

        sd_ptr = ctypes.c_void_p(0)
        handle: int | None = None
        try:
            sa_ptr = None
            if self._a32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                _ETW_MUTEX_SDDL, 1, ctypes.byref(sd_ptr), None
            ) and sd_ptr.value:
                sa = _SECURITY_ATTRIBUTES(
                    nLength=ctypes.sizeof(_SECURITY_ATTRIBUTES),
                    lpSecurityDescriptor=sd_ptr.value,
                    bInheritHandle=0,
                )
                sa_ptr = ctypes.byref(sa)

            ctypes.set_last_error(0)
            raw_h = self._k32.CreateMutexW(sa_ptr, 0, self._mutex_name)
            if not raw_h:
                err = ctypes.get_last_error()
                if err == ERROR_ACCESS_DENIED:
                    # Non-elevated process cannot create Global\; probe if an elevated owner exists
                    open_h = self._k32.OpenMutexW(_SYNCHRONIZE, 0, self._mutex_name)
                    if open_h:
                        try:
                            wait_rc = int(self._k32.WaitForSingleObject(open_h, 0))
                            if wait_rc == _WAIT_TIMEOUT:
                                return (
                                    False,
                                    ERROR_ALREADY_EXISTS,
                                    f"ETW session '{self.session_name}' is actively owned by "
                                    "another MonitorEngine instance; degrading to polling fallback",
                                )
                        finally:
                            self._k32.CloseHandle(open_h)
                    # Let StartTraceW report its native access_denied cleanly
                    self._held = True
                    self._owner_thread_id = threading.get_ident()
                    return True, ERROR_SUCCESS, "no_global_mutex_privs"
                return True, ERROR_SUCCESS, f"mutex_create_skipped_{err}"

            handle = int(raw_h)
            wait_rc = int(self._k32.WaitForSingleObject(handle, 0))
            if wait_rc in (_WAIT_OBJECT_0, _WAIT_ABANDONED):
                self._handle = handle
                self._held = True
                self._owner_thread_id = threading.get_ident()
                handle = None
                return (
                    True,
                    ERROR_SUCCESS,
                    "acquired_abandoned" if wait_rc == _WAIT_ABANDONED else "acquired",
                )

            return (
                False,
                ERROR_ALREADY_EXISTS,
                f"ETW session '{self.session_name}' is actively owned by another MonitorEngine "
                "instance; degrading to polling fallback",
            )
        finally:
            if sd_ptr.value:
                self._k32.LocalFree(sd_ptr)
            if handle is not None:
                self._k32.CloseHandle(handle)
            if not self._held:
                with _IN_PROCESS_ETW_GUARD:
                    _IN_PROCESS_ETW_SESSIONS.discard(self._key)

    def release(self) -> None:
        if not self._held:
            return
        handle = self._handle
        owner_tid = self._owner_thread_id
        self._handle = None
        self._held = False
        self._owner_thread_id = None
        if handle is not None:
            if owner_tid == threading.get_ident():
                try:
                    self._k32.ReleaseMutex(handle)
                except Exception:
                    pass
            try:
                self._k32.CloseHandle(handle)
            except Exception:
                pass
        with _IN_PROCESS_ETW_GUARD:
            _IN_PROCESS_ETW_SESSIONS.discard(self._key)


class Win32EtwProcessBackend:
    """Native advapi32.dll + tdh.dll real-time session for Microsoft-Windows-Kernel-Process."""

    def __init__(
        self,
        session_name: str = DEFAULT_ETW_SESSION_NAME,
        buffer_size_kb: int = 64,
        min_buffers: int = 8,
        max_buffers: int = 32,
    ) -> None:
        self.session_name = session_name
        self.buffer_size_kb = buffer_size_kb
        self.min_buffers = min_buffers
        self.max_buffers = max_buffers
        self._ownership_guard = _EtwSessionOwnershipGuard(session_name)

        self._advapi = ctypes.WinDLL("advapi32")
        self._tdh = ctypes.WinDLL("tdh")
        self._configure_apis()

        self._session_handle = ctypes.c_uint64(0)
        self._trace_handle = ctypes.c_uint64(INVALID_PROCESSTRACE_HANDLE)
        self._consumer_thread: threading.Thread | None = None
        self._stop_flag = threading.Event()
        self._cb_record_ref = None
        self._cb_buffer_ref = None
        self._on_event = None
        self._on_consumer_exit = None
        self._provider_guid = _uuid_to_guid(KERNEL_PROCESS_PROVIDER_GUID)
        self._session_guid = _uuid_to_guid(WSM_ETW_SESSION_GUID)

        # Keep ctypes unicode buffers alive for TDH property descriptors (avoid per-event allocation)
        self._prop_names: dict[str, ctypes.Array[ctypes.c_wchar]] = {
            name: ctypes.create_unicode_buffer(name)
            for name in (
                "ProcessID",
                "ProcessSequenceNumber",
                "ParentProcessID",
                "ParentProcessSequenceNumber",
                "SessionID",
                "CreateTime",
                "ExitTime",
                "ExitCode",
                "ImageName",
                "CommitPeak",
                "CPUCycleCount",
                "ReadTransferKiloBytes",
                "WriteTransferKiloBytes",
            )
        }

    def _configure_apis(self) -> None:
        self._advapi.StartTraceW.argtypes = [
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.c_wchar_p,
            ctypes.c_void_p,
        ]
        self._advapi.StartTraceW.restype = ctypes.c_uint32

        self._advapi.ControlTraceW.argtypes = [
            ctypes.c_uint64,
            ctypes.c_wchar_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
        ]
        self._advapi.ControlTraceW.restype = ctypes.c_uint32

        self._advapi.EnableTraceEx2.argtypes = [
            ctypes.c_uint64,
            ctypes.POINTER(_GUID),
            ctypes.c_uint32,
            ctypes.c_ubyte,
            ctypes.c_uint64,
            ctypes.c_uint64,
            ctypes.c_uint32,
            ctypes.c_void_p,
        ]
        self._advapi.EnableTraceEx2.restype = ctypes.c_uint32

        self._advapi.OpenTraceW.argtypes = [ctypes.POINTER(_EVENT_TRACE_LOGFILEW)]
        self._advapi.OpenTraceW.restype = ctypes.c_uint64

        self._advapi.ProcessTrace.argtypes = [
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        self._advapi.ProcessTrace.restype = ctypes.c_uint32

        self._advapi.CloseTrace.argtypes = [ctypes.c_uint64]
        self._advapi.CloseTrace.restype = ctypes.c_uint32

        self._tdh.TdhGetPropertySize.argtypes = [
            ctypes.POINTER(_EVENT_RECORD),
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(_PROPERTY_DATA_DESCRIPTOR),
            ctypes.POINTER(ctypes.c_uint32),
        ]
        self._tdh.TdhGetPropertySize.restype = ctypes.c_uint32

        self._tdh.TdhGetProperty.argtypes = [
            ctypes.POINTER(_EVENT_RECORD),
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(_PROPERTY_DATA_DESCRIPTOR),
            ctypes.c_uint32,
            ctypes.c_void_p,
        ]
        self._tdh.TdhGetProperty.restype = ctypes.c_uint32

    def _alloc_properties_buffer(self, set_owner_guid: bool = True) -> ctypes.Array[ctypes.c_char]:
        name_bytes = (len(self.session_name) + 1) * 2
        total_size = ctypes.sizeof(_EVENT_TRACE_PROPERTIES) + name_bytes + 512
        buf = ctypes.create_string_buffer(total_size)
        props = _EVENT_TRACE_PROPERTIES.from_buffer(buf)
        props.Wnode.BufferSize = total_size
        props.Wnode.Flags = WNODE_FLAG_TRACED_GUID
        props.Wnode.ClientContext = 1  # QPC high-resolution clock
        if set_owner_guid:
            props.Wnode.Guid = self._session_guid
        props.BufferSize = self.buffer_size_kb
        props.MinimumBuffers = self.min_buffers
        props.MaximumBuffers = self.max_buffers
        props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE
        props.FlushTimer = 1
        props.LoggerNameOffset = ctypes.sizeof(_EVENT_TRACE_PROPERTIES)
        return buf

    def _read_prop_bytes(
        self,
        record_ptr: ctypes.POINTER(_EVENT_RECORD),
        prop_name: str,
        max_len: int = 1024,
    ) -> bytes | None:
        wbuf = self._prop_names[prop_name]
        desc = _PROPERTY_DATA_DESCRIPTOR(
            PropertyName=ctypes.addressof(wbuf),
            ArrayIndex=0xFFFFFFFF,
            Reserved=0,
        )
        size = ctypes.c_uint32(0)
        rc = self._tdh.TdhGetPropertySize(
            record_ptr, 0, None, 1, ctypes.byref(desc), ctypes.byref(size)
        )
        if rc != ERROR_SUCCESS or size.value == 0 or size.value > max_len:
            return None
        out = ctypes.create_string_buffer(size.value)
        rc = self._tdh.TdhGetProperty(
            record_ptr, 0, None, 1, ctypes.byref(desc), size.value, out
        )
        if rc != ERROR_SUCCESS:
            return None
        return out.raw

    def _read_uint(self, record_ptr: ctypes.POINTER(_EVENT_RECORD), prop_name: str) -> int | None:
        raw = self._read_prop_bytes(record_ptr, prop_name, max_len=16)
        if raw is None:
            return None
        if len(raw) == 4:
            return int.from_bytes(raw, "little", signed=False)
        if len(raw) == 8:
            return int.from_bytes(raw, "little", signed=False)
        return None

    def _read_string(
        self,
        record_ptr: ctypes.POINTER(_EVENT_RECORD),
        prop_name: str,
        is_unicode: bool,
    ) -> str | None:
        raw = self._read_prop_bytes(record_ptr, prop_name, max_len=1024)
        if not raw:
            return None
        if is_unicode:
            return raw.decode("utf-16-le", errors="replace").rstrip("\x00").strip() or None
        return raw.decode("mbcs", errors="replace").rstrip("\x00").strip() or None

    def _handle_event_record(self, record_ptr: ctypes.POINTER(_EVENT_RECORD)) -> None:
        if not record_ptr or self._on_event is None:
            return
        try:
            rec = record_ptr.contents
            eid = int(rec.EventHeader.EventDescriptor.Id)
            if eid not in (
                EVENT_ID_PROCESS_START,
                EVENT_ID_PROCESS_STOP,
                EVENT_ID_PROCESS_RUNDOWN,
            ):
                return

            ver = int(rec.EventHeader.EventDescriptor.Version)
            evt_ts_ns = filetime_to_epoch_ns(int(rec.EventHeader.TimeStamp))
            if evt_ts_ns <= 0:
                evt_ts_ns = time.time_ns()

            pid = self._read_uint(record_ptr, "ProcessID")
            if pid is None or pid <= 0:
                pid = int(rec.EventHeader.ProcessId)
            if pid <= 0:
                return

            seq = self._read_uint(record_ptr, "ProcessSequenceNumber")
            create_ft = self._read_uint(record_ptr, "CreateTime")
            create_ns = filetime_to_epoch_ns(create_ft) if create_ft else 0

            if eid in (EVENT_ID_PROCESS_START, EVENT_ID_PROCESS_RUNDOWN):
                ppid = self._read_uint(record_ptr, "ParentProcessID")
                pseq = self._read_uint(record_ptr, "ParentProcessSequenceNumber")
                sess = self._read_uint(record_ptr, "SessionID")
                image = self._read_string(record_ptr, "ImageName", is_unicode=True)
                raw_ev = RawEtwProcessEvent(
                    event_id=eid,
                    version=ver,
                    event_timestamp_ns=evt_ts_ns,
                    pid=pid,
                    ppid=ppid,
                    process_sequence_number=seq,
                    parent_sequence_number=pseq,
                    create_time_ns=create_ns,
                    session_num=sess,
                    image_name=image,
                )
            else:
                # EventID 2 (ProcessStop): ImageName is ANSISTRING per manifest (v0..v2)
                exit_ft = self._read_uint(record_ptr, "ExitTime")
                exit_ns = filetime_to_epoch_ns(exit_ft) if exit_ft else evt_ts_ns
                exit_code = self._read_uint(record_ptr, "ExitCode")
                commit_peak = self._read_uint(record_ptr, "CommitPeak")
                cpu_cycles = self._read_uint(record_ptr, "CPUCycleCount")
                read_kb = self._read_uint(record_ptr, "ReadTransferKiloBytes")
                write_kb = self._read_uint(record_ptr, "WriteTransferKiloBytes")
                image = self._read_string(record_ptr, "ImageName", is_unicode=False)
                raw_ev = RawEtwProcessEvent(
                    event_id=eid,
                    version=ver,
                    event_timestamp_ns=evt_ts_ns,
                    pid=pid,
                    process_sequence_number=seq,
                    create_time_ns=create_ns,
                    exit_time_ns=exit_ns,
                    exit_code=exit_code,
                    image_name=image,
                    commit_peak_bytes=commit_peak,
                    cpu_cycles=cpu_cycles,
                    read_kb=read_kb,
                    write_kb=write_kb,
                )

            self._on_event(raw_ev)
        except Exception as exc:
            logger.debug("ETW event callback isolated error: %s", exc)

    def _buffer_callback(self, _logfile_ptr: ctypes.c_void_p) -> int:
        # Returning 0 tells ProcessTrace to exit cleanly on stop
        return 0 if self._stop_flag.is_set() else 1

    def _query_existing_session_guid(self) -> tuple[bool, str | None, int]:
        """Query whether a session with self.session_name exists and return its Wnode.Guid."""
        buf = self._alloc_properties_buffer(set_owner_guid=False)
        rc = int(self._advapi.ControlTraceW(0, self.session_name, buf, EVENT_TRACE_CONTROL_QUERY))
        if rc == ERROR_WMI_INSTANCE_NOT_FOUND:
            return False, None, rc
        if rc != ERROR_SUCCESS:
            return False, None, rc
        props = _EVENT_TRACE_PROPERTIES.from_buffer(buf)
        return True, _guid_to_uuid_str(props.Wnode.Guid), ERROR_SUCCESS

    def _stop_owned_session_if_present(self) -> tuple[bool, int, str]:
        """Stop an existing session ONLY if its Wnode.Guid matches WSM_ETW_SESSION_GUID."""
        exists, existing_guid, rc = self._query_existing_session_guid()
        if not exists:
            return True, rc, "no_prior_session"

        if existing_guid != WSM_ETW_SESSION_GUID:
            msg = (
                f"External ETW session '{self.session_name}' is active with foreign "
                f"Wnode.Guid={existing_guid} (expected {WSM_ETW_SESSION_GUID}); "
                "refusing to stop foreign session"
            )
            logger.warning(msg)
            return False, ERROR_ALREADY_EXISTS, msg

        logger.info(
            "Stopping verified orphaned WindowsSystemMonitor ETW session '%s' (Guid=%s)",
            self.session_name,
            existing_guid,
        )
        stop_buf = self._alloc_properties_buffer(set_owner_guid=True)
        stop_rc = int(
            self._advapi.ControlTraceW(0, self.session_name, stop_buf, EVENT_TRACE_CONTROL_STOP)
        )
        if stop_rc not in (ERROR_SUCCESS, ERROR_WMI_INSTANCE_NOT_FOUND):
            return (
                False,
                stop_rc,
                f"Failed to stop owned orphaned ETW session (win32_error={stop_rc})",
            )
        return True, ERROR_SUCCESS, "stopped_owned_orphan"

    def _stop_current_session(self) -> None:
        buf = self._alloc_properties_buffer(set_owner_guid=True)
        self._advapi.ControlTraceW(
            self._session_handle, self.session_name, buf, EVENT_TRACE_CONTROL_STOP
        )

    def start(self, on_event: object, on_consumer_exit: object = None) -> tuple[bool, int, str]:
        self._on_event = on_event
        self._on_consumer_exit = on_consumer_exit
        self._stop_flag.clear()

        # Acquire live-instance ETW session ownership BEFORE inspecting/stopping any session
        # so a coexisting CLI/service instance degrades to polling instead of stealing our session.
        own_ok, own_rc, own_msg = self._ownership_guard.acquire()
        if not own_ok:
            logger.warning(own_msg)
            return False, own_rc, own_msg

        # Verify ownership before cleaning up any pre-existing orphaned session with the same name
        clean_ok, clean_rc, clean_msg = self._stop_owned_session_if_present()
        if not clean_ok:
            self._ownership_guard.release()
            return False, clean_rc, clean_msg

        props_buf = self._alloc_properties_buffer(set_owner_guid=True)
        handle = ctypes.c_uint64(0)
        rc = self._advapi.StartTraceW(ctypes.byref(handle), self.session_name, props_buf)
        if rc != ERROR_SUCCESS:
            self._ownership_guard.release()
            if rc == ERROR_ACCESS_DENIED:
                return (
                    False,
                    int(rc),
                    "StartTraceW returned ERROR_ACCESS_DENIED (5); real-time ETW session "
                    "(EVENT_TRACE_REAL_TIME_MODE, non-SystemLogger) requires Performance Log Users "
                    "or elevated Administrator/service privileges",
                )
            return False, int(rc), f"StartTraceW failed with win32_error={rc}"

        self._session_handle = handle

        # Enable Microsoft-Windows-Kernel-Process (WINEVENT_KEYWORD_PROCESS = 0x10)
        rc_en = self._advapi.EnableTraceEx2(
            self._session_handle,
            ctypes.byref(self._provider_guid),
            EVENT_CONTROL_CODE_ENABLE_PROVIDER,
            TRACE_LEVEL_INFORMATION,
            WINEVENT_KEYWORD_PROCESS,
            0,
            0,
            None,
        )
        if rc_en != ERROR_SUCCESS:
            self._stop_current_session()
            self._session_handle = ctypes.c_uint64(0)
            self._ownership_guard.release()
            return False, int(rc_en), f"EnableTraceEx2 failed with win32_error={rc_en}"

        self._cb_record_ref = _EVENT_RECORD_CALLBACK(self._handle_event_record)
        self._cb_buffer_ref = _BUFFER_CALLBACK(self._buffer_callback)

        logfile = _EVENT_TRACE_LOGFILEW()
        logfile.LoggerName = self.session_name
        logfile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD
        logfile.EventRecordCallback = self._cb_record_ref
        logfile.BufferCallback = self._cb_buffer_ref

        trace_h = self._advapi.OpenTraceW(ctypes.byref(logfile))
        if trace_h == INVALID_PROCESSTRACE_HANDLE:
            self._stop_current_session()
            self._session_handle = ctypes.c_uint64(0)
            self._ownership_guard.release()
            return False, -1, "OpenTraceW returned INVALID_PROCESSTRACE_HANDLE"

        self._trace_handle = ctypes.c_uint64(trace_h)

        def _consumer_loop() -> None:
            handles = (ctypes.c_uint64 * 1)(self._trace_handle.value)
            rc_pt = self._advapi.ProcessTrace(handles, 1, None, None)
            if not self._stop_flag.is_set() and self._on_consumer_exit is not None:
                self._on_consumer_exit(int(rc_pt))

        self._consumer_thread = threading.Thread(
            target=_consumer_loop,
            name="wsm-etw-consumer",
            daemon=True,
        )
        self._consumer_thread.start()

        # Request ProcessRundown (Event ID 15) AFTER consumer is attached so events are delivered
        self._advapi.EnableTraceEx2(
            self._session_handle,
            ctypes.byref(self._provider_guid),
            EVENT_CONTROL_CODE_CAPTURE_STATE,
            TRACE_LEVEL_INFORMATION,
            WINEVENT_KEYWORD_PROCESS,
            0,
            0,
            None,
        )
        return True, 0, "ok"

    def query_loss_counters(self) -> KernelLossCounters:
        if not self._session_handle.value:
            return KernelLossCounters()
        buf = self._alloc_properties_buffer(set_owner_guid=False)
        rc = self._advapi.ControlTraceW(
            self._session_handle, self.session_name, buf, EVENT_TRACE_CONTROL_QUERY
        )
        if rc != ERROR_SUCCESS:
            return KernelLossCounters()
        props = _EVENT_TRACE_PROPERTIES.from_buffer(buf)
        return KernelLossCounters(
            etw_events_lost=int(props.EventsLost),
            etw_buffers_lost=int(props.RealTimeBuffersLost),
        )

    def stop(self) -> None:
        self._stop_flag.set()
        if self._session_handle.value:
            try:
                self._advapi.EnableTraceEx2(
                    self._session_handle,
                    ctypes.byref(self._provider_guid),
                    EVENT_CONTROL_CODE_DISABLE_PROVIDER,
                    0,
                    0,
                    0,
                    0,
                    None,
                )
            except Exception:
                pass
            self._stop_current_session()
            self._session_handle = ctypes.c_uint64(0)

        if self._trace_handle.value != INVALID_PROCESSTRACE_HANDLE:
            try:
                self._advapi.CloseTrace(self._trace_handle)
            except Exception:
                pass
            self._trace_handle = ctypes.c_uint64(INVALID_PROCESSTRACE_HANDLE)

        if self._consumer_thread is not None and self._consumer_thread.is_alive():
            self._consumer_thread.join(timeout=3.0)
        self._consumer_thread = None
        self._ownership_guard.release()


class EtwProcessMonitor:
    """High-level non-blocking ETW monitor with bounded queue, recovery, and stats reporting."""

    def __init__(
        self,
        enabled: bool = True,
        session_name: str = DEFAULT_ETW_SESSION_NAME,
        max_queue_size: int = 4096,
        short_lived_threshold_ms: float = 2500.0,
        reconnect_backoff_seconds: float = 30.0,
        backend: EtwSessionBackend | None = None,
        seed_preexisting: bool = True,
    ) -> None:
        self.enabled = enabled
        self.session_name = session_name
        self.max_queue_size = max(16, int(max_queue_size))
        self.reconnect_backoff_seconds = max(1.0, float(reconnect_backoff_seconds))
        self._seed_preexisting = seed_preexisting
        self._backend: EtwSessionBackend = backend or Win32EtwProcessBackend(
            session_name=session_name
        )
        self.correlator = EtwProcessCorrelator(
            short_lived_threshold_ms=short_lived_threshold_ms
        )

        self._lock = threading.RLock()
        self._raw_queue: queue.Queue[RawEtwProcessEvent] = queue.Queue(maxsize=self.max_queue_size)
        self._status: str = "disabled" if not enabled else "stopped"
        self._detail: str = ""
        self._last_start_attempt_mono: float = 0.0
        self._needs_reconnect: bool = False

        # Strictly separated counters
        self.events_received: int = 0
        self.app_queue_dropped: int = 0
        self._last_event_ns: int | None = None
        self._last_activity_ns: int | None = None
        self._last_kernel_loss = KernelLossCounters()

    @property
    def status(self) -> str:
        with self._lock:
            return self._status

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._status == "running"

    @property
    def queue_depth(self) -> int:
        return self._raw_queue.qsize()

    def _on_raw_event(self, raw: RawEtwProcessEvent) -> None:
        now_ns = time.time_ns()
        self.events_received += 1
        self._last_event_ns = raw.event_timestamp_ns or now_ns
        self._last_activity_ns = now_ns
        try:
            self._raw_queue.put_nowait(raw)
        except queue.Full:
            self.app_queue_dropped += 1

    def _on_consumer_exit(self, rc: int) -> None:
        with self._lock:
            if self._status == "running":
                self._status = "reconnecting"
                self._needs_reconnect = True
                self._detail = f"ProcessTrace exited unexpectedly (rc={rc}); reconnect scheduled"
                logger.warning(self._detail)

    def start(self) -> bool:
        if not self.enabled:
            with self._lock:
                self._status = "disabled"
                self._detail = "ETW disabled by configuration"
            return False

        with self._lock:
            self._last_start_attempt_mono = time.monotonic()
            self._needs_reconnect = False
            if self._seed_preexisting and self.correlator.active_count == 0:
                try:
                    seeded = self.correlator.seed_preexisting_from_psutil()
                    logger.info("Seeded %d preexisting processes before ETW start", seeded)
                except Exception as exc:
                    logger.warning("Preexisting process seed warning: %s", exc)

            # Support backends with 1-arg or 2-arg start signature
            start_fn = self._backend.start
            try:
                ok, err, detail = start_fn(self._on_raw_event, self._on_consumer_exit)  # type: ignore[call-arg]
            except TypeError:
                ok, err, detail = start_fn(self._on_raw_event)

            self._last_activity_ns = time.time_ns()
            if ok:
                self._status = "running"
                self._detail = detail
                logger.info(
                    "ETW session '%s' started (provider=%s, pid=%d)",
                    self.session_name,
                    KERNEL_PROCESS_PROVIDER_GUID,
                    os.getpid(),
                )
                return True

            if err == ERROR_ACCESS_DENIED:
                self._status = "access_denied"
            elif err == ERROR_ALREADY_EXISTS:
                self._status = "conflict"
            else:
                self._status = "error"
            self._detail = detail
            logger.warning("ETW session '%s' unavailable (%s): %s", self.session_name, self._status, detail)
            return False

    def maybe_reconnect(self) -> bool:
        """Attempt bounded recovery if the ETW session dropped or previously errored."""
        if not self.enabled:
            return False
        with self._lock:
            if self._status == "running" and not self._needs_reconnect:
                return True
            if self._status == "access_denied":
                # Do not spam StartTraceW when process token lacks ETW privileges
                return False
            now_mono = time.monotonic()
            if (now_mono - self._last_start_attempt_mono) < self.reconnect_backoff_seconds:
                return False

        logger.info("Attempting ETW session recovery for '%s'...", self.session_name)
        try:
            self._backend.stop()
        except Exception:
            pass
        return self.start()

    def drain_events(self, max_items: int = 2000) -> list[ProcessEvent]:
        """Drain queued raw ETW events and correlate them without blocking MonitorEngine."""
        out: list[ProcessEvent] = []
        processed = 0
        while processed < max_items:
            try:
                raw = self._raw_queue.get_nowait()
            except queue.Empty:
                break
            processed += 1
            emitted = self.correlator.process_raw_event(raw)
            if emitted:
                out.extend(emitted)
        return out

    def build_stats_record(self) -> EtwStatsRecord:
        """Capture current ETW health, separating kernel ETW losses from app queue drops."""
        now_ns = time.time_ns()
        if self.is_running:
            try:
                self._last_kernel_loss = self._backend.query_loss_counters()
            except Exception as exc:
                logger.debug("ETW query_loss_counters error: %s", exc)

        with self._lock:
            status = self._status
            base_detail = self._detail
            last_ev_ns = self._last_event_ns
            last_act_ns = self._last_activity_ns
            k_loss = self._last_kernel_loss

        detail = (
            f"{base_detail} | rundown={self.correlator.rundown_received}"
            if self.correlator.rundown_received > 0
            else base_detail
        )

        return EtwStatsRecord(
            timestamp_utc=format_utc_from_ns(now_ns),
            timestamp_ns=now_ns,
            session_name=self.session_name,
            session_status=status,
            events_received=self.events_received,
            events_processed=self.correlator.events_processed,
            etw_events_lost=k_loss.etw_events_lost,
            etw_buffers_lost=k_loss.etw_buffers_lost,
            app_queue_dropped=self.app_queue_dropped,
            active_tracked_processes=self.correlator.active_count,
            short_lived_detected=self.correlator.short_lived_detected,
            last_event_utc=format_utc_from_ns(last_ev_ns) if last_ev_ns else None,
            last_event_ns=last_ev_ns,
            last_activity_utc=format_utc_from_ns(last_act_ns) if last_act_ns else None,
            last_activity_ns=last_act_ns,
            detail=detail,
            provenance=DataProvenance.MEASURED,
        )

    def stop(self) -> list[ProcessEvent]:
        """Stop the ETW session cleanly and drain any remaining buffered events."""
        with self._lock:
            was_running = self._status == "running"
            if self.enabled:
                self._status = "stopped"
                self._needs_reconnect = False
                self._last_activity_ns = time.time_ns()

        if was_running:
            try:
                self._last_kernel_loss = self._backend.query_loss_counters()
            except Exception:
                pass
        try:
            self._backend.stop()
        except Exception as exc:
            logger.debug("ETW backend stop warning: %s", exc)

        remaining = self.drain_events(max_items=self.max_queue_size)
        if was_running:
            logger.info(
                "ETW session '%s' stopped cleanly | received=%d processed=%d "
                "etw_lost=%d buffers_lost=%d app_dropped=%d short_lived=%d",
                self.session_name,
                self.events_received,
                self.correlator.events_processed,
                self._last_kernel_loss.etw_events_lost,
                self._last_kernel_loss.etw_buffers_lost,
                self.app_queue_dropped,
                self.correlator.short_lived_detected,
            )
        return remaining
