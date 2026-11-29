"""Automated tests for Boot Monitor & Windows Event Log (wevtapi.dll)."""

from __future__ import annotations

import json
import time
from pathlib import Path

from engine.database import MonitorDatabase, format_utc_from_ns
from engine.event_monitor import (
    DIAG_PERF_CHANNEL,
    SYSTEM_CHANNEL,
    ChannelLogInfo,
    ChannelQueryStatus,
    EventLogMonitor,
    ScmClassificationConfig,
    build_channel_xpath,
    parse_event_xml,
)
from shared.constants import DataProvenance
from shared.models import SessionRecord


def _xml(
    provider: str,
    event_id: int,
    record_id: int,
    channel: str = SYSTEM_CHANNEL,
    level: int = 4,
    sys_time: str = "2026-11-28T23:18:18.1294567Z",
    data_items: dict[str, str] | None = None,
) -> str:
    data_xml = ""
    if data_items:
        inner = "".join(
            f'<Data Name="{k}">{v}</Data>' for k, v in data_items.items()
        )
        data_xml = f"<EventData>{inner}</EventData>"
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        "<System>"
        f"<Provider Name='{provider}'/>"
        f"<EventID>{event_id}</EventID>"
        f"<Level>{level}</Level>"
        f"<TimeCreated SystemTime='{sys_time}'/>"
        f"<EventRecordID>{record_id}</EventRecordID>"
        f"<Channel>{channel}</Channel>"
        "</System>"
        f"{data_xml}"
        "</Event>"
    )


class _FakeEventReader:
    def __init__(
        self,
        responses: dict[str, tuple[list[str], ChannelQueryStatus]],
        delay_s: float = 0.0,
        log_infos: dict[str, ChannelLogInfo] | None = None,
    ) -> None:
        self.responses = responses
        self.delay_s = delay_s
        self.log_infos = log_infos or {}
        self.seen_xpaths: list[tuple[str, str]] = []
        self.query_calls = 0
        self.cancel_calls = 0

    def query_channel_xml(
        self,
        channel: str,
        xpath: str,
        max_events: int,
        timeout_ms: int,
    ) -> tuple[list[str], ChannelQueryStatus]:
        self.query_calls += 1
        self.seen_xpaths.append((channel, xpath))
        if self.delay_s > 0:
            time.sleep(self.delay_s)
        return self.responses.get(
            channel,
            ([], ChannelQueryStatus(channel=channel, status="empty", events_found=0)),
        )

    def get_channel_log_info(self, channel: str) -> ChannelLogInfo | None:
        return self.log_infos.get(channel)

    def cancel_active_query(self) -> bool:
        self.cancel_calls += 1
        return True


def test_parse_and_classify_boot_shutdown_sleep_unexpected_and_service_filtering() -> None:
    collected_utc = "2026-11-29T02:30:00.000Z"

    ev_boot = parse_event_xml(
        _xml("Microsoft-Windows-Kernel-General", 12, 1001), collected_utc
    )
    assert ev_boot is not None
    assert ev_boot.category == "boot"
    assert ev_boot.provenance == DataProvenance.EVENT_LOG_RECONSTRUCTED
    assert ev_boot.timestamp_utc == "2026-11-28T23:18:18.129Z"

    # Unexpected shutdown (41) MUST NOT claim definitive root cause
    ev_41 = parse_event_xml(
        _xml(
            "Microsoft-Windows-Kernel-Power",
            41,
            1002,
            level=1,
            data_items={"BugcheckCode": "0"},
        ),
        collected_utc,
    )
    assert ev_41 is not None
    assert ev_41.category == "unexpected_shutdown"
    assert ev_41.level == "CRITICAL"
    assert "not assumed" in ev_41.description.lower()

    # Sleep (42) and Resume (Power-Troubleshooter 1)
    ev_sleep = parse_event_xml(
        _xml("Microsoft-Windows-Kernel-Power", 42, 1003, data_items={"Reason": "4"}),
        collected_utc,
    )
    assert ev_sleep is not None and ev_sleep.category == "sleep"

    ev_wake = parse_event_xml(
        _xml(
            "Microsoft-Windows-Power-Troubleshooter",
            1,
            1004,
            data_items={"WakeSourceText": "Power Button"},
        ),
        collected_utc,
    )
    assert ev_wake is not None and ev_wake.category == "resume"

    # Planned restart (User32 1074)
    ev_1074 = parse_event_xml(
        _xml(
            "User32",
            1074,
            1005,
            data_items={"param1": "C:\\Windows\\System32\\RuntimeBroker.exe", "param5": "restart"},
        ),
        collected_utc,
    )
    assert ev_1074 is not None and ev_1074.category == "restart"

    # SCM 7036 noise for unrelated service is filtered out, own service is kept
    ev_other_svc = parse_event_xml(
        _xml(
            "Service Control Manager",
            7036,
            1006,
            data_items={"param1": "Print Spooler", "param2": "running"},
        ),
        collected_utc,
    )
    assert ev_other_svc is None

    ev_own_svc = parse_event_xml(
        _xml(
            "Service Control Manager",
            7036,
            1007,
            data_items={"param1": "WindowsSystemMonitorEngine", "param2": "running"},
        ),
        collected_utc,
    )
    assert ev_own_svc is not None and ev_own_svc.category == "monitor_service_lifecycle"

    # Boot performance (Diagnostics-Performance 100)
    ev_perf = parse_event_xml(
        _xml(
            "Microsoft-Windows-Diagnostics-Performance",
            100,
            55,
            channel=DIAG_PERF_CHANNEL,
            data_items={"BootTime": "18450"},
        ),
        collected_utc,
    )
    assert ev_perf is not None
    assert ev_perf.category == "boot_performance"
    assert "18450" in ev_perf.description

    # Malformed XML returns None safely (never raises or creates fake event)
    assert parse_event_xml("<broken><xml", collected_utc) is None


def test_empty_access_denied_and_timeout_do_not_create_fake_events() -> None:
    reader = _FakeEventReader(
        responses={
            SYSTEM_CHANNEL: (
                [],
                ChannelQueryStatus(channel=SYSTEM_CHANNEL, status="empty", events_found=0),
            ),
            DIAG_PERF_CHANNEL: (
                [],
                ChannelQueryStatus(
                    channel=DIAG_PERF_CHANNEL,
                    status="access_denied",
                    win32_error=5,
                    detail="ERROR_ACCESS_DENIED",
                ),
            ),
        }
    )
    mon = EventLogMonitor(enabled=True, reader=reader)
    res = mon.collect_sync()
    assert res.events == []
    by_ch = {s.channel: s for s in res.channel_statuses}
    assert by_ch[SYSTEM_CHANNEL].status == "empty"
    assert by_ch[SYSTEM_CHANNEL].win32_error == 0
    assert by_ch[DIAG_PERF_CHANNEL].status == "access_denied"
    assert by_ch[DIAG_PERF_CHANNEL].win32_error == 5


def test_persistent_deduplication_distinct_timestamps_and_incremental_cursors(
    tmp_path: Path,
) -> None:
    xml_boot = _xml(
        "Microsoft-Windows-Kernel-General",
        12,
        5001,
        sys_time="2026-11-28T20:18:18.1290000Z",
    )
    xml_perf = _xml(
        "Microsoft-Windows-Diagnostics-Performance",
        100,
        77,
        channel=DIAG_PERF_CHANNEL,
        sys_time="2026-11-28T20:18:40.0000000Z",
        data_items={"BootTime": "19200"},
    )
    reader = _FakeEventReader(
        responses={
            SYSTEM_CHANNEL: (
                [xml_boot],
                ChannelQueryStatus(channel=SYSTEM_CHANNEL, status="ok", events_found=1),
            ),
            DIAG_PERF_CHANNEL: (
                [xml_perf],
                ChannelQueryStatus(channel=DIAG_PERF_CHANNEL, status="ok", events_found=1),
            ),
        }
    )

    db = MonitorDatabase(tmp_path / "ev_test.db")
    db.open()
    try:
        now_ns = time.time_ns()
        now_utc = format_utc_from_ns(now_ns)
        db.register_session(
            SessionRecord(
                session_id="sess-ev",
                hostname="HOST",
                os_version="Windows 11",
                cpu_model="i7",
                ram_total_bytes=8 * 1024**3,
                windows_boot_utc=now_utc,
                engine_start_utc=now_utc,
                engine_start_ns=now_ns,
            )
        )

        mon = EventLogMonitor(enabled=True, reader=reader)
        res1 = mon.collect_sync()
        assert len(res1.events) == 2

        inserted1 = db.insert_system_events("sess-ev", res1.events)
        assert inserted1 == 2

        # Re-inserting identical records must be idempotent (0 duplicates)
        inserted2 = db.insert_system_events("sess-ev", res1.events)
        assert inserted2 == 0

        # Verify event_time_utc, collected_utc, and persisted_utc are all explicitly recorded
        row = db._require_conn().execute(
            "SELECT timestamp_utc, raw_excerpt FROM system_events WHERE event_record_id = 5001"
        ).fetchone()
        assert row is not None
        meta = json.loads(row["raw_excerpt"])
        assert meta["event_time_utc"] == "2026-11-28T20:18:18.129Z"
        assert "collected_utc" in meta
        assert "persisted_utc" in meta
        assert meta["event_time_utc"] != meta["persisted_utc"]

        # Verify persistent cursor restoration
        cursors = db.get_last_system_event_record_ids()
        assert cursors == {SYSTEM_CHANNEL: 5001, DIAG_PERF_CHANNEL: 77}

        xpath_next = build_channel_xpath("*[System[EventID=12]]", cursors[SYSTEM_CHANNEL], None)
        assert "EventRecordID > 5001" in xpath_next
    finally:
        db.close()


def test_event_monitor_nonblocking_poll_does_not_stall_engine() -> None:
    slow_reader = _FakeEventReader(responses={}, delay_s=0.15)
    mon = EventLogMonitor(enabled=True, reader=slow_reader, poll_interval_seconds=60.0)
    mon.initialize()
    try:
        t0 = time.monotonic()
        first = mon.poll_nonblocking()
        elapsed = time.monotonic() - t0
        assert first is None
        assert elapsed < 0.1  # Must not block main Engine loop!

        # 2 channels * 0.15 s = 0.30 s -> wait 0.55 s for completion
        time.sleep(0.55)
        done = mon.poll_nonblocking()
        assert done is not None
        assert len(done.channel_statuses) == 2
    finally:
        mon.shutdown()


def test_stalled_native_call_triggers_single_evt_cancel_and_no_future_pileup() -> None:
    # 2 channels * 0.40s = 0.80s > query_timeout_seconds (0.50s)
    stalled_reader = _FakeEventReader(responses={}, delay_s=0.40)
    mon = EventLogMonitor(
        enabled=True,
        reader=stalled_reader,
        poll_interval_seconds=5.0,
        query_timeout_seconds=0.5,
    )
    mon.initialize()
    try:
        # Submit single background query
        assert mon.poll_nonblocking() is None
        # Repeatedly poll past timeout; must stay non-blocking and NOT queue extra Futures
        time.sleep(0.55)
        assert mon.poll_nonblocking() is None
        assert mon.poll_nonblocking() is None
        assert mon.inflight_stalled is True
        assert stalled_reader.cancel_calls == 1
        assert any(s.status == "stalled_waiting_native" for s in mon.last_statuses)

        # Once the blocked native call eventually finishes, monitor recovers cleanly
        time.sleep(0.45)
        done = mon.poll_nonblocking()
        assert done is not None
        assert mon.inflight_stalled is False
        # Exactly 1 collection pass (2 channel queries), zero Future accumulation
        assert stalled_reader.query_calls == 2
    finally:
        mon.shutdown()


def test_event_log_clear_detection_resets_cursor_and_captures_new_events() -> None:
    xml_after_clear = _xml(
        "Microsoft-Windows-Eventlog",
        104,
        5,
        data_items={"Channel": "System"},
    )
    reader = _FakeEventReader(
        responses={
            SYSTEM_CHANNEL: (
                [xml_after_clear],
                ChannelQueryStatus(channel=SYSTEM_CHANNEL, status="ok", events_found=1),
            ),
        },
        log_infos={
            SYSTEM_CHANNEL: ChannelLogInfo(
                channel=SYSTEM_CHANNEL,
                creation_filetime=133700000000000000,
                oldest_record_number=1,
                newest_record_number=5,
                record_count=5,
            )
        },
    )
    mon = EventLogMonitor(
        enabled=True,
        reader=reader,
        initial_cursors={SYSTEM_CHANNEL: 69472},
    )
    res = mon.collect_sync()

    # Stored cursor (69472) > current max (5) -> clear detected, cursor reset, new event collected!
    sys_status = next(s for s in res.channel_statuses if s.channel == SYSTEM_CHANNEL)
    assert sys_status.log_cleared_detected is True
    assert len(res.events) == 1
    assert res.events[0].category == "eventlog_cleared"
    assert res.events[0].event_record_id == 5
    # Verify XPath did NOT keep stale EventRecordID > 69472
    sys_xpath = next(xp for ch, xp in reader.seen_xpaths if ch == SYSTEM_CHANNEL)
    assert "EventRecordID > 69472" not in sys_xpath


def test_scm_classification_separates_monitor_core_windows_and_third_party() -> None:
    collected_utc = "2026-11-29T02:45:00.000Z"

    # 1. Monitor's own service failure
    ev_mon = parse_event_xml(
        _xml(
            "Service Control Manager",
            7031,
            2001,
            level=2,
            data_items={"param1": "WindowsSystemMonitorEngine"},
        ),
        collected_utc,
    )
    assert ev_mon is not None
    assert ev_mon.category == "monitor_service_error"
    assert ev_mon.level == "ERROR"
    assert json.loads(ev_mon.raw_excerpt)["service_scope"] == "monitor"

    # 2. Core Windows service failure
    ev_core = parse_event_xml(
        _xml(
            "Service Control Manager",
            7031,
            2002,
            level=2,
            data_items={"param1": "RpcSs"},
        ),
        collected_utc,
    )
    assert ev_core is not None
    assert ev_core.category == "core_windows_service_error"
    assert ev_core.level == "ERROR"
    assert json.loads(ev_core.raw_excerpt)["service_scope"] == "windows_core"

    # 3. Third-party/optional service failure (never classified as CRITICAL OS failure)
    ev_third = parse_event_xml(
        _xml(
            "Service Control Manager",
            7024,
            2003,
            level=1,  # Even if raw level is CRITICAL, third-party is not escalated as OS critical
            data_items={"param1": "XboxService"},
        ),
        collected_utc,
    )
    assert ev_third is not None
    assert ev_third.category == "third_party_service_error"
    assert ev_third.level == "WARNING"
    meta3 = json.loads(ev_third.raw_excerpt)
    assert meta3["service_scope"] == "third_party"
    assert meta3["raw_level"] == "CRITICAL"

    # 4. Custom configurable SCM category overrides
    custom_cfg = ScmClassificationConfig(core_windows_services=("customcriticalsvc",))
    ev_custom = parse_event_xml(
        _xml(
            "Service Control Manager",
            7034,
            2004,
            level=2,
            data_items={"param1": "CustomCriticalSvc"},
        ),
        collected_utc,
        scm_config=custom_cfg,
    )
    assert ev_custom is not None
    assert ev_custom.category == "core_windows_service_error"

