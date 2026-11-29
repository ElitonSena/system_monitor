"""Automated tests for ETW Microsoft-Windows-Kernel-Process monitor and correlator."""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

from engine.database import MonitorDatabase, format_utc_from_ns
from engine.etw_process_monitor import (
    ERROR_ACCESS_DENIED,
    ERROR_ALREADY_EXISTS,
    EVENT_ID_PROCESS_RUNDOWN,
    EVENT_ID_PROCESS_START,
    EVENT_ID_PROCESS_STOP,
    FILETIME_UNIX_EPOCH_TICKS,
    WSM_ETW_SESSION_GUID,
    EtwProcessCorrelator,
    EtwProcessMonitor,
    KernelLossCounters,
    RawEtwProcessEvent,
    Win32EtwProcessBackend,
    basename_from_image_path,
    filetime_to_epoch_ns,
)
from engine.process_tracker import ProcessTracker
from shared.constants import DataProvenance, ProcessEventType
from shared.models import SessionRecord


class _FakeEtwBackend:
    def __init__(
        self,
        start_results: list[tuple[bool, int, str]] | None = None,
        kernel_loss: KernelLossCounters | None = None,
    ) -> None:
        self.start_results = list(start_results or [(True, 0, "ok")])
        self.kernel_loss = kernel_loss or KernelLossCounters()
        self.on_event = None
        self.on_consumer_exit = None
        self.start_calls = 0
        self.stop_calls = 0

    def start(self, on_event: object, on_consumer_exit: object = None) -> tuple[bool, int, str]:
        self.start_calls += 1
        self.on_event = on_event
        self.on_consumer_exit = on_consumer_exit
        idx = min(self.start_calls - 1, len(self.start_results) - 1)
        return self.start_results[idx]

    def query_loss_counters(self) -> KernelLossCounters:
        return self.kernel_loss

    def stop(self) -> None:
        self.stop_calls += 1


def test_filetime_and_nt_device_image_path_helpers() -> None:
    # 1 second after Unix epoch -> 1_000_000_000 ns
    assert filetime_to_epoch_ns(FILETIME_UNIX_EPOCH_TICKS + 10_000_000) == 1_000_000_000
    assert filetime_to_epoch_ns(0) == 0
    assert (
        basename_from_image_path(r"\Device\HarddiskVolume3\Windows\System32\conhost.exe")
        == "conhost.exe"
    )
    assert basename_from_image_path("notepad.exe\x00") == "notepad.exe"


def test_etw_create_stop_short_lived_and_duration_correlation() -> None:
    corr = EtwProcessCorrelator(short_lived_threshold_ms=2500.0)
    t_start = 1_796_000_000_000_000_000
    t_stop = t_start + 45_000_000  # 45 ms short-lived process (invisible to 2 s polling)

    ev_start = corr.process_raw_event(
        RawEtwProcessEvent(
            event_id=EVENT_ID_PROCESS_START,
            version=4,
            event_timestamp_ns=t_start,
            pid=8812,
            ppid=1200,
            process_sequence_number=55001,
            parent_sequence_number=100,
            create_time_ns=t_start,
            session_num=1,
            image_name=r"\Device\HarddiskVolume3\Windows\System32\whoami.exe",
        )
    )
    assert len(ev_start) == 1
    assert ev_start[0].event_type == ProcessEventType.CREATED
    assert ev_start[0].name == "whoami.exe"
    assert ev_start[0].ppid == 1200
    assert ev_start[0].session_num == 1
    assert ev_start[0].provenance == DataProvenance.ETW_EVENT
    assert ev_start[0].process_instance_key == f"8812:{t_start}:55001"
    assert corr.active_count == 1

    ev_stop = corr.process_raw_event(
        RawEtwProcessEvent(
            event_id=EVENT_ID_PROCESS_STOP,
            version=2,
            event_timestamp_ns=t_stop,
            pid=8812,
            process_sequence_number=55001,
            create_time_ns=t_start,
            exit_time_ns=t_stop,
            exit_code=0,
            image_name="whoami.exe",
            commit_peak_bytes=4 * 1024 * 1024,
            cpu_cycles=1234567,
            read_kb=12,
            write_kb=0,
        )
    )
    assert len(ev_stop) == 2
    assert ev_stop[0].event_type == ProcessEventType.TERMINATED
    assert ev_stop[0].process_instance_key == ev_start[0].process_instance_key
    assert ev_stop[0].duration_ms == 45.0
    assert ev_stop[0].exit_code == 0
    assert ev_stop[0].ppid == 1200  # Preserved from ProcessStart correlation
    assert ev_stop[1].event_type == ProcessEventType.SHORT_LIVED
    assert ev_stop[1].duration_ms == 45.0
    assert corr.short_lived_detected == 1
    assert corr.active_count == 0


def test_etw_pid_reuse_with_out_of_order_stop_never_misassociates() -> None:
    corr = EtwProcessCorrelator(short_lived_threshold_ms=2500.0)
    t_a_start = 1_796_000_001_000_000_000
    t_b_start = t_a_start + 5_000_000_000  # 5 s later, Windows reuses PID 4040
    t_a_stop = t_a_start + 4_900_000_000   # Process A actually exited slightly before B started

    # Instance A starts on PID 4040 (seq=101)
    start_a = corr.process_raw_event(
        RawEtwProcessEvent(
            event_id=EVENT_ID_PROCESS_START,
            version=4,
            event_timestamp_ns=t_a_start,
            pid=4040,
            ppid=500,
            process_sequence_number=101,
            create_time_ns=t_a_start,
            image_name=r"\Device\HarddiskVolume3\first.exe",
        )
    )
    # Instance B starts on the SAME PID 4040 (seq=202) before A's Stop arrives in buffer
    start_b = corr.process_raw_event(
        RawEtwProcessEvent(
            event_id=EVENT_ID_PROCESS_START,
            version=4,
            event_timestamp_ns=t_b_start,
            pid=4040,
            ppid=900,
            process_sequence_number=202,
            create_time_ns=t_b_start,
            image_name=r"\Device\HarddiskVolume3\reused.exe",
        )
    )
    assert start_a[0].process_instance_key != start_b[0].process_instance_key
    assert corr.active_count == 2

    # Late Stop arrives for Instance A (seq=101) -> MUST match A, leaving B active!
    stop_a = corr.process_raw_event(
        RawEtwProcessEvent(
            event_id=EVENT_ID_PROCESS_STOP,
            version=2,
            event_timestamp_ns=t_a_stop,
            pid=4040,
            process_sequence_number=101,
            create_time_ns=t_a_start,
            exit_time_ns=t_a_stop,
            exit_code=0,
            image_name="first.exe",
        )
    )
    assert stop_a[0].process_instance_key == start_a[0].process_instance_key
    assert stop_a[0].name == "first.exe"
    assert stop_a[0].ppid == 500
    assert corr.active_count == 1  # Instance B is still active!

    # Now Instance B exits -> matches B with its own key & ppid=900
    stop_b = corr.process_raw_event(
        RawEtwProcessEvent(
            event_id=EVENT_ID_PROCESS_STOP,
            version=2,
            event_timestamp_ns=t_b_start + 3_000_000_000,
            pid=4040,
            process_sequence_number=202,
            create_time_ns=t_b_start,
            exit_time_ns=t_b_start + 3_000_000_000,
            exit_code=7,
            image_name="reused.exe",
        )
    )
    assert stop_b[0].process_instance_key == start_b[0].process_instance_key
    assert stop_b[0].name == "reused.exe"
    assert stop_b[0].ppid == 900
    assert stop_b[0].exit_code == 7
    assert corr.active_count == 0


def test_preexisting_processes_no_retroactive_create_and_marked_on_stop() -> None:
    corr = EtwProcessCorrelator(short_lived_threshold_ms=2500.0)
    t_old_create = 1_795_999_000_000_000_000
    t_rundown = 1_796_000_000_000_000_000

    # Event ID 15 (ProcessRundown) registers active process WITHOUT emitting CREATED
    ev_rd = corr.process_raw_event(
        RawEtwProcessEvent(
            event_id=EVENT_ID_PROCESS_RUNDOWN,
            version=2,
            event_timestamp_ns=t_rundown,
            pid=3333,
            ppid=700,
            process_sequence_number=77,
            create_time_ns=t_old_create,
            session_num=0,
            image_name=r"\Device\HarddiskVolume3\Windows\System32\svchost.exe",
        )
    )
    assert ev_rd == []
    assert corr.active_count == 1

    # When that preexisting process stops later, it emits TERMINATED with is_preexisting=True
    # and does NOT emit a false SHORT_LIVED event
    ev_stop = corr.process_raw_event(
        RawEtwProcessEvent(
            event_id=EVENT_ID_PROCESS_STOP,
            version=2,
            event_timestamp_ns=t_rundown + 100_000_000,
            pid=3333,
            process_sequence_number=77,
            create_time_ns=t_old_create,
            exit_time_ns=t_rundown + 100_000_000,
            exit_code=0,
            image_name="svchost.exe",
        )
    )
    assert len(ev_stop) == 1
    assert ev_stop[0].event_type == ProcessEventType.TERMINATED
    assert ev_stop[0].is_preexisting is True
    assert ev_stop[0].ppid == 700
    assert corr.short_lived_detected == 0


def test_etw_kernel_losses_vs_app_queue_drops_recovery_and_sqlite_persistence(
    tmp_path: Path,
) -> None:
    backend = _FakeEtwBackend(
        start_results=[(True, 0, "ok"), (True, 0, "recovered")],
        kernel_loss=KernelLossCounters(etw_events_lost=4, etw_buffers_lost=2),
    )
    mon = EtwProcessMonitor(
        enabled=True,
        max_queue_size=16,
        reconnect_backoff_seconds=1.0,
        backend=backend,
        seed_preexisting=False,
    )
    assert mon.start() is True
    assert mon.is_running is True

    # Push 25 raw events into a 16-slot queue -> 16 queued, 9 dropped by app queue
    base_ts = time.time_ns()
    assert backend.on_event is not None
    for i in range(25):
        backend.on_event(
            RawEtwProcessEvent(
                event_id=EVENT_ID_PROCESS_START,
                version=4,
                event_timestamp_ns=base_ts + i * 1_000_000,
                pid=9000 + i,
                ppid=100,
                process_sequence_number=500 + i,
                create_time_ns=base_ts + i * 1_000_000,
                image_name=rf"\Device\HarddiskVolume3\proc_{i}.exe",
            )
        )

    drained = mon.drain_events()
    assert len(drained) == 16
    stats = mon.build_stats_record()
    assert stats.events_received == 25
    assert stats.events_processed == 16
    assert stats.app_queue_dropped == 9
    assert stats.etw_events_lost == 4
    assert stats.etw_buffers_lost == 2
    assert stats.session_status == "running"
    assert stats.last_event_utc is not None
    assert stats.last_activity_utc is not None

    # Simulate unexpected consumer exit -> reconnect recovery without duplicating already emitted event
    assert backend.on_consumer_exit is not None
    backend.on_consumer_exit(1001)
    assert mon.status == "reconnecting"
    mon._last_start_attempt_mono = time.monotonic() - 5.0
    assert mon.maybe_reconnect() is True
    assert mon.status == "running"
    assert backend.start_calls == 2

    # Re-delivering already seen Start event (pid 9000, seq 500) after reconnect must be deduplicated
    backend.on_event(
        RawEtwProcessEvent(
            event_id=EVENT_ID_PROCESS_START,
            version=4,
            event_timestamp_ns=base_ts,
            pid=9000,
            ppid=100,
            process_sequence_number=500,
            create_time_ns=base_ts,
            image_name=r"\Device\HarddiskVolume3\proc_0.exe",
        )
    )
    assert mon.drain_events() == []

    # Persist drained events + etw_stats into SQLite v3 and verify integrity
    db = MonitorDatabase(tmp_path / "etw_test.db")
    db.open()
    try:
        now_ns = time.time_ns()
        now_utc = format_utc_from_ns(now_ns)
        db.register_session(
            SessionRecord(
                session_id="sess-etw",
                hostname="HOST",
                os_version="Windows 11",
                cpu_model="i7",
                ram_total_bytes=8 * 1024**3,
                windows_boot_utc=now_utc,
                engine_start_utc=now_utc,
                engine_start_ns=now_ns,
            )
        )
        assert db.insert_process_events("sess-etw", drained) == 16
        db.insert_etw_stats("sess-etw", stats)

        counts = db.get_table_counts()
        assert counts["process_events"] == 16
        assert counts["etw_stats"] == 1
        assert db.check_integrity() == (True, "ok")
    finally:
        mon.stop()
        db.close()


def test_etw_access_denied_fails_gracefully_and_does_not_spam_reconnect() -> None:
    backend = _FakeEtwBackend(
        start_results=[(False, ERROR_ACCESS_DENIED, "ERROR_ACCESS_DENIED")]
    )
    mon = EtwProcessMonitor(
        enabled=True,
        reconnect_backoff_seconds=1.0,
        backend=backend,
        seed_preexisting=False,
    )
    assert mon.start() is False
    assert mon.status == "access_denied"
    assert mon.is_running is False
    assert mon.maybe_reconnect() is False
    assert backend.start_calls == 1


def test_process_tracker_suppresses_lifecycle_duplicates_while_etw_active() -> None:
    tracker = ProcessTracker(top_n=30, enable_network_mapping=False)
    tracker.set_etw_active(True)

    t0 = time.time_ns()
    snaps0, evts0 = tracker.collect(format_utc_from_ns(t0), t0, time.monotonic_ns())
    assert len(snaps0) >= 1
    assert evts0 == []

    child = subprocess.Popen(
        [sys.executable, "-u", "-c", "import os, time; print(os.getpid(), flush=True); time.sleep(2.0)"],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert child.stdout is not None
        real_pid = int(child.stdout.readline().strip())
        t1 = time.time_ns()
        snaps1, evts1 = tracker.collect(format_utc_from_ns(t1), t1, time.monotonic_ns())
        # Snapshot is still captured, but CREATED lifecycle event is suppressed while ETW owns it
        assert any(s.pid == real_pid for s in snaps1)
        assert not any(
            e.pid == real_pid and e.event_type == ProcessEventType.CREATED for e in evts1
        )
    finally:
        child.terminate()
        child.wait(timeout=5)

    t2 = time.time_ns()
    _, evts2 = tracker.collect(format_utc_from_ns(t2), t2, time.monotonic_ns())
    assert not any(
        e.pid == real_pid
        and e.event_type in (ProcessEventType.TERMINATED, ProcessEventType.SHORT_LIVED)
        for e in evts2
    )


def test_etw_backend_refuses_to_stop_foreign_session_with_different_guid() -> None:
    backend = Win32EtwProcessBackend(session_name="TestConflictSession")
    foreign_guid = "11111111-2222-3333-4444-555555555555"
    stop_called = False

    def _fake_query() -> tuple[bool, str | None, int]:
        return True, foreign_guid, 0

    def _fake_control_trace(*_args: object) -> int:
        nonlocal stop_called
        stop_called = True
        return 0

    backend._query_existing_session_guid = _fake_query  # type: ignore[method-assign]
    backend._advapi = type("_FakeAdvapi", (), {"ControlTraceW": staticmethod(_fake_control_trace)})()

    ok, rc, msg = backend._stop_owned_session_if_present()
    assert ok is False
    assert rc == ERROR_ALREADY_EXISTS
    assert foreign_guid in msg
    assert stop_called is False  # Foreign session MUST NOT be stopped!

    # Matching our own WSM_ETW_SESSION_GUID -> safe to stop orphaned session
    backend._query_existing_session_guid = lambda: (True, WSM_ETW_SESSION_GUID, 0)  # type: ignore[method-assign]
    ok2, rc2, msg2 = backend._stop_owned_session_if_present()
    assert ok2 is True
    assert rc2 == 0
    assert msg2 == "stopped_owned_orphan"
    assert stop_called is True

