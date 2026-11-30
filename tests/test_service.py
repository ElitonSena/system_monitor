"""Stage 4.6 tests: DataDirLock, ETW contention, unidirectional IPC, SessionPhase, and Service host."""

from __future__ import annotations

import ctypes
import json
import sqlite3
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any

import psutil
import pytest
import pywintypes
import win32con
import win32file
import win32pipe
import win32service

from engine.collector import TelemetryCollector
from engine.config import load_config, resolve_service_base_dir
from engine.etw_process_monitor import (
    ERROR_ALREADY_EXISTS,
    EtwProcessMonitor,
    KernelLossCounters,
    _EtwSessionOwnershipGuard,
)
from engine.instance_lock import (
    ERROR_ACCESS_DENIED,
    ERROR_LOCK_VIOLATION,
    INVALID_HANDLE_VALUE,
    DataDirLock,
    read_lock_metadata,
)
from engine.ipc_server import (
    DEFAULT_IPC_SDDL,
    ReadOnlyIpcServer,
    read_ipc_snapshot,
    sanitize_ipc_snapshot,
)
from engine.main import MonitorEngine
from engine.service_host import (
    ERROR_SERVICE_DOES_NOT_EXIST,
    ERROR_SERVICE_SPECIFIC_ERROR,
    PBT_APMRESUMEAUTOMATIC,
    PBT_APMSUSPEND,
    SERVICE_CONFIG_PRESHUTDOWN_INFO,
    WTS_SESSION_LOCK,
    WTS_SESSION_LOGOFF,
    WTS_SESSION_LOGON,
    WTS_SESSION_UNLOCK,
    ServiceRuntimeController,
    SessionPhaseCoordinator,
    WindowsSystemMonitorService,
    build_service_bin_path,
    register_service_in_scm,
    set_service_preshutdown_timeout,
)
from shared.constants import LOCK_FILENAME, SessionPhase


def _write_isolated_cfg(tmp_path: Path, pipe_name: str, *, enable_event_log: bool = False) -> Path:
    cfg_path = tmp_path / "config" / "settings.json"
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(
        json.dumps(
            {
                "engine": {
                    "sample_interval_seconds": 0.5,
                    "process_sample_interval_seconds": 0.5,
                    "flush_interval_seconds": 1.0,
                    "max_buffered_samples": 10,
                    "enable_gpu": True,
                    "enable_sensors": True,
                    "enable_event_log": enable_event_log,
                    "enable_etw": False,
                    "enable_ipc": True,
                    "ipc_pipe_name": pipe_name,
                },
                "storage": {
                    "database_path": "data/service_test.db",
                },
                "logging": {
                    "log_dir": "logs",
                },
            }
        ),
        encoding="utf-8",
    )
    return cfg_path


def test_data_dir_lock_same_process_path_normalization_and_no_delete_on_release(
    tmp_path: Path,
) -> None:
    db_a = tmp_path / "DataDir" / "monitor.db"
    # Syntactically different path resolving to the exact same effective data directory
    db_a_alias = tmp_path / "DataDir" / "sub" / ".." / "OTHER.db"

    lock1 = DataDirLock(db_a, mode="service")
    lock2 = DataDirLock(db_a_alias, mode="cli")

    assert lock1.canonical_key == lock2.canonical_key
    assert lock1.lock_path.name == LOCK_FILENAME

    res1 = lock1.acquire()
    assert res1.acquired is True
    assert lock1.is_held is True
    assert lock1.lock_path.exists()

    # Diagnostic metadata is readable while lock is held
    meta = read_lock_metadata(lock1.lock_path)
    assert meta is not None
    assert meta["mode"] == "service"

    # Second instance in the SAME process MUST fail deterministically
    res2 = lock2.acquire()
    assert res2.acquired is False
    assert res2.reason == "already_locked_in_process"
    assert res2.win32_error == ERROR_LOCK_VIOLATION

    # Release MUST NOT remove .monitor_engine.lock from disk
    lock1.release()
    assert lock1.is_held is False
    assert lock1.lock_path.exists()

    # After release, second instance acquires cleanly
    res2_retry = lock2.acquire()
    assert res2_retry.acquired is True
    lock2.release()
    assert lock2.lock_path.exists()


def test_data_dir_lock_cross_process_coexistence_and_abrupt_crash_recovery(
    tmp_path: Path,
) -> None:
    dir_a = tmp_path / "env_a" / "data"
    dir_b = tmp_path / "env_b" / "data"
    db_a = dir_a / "monitor.db"
    db_b = dir_b / "monitor.db"

    child_code = (
        "import os, sys; "
        "from engine.instance_lock import DataDirLock; "
        "lk = DataDirLock(sys.argv[1], mode='service'); "
        "res = lk.acquire(); "
        "assert res.acquired, res; "
        "print(f'LOCKED:{os.getpid()}', flush=True); "
        "sys.stdin.readline()"
    )
    child = subprocess.Popen(
        [sys.executable, "-u", "-c", child_code, str(db_a)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    real_child_pid: int | None = None
    try:
        assert child.stdout is not None
        line = child.stdout.readline().strip()
        assert line.startswith("LOCKED:"), child.stderr.read() if child.stderr else ""
        real_child_pid = int(line.split(":", 1)[1])

        # 1. Parent targeting SAME data directory (even with different db filename) MUST be blocked
        same_dir_lock = DataDirLock(dir_a / "another.db", mode="cli")
        same_res = same_dir_lock.acquire()
        assert same_res.acquired is False
        assert same_res.reason == "already_locked"
        assert same_res.win32_error == ERROR_LOCK_VIOLATION
        assert same_res.holder_metadata is not None
        assert same_res.holder_metadata["pid"] == real_child_pid

        # 2. Parent targeting DIFFERENT data directory MUST coexist freely
        other_dir_lock = DataDirLock(db_b, mode="cli")
        other_res = other_dir_lock.acquire()
        assert other_res.acquired is True
        other_dir_lock.release()

        # 3. Abrupt crash (TerminateProcess on the actual holder PID without release):
        #    kernel frees the lock immediately upon process termination
        holder_proc = psutil.Process(real_child_pid)
        holder_proc.kill()
        holder_proc.wait(timeout=5)
        child.wait(timeout=5)
    finally:
        if real_child_pid is not None and psutil.pid_exists(real_child_pid):
            try:
                psutil.Process(real_child_pid).kill()
            except psutil.Error:
                pass
        if child.poll() is None:
            child.kill()
            child.wait(timeout=5)

    # Lock file remains on disk, yet acquisition succeeds immediately after crash!
    assert (dir_a / LOCK_FILENAME).exists()
    recovered = DataDirLock(db_a, mode="cli")
    rec_res = recovered.acquire()
    assert rec_res.acquired is True
    recovered.release()
    assert (dir_a / LOCK_FILENAME).exists()


def test_data_dir_lock_access_denied_cleans_up_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "restricted" / "monitor.db"
    lock = DataDirLock(db_path, mode="cli")

    def _deny(*_args: Any, **_kwargs: Any) -> int:
        ctypes.set_last_error(ERROR_ACCESS_DENIED)
        return INVALID_HANDLE_VALUE

    monkeypatch.setattr(lock._kernel32, "CreateFileW", _deny)
    res = lock.acquire()
    assert res.acquired is False
    assert res.reason == "access_denied"
    assert res.win32_error == ERROR_ACCESS_DENIED
    assert lock.is_held is False

    # Verify in-process registry was cleanly rolled back (second real lock on same path succeeds)
    lock2 = DataDirLock(db_path, mode="cli")
    res2 = lock2.acquire()
    assert res2.acquired is True
    lock2.release()


def test_etw_session_contention_degrades_gracefully_to_polling(tmp_path: Path) -> None:
    # 1. Ownership guard blocks 2nd live instance on same session name without stopping 1st
    unique_session = f"WSM_Test_ETW_{uuid.uuid4().hex[:8]}"
    g1 = _EtwSessionOwnershipGuard(unique_session)
    g2 = _EtwSessionOwnershipGuard(unique_session)
    try:
        ok1, rc1, _ = g1.acquire()
        assert ok1 is True and rc1 == 0

        ok2, rc2, msg2 = g2.acquire()
        assert ok2 is False
        assert rc2 == ERROR_ALREADY_EXISTS
        assert "polling" in msg2.lower()
    finally:
        g2.release()
        g1.release()

    # 2. EtwProcessMonitor marks conflict cleanly and MonitorEngine continues with polling fallback
    class _ConflictBackend:
        def start(self, _on_event: object, _on_exit: object = None) -> tuple[bool, int, str]:
            return False, ERROR_ALREADY_EXISTS, "ETW session already owned by active service"

        def query_loss_counters(self) -> KernelLossCounters:
            return KernelLossCounters()

        def stop(self) -> None:
            pass

    mon = EtwProcessMonitor(
        enabled=True,
        session_name=unique_session,
        backend=_ConflictBackend(),
        seed_preexisting=False,
    )
    assert mon.start() is False
    assert mon.status == "conflict"
    assert mon.is_running is False

    # MonitorEngine keeps collecting samples cleanly even when ETW is in conflict
    cfg_path = _write_isolated_cfg(tmp_path, pipe_name=rf"\\.\pipe\WSM_Test_{uuid.uuid4().hex[:8]}")
    cfg = load_config(config_path=cfg_path, base_dir=tmp_path)
    cfg.engine.enable_ipc = False
    cfg.engine.enable_etw = True
    engine = MonitorEngine(config=cfg)
    engine.etw_monitor = mon
    engine.run(max_duration_seconds=1.5)
    assert engine.samples_collected >= 1
    assert engine.samples_flushed == engine.samples_collected


def test_unidirectional_ipc_pipe_snapshot_acl_write_denial_and_privacy() -> None:
    pipe_name = rf"\\.\pipe\WSM_Test_IPC_{uuid.uuid4().hex[:10]}"

    def _raw_snapshot() -> dict[str, Any]:
        return {
            "schema_version": 1,
            "app_version": "0.4.6",
            "service_name": "WindowsSystemMonitorEngine",
            "service_state": "running",
            "service_mode": True,
            "session_id": "abc123",
            "started_utc": "2026-11-29T12:00:00.000Z",
            "windows_boot_utc": "2026-11-29T08:00:00.000Z",
            "uptime_seconds": 42.5,
            "snapshot_utc": "2026-11-29T12:00:42.500Z",
            "session_phase": "normal",
            # Forbidden private/internal fields that MUST be stripped by allowlist
            "pid": 9999,
            "db_path": r"C:\ProgramData\WindowsSystemMonitor\data\monitor.db",
            "active_user_session_ids": [1, 2],
            "top_processes": [{"pid": 123, "name": "secret.exe", "cmdline": "--token=xyz"}],
            "engine": {
                "samples_collected": 20,
                "samples_flushed": 20,
                "engine_rss_mb": 28.5,
                "engine_cpu_percent": 0.15,
                "db_schema_version": 3,
                "buffer_depth": 1,  # Forbidden internal field
            },
            "etw": {
                "session_status": "running",
                "events_received": 100,
                "events_processed": 100,
                "etw_events_lost": 0,
                "etw_buffers_lost": 0,
                "app_queue_dropped": 0,
                "active_tracked_processes": 250,
                "short_lived_detected": 12,
                "last_event_utc": "2026-11-29T12:00:41.000Z",
                "last_activity_utc": "2026-11-29T12:00:42.000Z",
            },
            "latest_metrics": {
                "timestamp_utc": "2026-11-29T12:00:42.000Z",
                "cpu_percent": 12.3,
                "ram_percent": 55.0,
                "gpus": [{"gpu_index": 0, "name": "RTX 4050", "status": "available", "temp_c": 46.0}],
                "sensors": [
                    {
                        "hardware_type": "fan",
                        "sensor_name": "CPU Fan",
                        "value": 2400.0,
                        "unit": "RPM",
                        "status": "available",
                        "source_provider": "asus_atkacpi",
                        "provenance": "measured",
                        "detail": "internal-raw-must-strip",
                    }
                ],
            },
        }

    # Verify sanitizer unit invariant directly
    sanitized = sanitize_ipc_snapshot(_raw_snapshot())
    for forbidden in ("pid", "db_path", "active_user_session_ids", "top_processes"):
        assert forbidden not in sanitized
    assert "buffer_depth" not in sanitized["engine"]
    assert "detail" not in sanitized["latest_metrics"]["sensors"][0]

    server = ReadOnlyIpcServer(
        snapshot_provider=_raw_snapshot,
        pipe_name=pipe_name,
        sddl=DEFAULT_IPC_SDDL,
    )
    assert server.start() is True
    try:
        # 1. Inspect actual kernel DACL SDDL on the live Named Pipe
        sddl = server.get_effective_sddl()
        assert sddl is not None
        assert ";;;SY)" in sddl
        assert ";;;BA)" in sddl
        assert ";;;IU)" in sddl
        # Interactive Users MUST NOT receive Generic Write / Generic All
        assert "(A;;GA;;;IU)" not in sddl
        assert "(A;;GW;;;IU)" not in sddl

        # 2. Client opening with GENERIC_WRITE MUST fail with ERROR_ACCESS_DENIED (5)
        with pytest.raises(pywintypes.error) as exc_info:
            win32file.CreateFile(
                pipe_name,
                win32con.GENERIC_WRITE,
                0,
                None,
                win32con.OPEN_EXISTING,
                0,
                None,
            )
        assert exc_info.value.winerror == ERROR_ACCESS_DENIED

        # 3. Client opening with GENERIC_READ receives minimized JSON snapshot cleanly
        snap1 = read_ipc_snapshot(pipe_name, timeout_ms=2000)
        assert snap1["service_state"] == "running"
        assert snap1["engine"]["samples_collected"] == 20
        assert snap1["etw"]["events_received"] == 100
        assert snap1["latest_metrics"]["cpu_percent"] == 12.3
        for forbidden in ("pid", "db_path", "active_user_session_ids", "top_processes"):
            assert forbidden not in snap1

        # 4. Abrupt client disconnect (connect and immediately close without reading) does NOT stall server
        win32pipe.WaitNamedPipe(pipe_name, 1000)
        abrupt_h = win32file.CreateFile(
            pipe_name, win32con.GENERIC_READ, 0, None, win32con.OPEN_EXISTING, 0, None
        )
        win32file.CloseHandle(abrupt_h)

        # 5. Subsequent client still succeeds immediately
        snap2 = read_ipc_snapshot(pipe_name, timeout_ms=2000)
        assert snap2["session_id"] == "abc123"
        assert server.snapshots_served >= 2
    finally:
        t0 = time.perf_counter()
        server.stop()
        assert (time.perf_counter() - t0) < 1.5
        assert server.is_running is False


def test_session_phase_coordinator_multi_session_and_no_boot_regression(tmp_path: Path) -> None:
    coord = SessionPhaseCoordinator(
        login_window_s=15.0,
        post_login_window_s=45.0,
        resumed_window_s=30.0,
    )
    t = 1000.0

    # 1. Zero active sessions -> PRE_LOGIN (never PRE_ENGINE_BOOT)
    phase, boot_done = coord.resolve(now_mono=t)
    assert phase == SessionPhase.PRE_LOGIN
    assert boot_done is False

    # 2. Session 1 logs on -> LOGIN (0..15s) -> POST_LOGIN (15..60s) -> None + boot_done=True
    p_logon, bd_logon = coord.on_session_change(WTS_SESSION_LOGON, 1, now_mono=t)
    assert p_logon == SessionPhase.LOGIN
    assert bd_logon is True

    p_post, bd_post = coord.resolve(now_mono=t + 20.0)
    assert p_post == SessionPhase.POST_LOGIN
    assert bd_post is True

    p_steady, bd_steady = coord.resolve(now_mono=t + 70.0)
    assert p_steady is None
    assert bd_steady is True

    # 3. Verify directly on TelemetryCollector with uptime = 60s (< 180s!) that BOOT NEVER regresses!
    cfg = load_config(base_dir=tmp_path)
    collector = TelemetryCollector(config=cfg, session_id="phase-test")
    collector._boot_epoch_s = time.time() - 60.0  # Only 60s since boot (< 180s)

    # Without boot_done (CLI dev mode): uptime < 180s still yields BOOT
    assert collector._classify_phase(time.time(), 15.0, 0.0, 0.0) == SessionPhase.BOOT

    # Once coordinator completes POST_LOGIN (mark_boot_completed=True, override=None): NEVER BOOT!
    collector.set_phase_override(p_steady, mark_boot_completed=bd_steady)
    assert collector._classify_phase(time.time(), 15.0, 0.0, 0.0) == SessionPhase.NORMAL
    assert collector._classify_phase(time.time(), 85.0, 0.0, 0.0) == SessionPhase.HIGH_LOAD
    assert collector._classify_phase(time.time(), 2.0, 0.0, 0.0) == SessionPhase.IDLE

    # 4. Multi-session: session 2 logs on and off -> session 1 still active (NOT PRE_LOGIN)
    coord.on_session_change(WTS_SESSION_LOGON, 2, now_mono=t + 80.0)
    assert coord.active_session_count == 2
    p_after_s2_off, _ = coord.on_session_change(WTS_SESSION_LOGOFF, 2, now_mono=t + 90.0)
    assert coord.active_session_count == 1
    assert p_after_s2_off is None

    # 5. Lock/unlock updates metadata only without blocking HIGH_LOAD detection
    p_lock, _ = coord.on_session_change(WTS_SESSION_LOCK, 1, now_mono=t + 100.0)
    assert coord.all_sessions_locked is True
    assert p_lock is None
    coord.on_session_change(WTS_SESSION_UNLOCK, 1, now_mono=t + 110.0)
    assert coord.all_sessions_locked is False

    # 6. Power suspend -> SUSPENDED; resume -> transient RESUMED -> returns to None
    p_susp, _ = coord.on_power_event(PBT_APMSUSPEND, now_mono=t + 120.0)
    assert p_susp == SessionPhase.SUSPENDED
    p_res, _ = coord.on_power_event(PBT_APMRESUMEAUTOMATIC, now_mono=t + 130.0)
    assert p_res == SessionPhase.RESUMED
    p_after_res, _ = coord.resolve(now_mono=t + 170.0)
    assert p_after_res is None

    # 7. Last session logs off -> PRE_LOGIN (with boot_done preserved)
    p_all_off, bd_all_off = coord.on_session_change(WTS_SESSION_LOGOFF, 1, now_mono=t + 180.0)
    assert p_all_off == SessionPhase.PRE_LOGIN
    assert bd_all_off is True

    # 8. Shutdown overrides everything terminally
    p_shut, _ = coord.on_shutdown_requested()
    assert p_shut == SessionPhase.SHUTDOWN
    assert coord.on_power_event(PBT_APMRESUMEAUTOMATIC, now_mono=t + 190.0)[0] == SessionPhase.SHUTDOWN


def test_service_controller_stop_and_preshutdown_teardown_timing(tmp_path: Path) -> None:
    pipe_name = rf"\\.\pipe\WSM_Test_Ctrl_{uuid.uuid4().hex[:10]}"
    cfg_path = _write_isolated_cfg(tmp_path, pipe_name=pipe_name, enable_event_log=False)
    cfg = load_config(config_path=cfg_path, base_dir=tmp_path)

    reported_states: list[int] = []
    running_ev = threading.Event()

    def _mock_report(status: int, **_kwargs: Any) -> None:
        reported_states.append(status)
        if status == win32service.SERVICE_RUNNING:
            running_ev.set()

    controller = ServiceRuntimeController(
        config=cfg,
        enable_ipc=True,
        restrict_lock_acl=False,
        checkpoint_interval_s=0.25,
    )
    svc_thread = threading.Thread(
        target=controller.run,
        kwargs={"report_status": _mock_report, "seed_sessions": [1]},
    )
    svc_thread.start()
    try:
        assert running_ev.wait(timeout=10.0), f"Service failed to start: {controller.last_error}"
        # Wait for at least 1 sample to be collected and read live snapshot via IPC
        time.sleep(0.8)
        snap = read_ipc_snapshot(pipe_name, timeout_ms=2000)
        assert snap["service_state"] == "running"
        assert snap["service_mode"] is True

        # Measure real STOP teardown latency (independent of soak test)
        t_stop = time.perf_counter()
        controller.request_stop(reason="stop")
        svc_thread.join(timeout=10.0)
        wall_teardown_s = time.perf_counter() - t_stop
    finally:
        if svc_thread.is_alive():
            controller.request_stop(reason="cleanup")
            svc_thread.join(timeout=5.0)

    assert not svc_thread.is_alive()
    assert wall_teardown_s < 5.0
    assert controller.last_teardown_metrics["stop_reason"] == "stop"
    assert controller.last_teardown_metrics["total_teardown_ms"] < 5000.0
    assert controller.last_teardown_metrics["engine_thread_alive_after_budget"] is False
    assert win32service.SERVICE_START_PENDING in reported_states
    assert win32service.SERVICE_RUNNING in reported_states
    assert win32service.SERVICE_STOP_PENDING in reported_states

    # Verify service.log created, lock released (file kept), and SQLite integrity intact
    assert (cfg.resolved_log_dir / "service.log").exists()
    lock_file = cfg.resolved_db_path.parent / LOCK_FILENAME
    assert lock_file.exists()
    check_lock = DataDirLock(cfg.resolved_db_path, mode="cli")
    assert check_lock.acquire().acquired is True
    check_lock.release()

    conn = sqlite3.connect(str(cfg.resolved_db_path))
    try:
        assert conn.execute("PRAGMA quick_check;").fetchone()[0] == "ok"
        sess = conn.execute("SELECT engine_start_utc, engine_end_utc FROM sessions").fetchone()
        assert sess is not None and sess[0] and sess[1]
        assert conn.execute("SELECT COUNT(*) FROM samples").fetchone()[0] >= 1
    finally:
        conn.close()


def test_service_controller_preshutdown_with_stalled_eventlog_stays_within_budget(
    tmp_path: Path,
) -> None:
    pipe_name = rf"\\.\pipe\WSM_Test_Pre_{uuid.uuid4().hex[:10]}"
    cfg_path = _write_isolated_cfg(tmp_path, pipe_name=pipe_name, enable_event_log=True)
    cfg = load_config(config_path=cfg_path, base_dir=tmp_path)

    running_ev = threading.Event()

    def _mock_report(status: int, **_kwargs: Any) -> None:
        if status == win32service.SERVICE_RUNNING:
            running_ev.set()

    controller = ServiceRuntimeController(
        config=cfg,
        enable_ipc=True,
        restrict_lock_acl=False,
        checkpoint_interval_s=0.25,
    )
    svc_thread = threading.Thread(
        target=controller.run,
        kwargs={"report_status": _mock_report, "seed_sessions": []},
    )
    svc_thread.start()
    try:
        assert running_ev.wait(timeout=10.0)
        # Inject a stalled background query on the running engine's EventLogMonitor
        eng = controller.engine
        assert eng is not None
        assert eng.event_monitor._executor is not None
        eng.event_monitor._inflight = eng.event_monitor._executor.submit(time.sleep, 8.0)

        t_pre = time.perf_counter()
        controller.request_preshutdown()
        svc_thread.join(timeout=10.0)
        wall_teardown_s = time.perf_counter() - t_pre
    finally:
        if svc_thread.is_alive():
            controller.request_stop(reason="cleanup")
            svc_thread.join(timeout=5.0)

    assert not svc_thread.is_alive()
    assert wall_teardown_s < 5.0
    assert controller.last_teardown_metrics["stop_reason"] == "preshutdown"
    assert controller.coordinator.resolve()[0] == SessionPhase.SHUTDOWN

    conn = sqlite3.connect(str(cfg.resolved_db_path))
    try:
        assert conn.execute("PRAGMA quick_check;").fetchone()[0] == "ok"
    finally:
        conn.close()


def test_service_mode_paths_accepted_controls_and_ps1_scripts_valid(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Service mode resolves to WSM_HOME / ProgramData and enables IPC by default
    custom_pd = tmp_path / "ProgramDataSim"
    monkeypatch.setenv("WSM_HOME", str(custom_pd))
    assert resolve_service_base_dir() == custom_pd.resolve()

    svc_cfg = load_config(service_mode=True)
    assert svc_cfg.base_dir == custom_pd.resolve()
    assert svc_cfg.engine.enable_ipc is True
    assert svc_cfg.resolved_db_path == (custom_pd / "data" / "monitor.db").resolve()

    # 2. WindowsSystemMonitorService advertises exact expected SCM controls
    dummy_svc = object.__new__(WindowsSystemMonitorService)
    controls = WindowsSystemMonitorService.GetAcceptedControls(dummy_svc)
    assert controls & win32service.SERVICE_ACCEPT_STOP
    assert controls & win32service.SERVICE_ACCEPT_PRESHUTDOWN
    assert controls & win32service.SERVICE_ACCEPT_POWEREVENT
    assert controls & win32service.SERVICE_ACCEPT_SESSIONCHANGE
    assert not (controls & win32service.SERVICE_ACCEPT_SHUTDOWN)

    # 3. Verify PowerShell management scripts exist and parse cleanly without executing them
    repo_root = Path(__file__).resolve().parent.parent
    for name in ("install_service.ps1", "uninstall_service.ps1", "service_control.ps1"):
        script = repo_root / "scripts" / name
        assert script.exists()
        ps_cmd = (
            "$errs = $null; "
            f"[System.Management.Automation.Language.Parser]::ParseFile('{script}', "
            "[ref]$null, [ref]$errs) | Out-Null; "
            "if ($errs.Count -gt 0) { $errs | ForEach-Object { Write-Error $_.Message }; exit 1 }"
        )
        ps_check = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert ps_check.returncode == 0, ps_check.stderr


def test_c1_preshutdown_timeout_64bit_handle_safe() -> None:
    captured: dict[str, Any] = {}

    class _FakeFn:
        def __init__(self) -> None:
            self.argtypes: list[Any] = []
            self.restype: Any = None

        def __call__(self, h: Any, level: int, ptr: Any) -> int:
            captured["argtypes"] = list(self.argtypes)
            captured["restype"] = self.restype
            captured["handle_val"] = h.value if isinstance(h, ctypes.c_void_p) else h
            captured["level"] = level
            captured["timeout_ms"] = ctypes.cast(ptr, ctypes.POINTER(ctypes.c_uint32)).contents.value
            return 1

    class _FakeAdvapi:
        def __init__(self) -> None:
            self.ChangeServiceConfig2W = _FakeFn()

    # Handle strictly > 2^31 - 1 (64-bit pointer scale observed in Windows 11 AMD64)
    handle_64 = 0x000001D7E20B5B30
    adv = _FakeAdvapi()
    set_service_preshutdown_timeout(handle_64, 15000, advapi_dll=adv)

    assert captured["argtypes"] == [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p]
    assert captured["restype"] is ctypes.c_int
    assert captured["handle_val"] == handle_64
    assert captured["level"] == SERVICE_CONFIG_PRESHUTDOWN_INFO
    assert captured["timeout_ms"] == 15000

    # Failure from ChangeServiceConfig2W MUST raise OSError
    class _FailFn(_FakeFn):
        def __call__(self, h: Any, level: int, ptr: Any) -> int:
            ctypes.set_last_error(5)
            return 0

    adv_fail = _FakeAdvapi()
    adv_fail.ChangeServiceConfig2W = _FailFn()
    with pytest.raises(OSError):
        set_service_preshutdown_timeout(handle_64, 15000, advapi_dll=adv_fail)


def test_c2_register_service_in_scm_create_and_update_paths() -> None:
    class _NotFoundErr(Exception):
        winerror = ERROR_SERVICE_DOES_NOT_EXIST

    def _make_fake_scm(*, exists: bool) -> tuple[Any, dict[str, Any]]:
        log: dict[str, Any] = {"cfg2": [], "closed": [], "created": None, "updated": None}

        class _FakeW32:
            SC_MANAGER_ALL_ACCESS = win32service.SC_MANAGER_ALL_ACCESS
            SERVICE_ALL_ACCESS = win32service.SERVICE_ALL_ACCESS
            SERVICE_WIN32_OWN_PROCESS = win32service.SERVICE_WIN32_OWN_PROCESS
            SERVICE_AUTO_START = win32service.SERVICE_AUTO_START
            SERVICE_ERROR_NORMAL = win32service.SERVICE_ERROR_NORMAL
            SERVICE_CONFIG_DESCRIPTION = win32service.SERVICE_CONFIG_DESCRIPTION
            SERVICE_CONFIG_DELAYED_AUTO_START_INFO = (
                win32service.SERVICE_CONFIG_DELAYED_AUTO_START_INFO
            )
            SERVICE_CONFIG_FAILURE_ACTIONS = win32service.SERVICE_CONFIG_FAILURE_ACTIONS
            SERVICE_CONFIG_FAILURE_ACTIONS_FLAG = win32service.SERVICE_CONFIG_FAILURE_ACTIONS_FLAG
            SC_ACTION_RESTART = win32service.SC_ACTION_RESTART

            def OpenSCManager(self, *_a: Any) -> int:
                return 0x000001D700000001

            def OpenService(self, *_a: Any) -> int:
                if not exists:
                    raise _NotFoundErr("not found")
                return 0x000001D700000002

            def CreateService(self, *args: Any) -> int:
                log["created"] = args
                return 0x000001D700000003

            def ChangeServiceConfig(self, *args: Any) -> None:
                log["updated"] = args

            def ChangeServiceConfig2(self, h: int, level: int, val: Any) -> None:
                log["cfg2"].append((h, level, val))

            def CloseServiceHandle(self, h: int) -> None:
                log["closed"].append(h)

        return _FakeW32(), log

    class _FakeAdvapi:
        def __init__(self) -> None:
            self.calls: list[tuple[int, int, int]] = []

            class _Fn:
                def __init__(_self) -> None:
                    _self.argtypes: list[Any] = []
                    _self.restype: Any = None

                def __call__(_self, h: Any, lvl: int, ptr: Any) -> int:
                    val = ctypes.cast(ptr, ctypes.POINTER(ctypes.c_uint32)).contents.value
                    self.calls.append((int(h.value), lvl, val))
                    return 1

            self.ChangeServiceConfig2W = _Fn()

    base_py = Path(r"C:\Python Path With Spaces\python.exe")
    host_py = Path(r"C:\Repo Path\engine\service_host.py")
    expected_bin = build_service_bin_path(base_py, host_py)
    assert expected_bin == f'"{base_py}" "{host_py}" --service'

    # 1. Create path
    w32_c, log_c = _make_fake_scm(exists=False)
    adv_c = _FakeAdvapi()
    res_c = register_service_in_scm(
        base_python=base_py,
        service_host_py=host_py,
        preshutdown_timeout_ms=15000,
        win32service_mod=w32_c,
        advapi_dll=adv_c,
    )
    assert res_c["action"] == "created"
    assert res_c["bin_path"] == expected_bin
    assert log_c["created"] is not None
    assert log_c["updated"] is None
    assert log_c["created"][7] == expected_bin
    assert log_c["created"][11] == "LocalSystem"
    cfg2_levels = [lvl for _, lvl, _ in log_c["cfg2"]]
    assert win32service.SERVICE_CONFIG_DESCRIPTION in cfg2_levels
    assert win32service.SERVICE_CONFIG_DELAYED_AUTO_START_INFO in cfg2_levels
    assert win32service.SERVICE_CONFIG_FAILURE_ACTIONS in cfg2_levels
    assert win32service.SERVICE_CONFIG_FAILURE_ACTIONS_FLAG in cfg2_levels
    assert adv_c.calls == [(0x000001D700000003, SERVICE_CONFIG_PRESHUTDOWN_INFO, 15000)]
    assert set(log_c["closed"]) == {0x000001D700000001, 0x000001D700000003}

    # 2. Update path
    w32_u, log_u = _make_fake_scm(exists=True)
    adv_u = _FakeAdvapi()
    res_u = register_service_in_scm(
        base_python=base_py,
        service_host_py=host_py,
        preshutdown_timeout_ms=20000,
        win32service_mod=w32_u,
        advapi_dll=adv_u,
    )
    assert res_u["action"] == "updated"
    assert log_u["updated"] is not None
    assert log_u["created"] is None
    assert log_u["updated"][4] == expected_bin
    assert log_u["updated"][8] == "LocalSystem"
    assert adv_u.calls == [(0x000001D700000002, SERVICE_CONFIG_PRESHUTDOWN_INFO, 20000)]


def test_a1_invoke_native_checked_aborts_on_nonzero_exit() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    install_ps1 = (repo_root / "scripts" / "install_service.ps1").read_text(encoding="utf-8")
    assert "function Invoke-NativeChecked" in install_ps1

    # Extract Invoke-NativeChecked and test both exit=0 and exit=7 in isolated PowerShell
    start_idx = install_ps1.index("function Invoke-NativeChecked")
    end_idx = install_ps1.index("\nif (-not (Test-IsAdmin))", start_idx)
    fn_def = install_ps1[start_idx:end_idx]

    ok_cmd = (
        f"{fn_def}\n"
        "Invoke-NativeChecked -FilePath 'cmd.exe' -ArgumentList @('/c','exit','0') -Description 'ok_test'"
    )
    ok_run = subprocess.run(
        ["powershell.exe", "-NoProfile", "-Command", ok_cmd],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert ok_run.returncode == 0, ok_run.stderr

    fail_cmd = (
        f"{fn_def}\n"
        "Invoke-NativeChecked -FilePath 'cmd.exe' -ArgumentList @('/c','exit','7') -Description 'fail_test'"
    )
    fail_run = subprocess.run(
        ["powershell.exe", "-NoProfile", "-Command", fail_cmd],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert fail_run.returncode != 0
    assert "exit=7" in (fail_run.stderr + fail_run.stdout)


def test_a2_svc_run_reports_nonzero_exit_on_failure_and_zero_on_clean_stop() -> None:
    # Exact signature matching pywin32 ServiceFramework.ReportServiceStatus (no checkPoint kwarg!)
    calls: list[tuple[int, int, int, int]] = []

    def _strict_report(
        serviceStatus: int,
        waitHint: int = 5000,
        win32ExitCode: int = 0,
        svcExitCode: int = 0,
    ) -> None:
        calls.append((serviceStatus, waitHint, win32ExitCode, svcExitCode))

    # 1. Failure path: SvcDoRun returns False -> reports SERVICE_STOPPED with non-zero exit & raises
    svc_fail = object.__new__(WindowsSystemMonitorService)
    svc_fail._controller = type("_C", (), {"last_error": "DataDirLock refused"})()
    svc_fail.ReportServiceStatus = _strict_report  # type: ignore[method-assign]
    svc_fail.SvcDoRun = lambda: False  # type: ignore[method-assign]

    with pytest.raises(RuntimeError, match="DataDirLock refused"):
        WindowsSystemMonitorService.SvcRun(svc_fail)

    assert calls[0][0] == win32service.SERVICE_START_PENDING
    assert calls[-1] == (win32service.SERVICE_STOPPED, 0, ERROR_SERVICE_SPECIFIC_ERROR, 1)

    # 2. Clean stop path: SvcDoRun returns True -> reports STOP_PENDING with exitCode 0, no exception
    calls.clear()
    svc_ok = object.__new__(WindowsSystemMonitorService)
    svc_ok._controller = None
    svc_ok.ReportServiceStatus = _strict_report  # type: ignore[method-assign]
    svc_ok.SvcDoRun = lambda: True  # type: ignore[method-assign]

    WindowsSystemMonitorService.SvcRun(svc_ok)
    assert calls[0][0] == win32service.SERVICE_START_PENDING
    assert calls[-1][0] == win32service.SERVICE_STOP_PENDING
    assert calls[-1][2] == 0


def test_m2_data_and_logs_acl_inheritance_read_only_without_write(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parent.parent
    install_ps1 = (repo_root / "scripts" / "install_service.ps1").read_text(encoding="utf-8")
    assert '"*S-1-5-11:(CI)RX"' in install_ps1
    assert '"*S-1-5-11:(OI)(IO)R"' in install_ps1

    # Verify exact icacls inheritance behavior on an isolated disposable tmp_path folder
    iso_dir = tmp_path / "acl_data_sim"
    iso_dir.mkdir()
    r1 = subprocess.run(
        ["icacls.exe", str(iso_dir), "/grant", "*S-1-5-11:(CI)RX"],
        capture_output=True,
        timeout=15,
    )
    r2 = subprocess.run(
        ["icacls.exe", str(iso_dir), "/grant", "*S-1-5-11:(OI)(IO)R"],
        capture_output=True,
        timeout=15,
    )
    assert r1.returncode == 0 and r2.returncode == 0

    child_file = iso_dir / "sample.db"
    child_file.write_bytes(b"test")

    dir_acl = subprocess.run(["icacls.exe", str(iso_dir)], capture_output=True, timeout=15).stdout.decode(
        "cp850", errors="replace"
    )
    file_acl = subprocess.run(["icacls.exe", str(child_file)], capture_output=True, timeout=15).stdout.decode(
        "cp850", errors="replace"
    )
    # Directory grants Authenticated Users container traverse+read ((CI)(RX)) and file inherit ((OI)(IO)(R))
    assert "(CI)(RX)" in dir_acl
    assert "(OI)(IO)(R)" in dir_acl
    # Inherited child file ACE for Authenticated Users is read-only (I)(R), NEVER Write/Modify/Full
    au_file_lines = [
        ln
        for ln in file_acl.splitlines()
        if "autenticados" in ln.lower() or "authenticated users" in ln.lower()
    ]
    assert au_file_lines, file_acl
    for ln in au_file_lines:
        assert "(I)(R)" in ln
        assert "(W)" not in ln and "(M)" not in ln and "(F)" not in ln


def test_m4_service_respects_enable_ipc_config_true_and_false(tmp_path: Path) -> None:
    # 1. enable_ipc=False in settings.json MUST keep IPC server disabled even in service mode
    dir_off = tmp_path / "ipc_off"
    pipe_off = rf"\\.\pipe\WSM_Test_M4_Off_{uuid.uuid4().hex[:8]}"
    cfg_off_path = _write_isolated_cfg(dir_off, pipe_name=pipe_off, enable_event_log=False)
    raw = json.loads(cfg_off_path.read_text(encoding="utf-8"))
    raw["engine"]["enable_ipc"] = False
    cfg_off_path.write_text(json.dumps(raw), encoding="utf-8")

    cfg_off = load_config(config_path=cfg_off_path, base_dir=dir_off, service_mode=True)
    assert cfg_off.engine.enable_ipc is False

    running_ev = threading.Event()

    def _rep_off(status: int, **_kw: Any) -> None:
        if status == win32service.SERVICE_RUNNING:
            running_ev.set()

    ctrl_off = ServiceRuntimeController(config=cfg_off, enable_ipc=None, restrict_lock_acl=False)
    t_off = threading.Thread(
        target=ctrl_off.run, kwargs={"report_status": _rep_off, "seed_sessions": [1]}
    )
    t_off.start()
    try:
        assert running_ev.wait(timeout=10.0)
        assert ctrl_off.engine is not None
        assert ctrl_off.engine.ipc_server is None
    finally:
        ctrl_off.request_stop(reason="stop")
        t_off.join(timeout=10.0)

    # 2. enable_ipc omitted in settings.json with service_mode=True defaults to True and starts IPC
    dir_on = tmp_path / "ipc_on"
    pipe_on = rf"\\.\pipe\WSM_Test_M4_On_{uuid.uuid4().hex[:8]}"
    cfg_on_path = _write_isolated_cfg(dir_on, pipe_name=pipe_on, enable_event_log=False)
    raw_on = json.loads(cfg_on_path.read_text(encoding="utf-8"))
    del raw_on["engine"]["enable_ipc"]
    cfg_on_path.write_text(json.dumps(raw_on), encoding="utf-8")

    cfg_on = load_config(config_path=cfg_on_path, base_dir=dir_on, service_mode=True)
    assert cfg_on.engine.enable_ipc is True

    running_ev_on = threading.Event()

    def _rep_on(status: int, **_kw: Any) -> None:
        if status == win32service.SERVICE_RUNNING:
            running_ev_on.set()

    ctrl_on = ServiceRuntimeController(config=cfg_on, enable_ipc=None, restrict_lock_acl=False)
    t_on = threading.Thread(
        target=ctrl_on.run, kwargs={"report_status": _rep_on, "seed_sessions": [1]}
    )
    t_on.start()
    try:
        assert running_ev_on.wait(timeout=10.0)
        assert ctrl_on.engine is not None
        assert ctrl_on.engine.ipc_server is not None
        snap = read_ipc_snapshot(pipe_on, timeout_ms=2000)
        assert snap["service_mode"] is True
    finally:
        ctrl_on.request_stop(reason="stop")
        t_on.join(timeout=10.0)


def test_b1_service_control_snapshot_works_from_different_cwd() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    script = repo_root / "scripts" / "service_control.ps1"
    pipe_name = rf"\\.\pipe\WSM_Test_B1_{uuid.uuid4().hex[:8]}"

    server = ReadOnlyIpcServer(
        snapshot_provider=lambda: {
            "schema_version": 1,
            "service_state": "running",
            "session_phase": "normal",
        },
        pipe_name=pipe_name,
        sddl=DEFAULT_IPC_SDDL,
    )
    assert server.start() is True
    try:
        # Execute service_control.ps1 -Action snapshot from C:\Windows\System32 (outside repo root!)
        res = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(script),
                "-Action",
                "snapshot",
                "-PipeName",
                pipe_name,
            ],
            cwd=r"C:\Windows\System32",
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert res.returncode == 0, res.stderr
        parsed = json.loads(res.stdout)
        assert parsed["service_state"] == "running"
        assert parsed["session_phase"] == "normal"
    finally:
        server.stop()
