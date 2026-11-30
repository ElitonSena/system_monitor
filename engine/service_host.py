"""Windows Service host (LocalSystem) for Windows System Monitor.

Design:
- Launched directly by SCM via the base CPython interpreter (not the uv trampoline) so
  StartServiceCtrlDispatcher() executes in the exact PID created by services.exe.
- Bootstraps .venv/Lib/site-packages and pywin32_system32 deterministically without
  modifying global Python or System32.
- Keeps MonitorEngine fully decoupled from SCM via ServiceRuntimeController.
- Handles STOP, PRESHUTDOWN, POWEREVENT, and SESSIONCHANGE (multi-session without
  POST_LOGIN -> BOOT regression), reporting SERVICE_STOP_PENDING with periodic checkpoints
  and measuring exact teardown durations in logs/service.log.
"""

from __future__ import annotations

import ctypes
import logging
import os
import site
import sys
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any


def _bootstrap_venv_paths() -> Path:
    """Ensure repo root and isolated .venv site-packages/pywin32 DLLs are importable."""
    repo_root = Path(__file__).resolve().parent.parent
    if not getattr(sys, "frozen", False):
        repo_str = str(repo_root)
        if repo_str not in sys.path:
            sys.path.insert(0, repo_str)

        venv_site = repo_root / ".venv" / "Lib" / "site-packages"
        if venv_site.is_dir():
            site.addsitedir(str(venv_site))
            pywin32_sys32 = venv_site / "pywin32_system32"
            if pywin32_sys32.is_dir() and hasattr(os, "add_dll_directory"):
                try:
                    os.add_dll_directory(str(pywin32_sys32))
                except OSError:
                    pass
    return repo_root


_REPO_ROOT = _bootstrap_venv_paths()

import servicemanager  # noqa: E402
import win32service  # noqa: E402
import win32serviceutil  # noqa: E402

from engine.config import AppConfig, load_config  # noqa: E402
from engine.instance_lock import DataDirLock  # noqa: E402
from engine.logging_setup import setup_logging  # noqa: E402
from engine.main import MonitorEngine  # noqa: E402
from shared.constants import (  # noqa: E402
    APP_VERSION,
    SERVICE_DESCRIPTION,
    SERVICE_DISPLAY_NAME,
    SERVICE_NAME,
    SessionPhase,
)

# Windows WTS session change event codes (WinUser.h)
WTS_CONSOLE_CONNECT = 0x1
WTS_CONSOLE_DISCONNECT = 0x2
WTS_REMOTE_CONNECT = 0x3
WTS_REMOTE_DISCONNECT = 0x4
WTS_SESSION_LOGON = 0x5
WTS_SESSION_LOGOFF = 0x6
WTS_SESSION_LOCK = 0x7
WTS_SESSION_UNLOCK = 0x8

# Windows power broadcast event codes (WinUser.h)
PBT_APMSUSPEND = 0x0004
PBT_APMRESUMESUSPEND = 0x0007
PBT_APMRESUMEAUTOMATIC = 0x0012

# WTS connect state values
_WTS_ACTIVE = 0
_WTS_DISCONNECTED = 4

# SCM cooperative wait-hint (ms) and checkpoint cadence (s)
DEFAULT_STOP_WAIT_HINT_MS = 5000
DEFAULT_CHECKPOINT_INTERVAL_S = 1.0
DEFAULT_TEARDOWN_BUDGET_S = 15.0
DEFAULT_PRESHUTDOWN_TIMEOUT_MS = 15000

# Win32 service error codes
ERROR_SERVICE_SPECIFIC_ERROR = 1066
ERROR_SERVICE_DOES_NOT_EXIST = 1060
SERVICE_CONFIG_PRESHUTDOWN_INFO = 7


def build_service_bin_path(base_python: str | Path, service_host_py: str | Path) -> str:
    """Build exact SCM ImagePath pointing directly to base CPython + service_host.py --service."""
    return f'"{Path(base_python)}" "{Path(service_host_py)}" --service'


def set_service_preshutdown_timeout(
    service_handle: Any,
    timeout_ms: int = DEFAULT_PRESHUTDOWN_TIMEOUT_MS,
    *,
    advapi_dll: Any = None,
) -> None:
    """Configure SERVICE_CONFIG_PRESHUTDOWN_INFO using explicit 64-bit-safe ctypes argtypes."""
    advapi = advapi_dll if advapi_dll is not None else ctypes.WinDLL("advapi32", use_last_error=True)
    advapi.ChangeServiceConfig2W.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_void_p,
    ]
    advapi.ChangeServiceConfig2W.restype = ctypes.c_int

    timeout_val = ctypes.c_uint32(max(1000, int(timeout_ms)))
    handle_ptr = ctypes.c_void_p(int(service_handle))
    ctypes.set_last_error(0)
    ok = advapi.ChangeServiceConfig2W(
        handle_ptr,
        SERVICE_CONFIG_PRESHUTDOWN_INFO,
        ctypes.byref(timeout_val),
    )
    if not ok:
        err = ctypes.get_last_error()
        raise OSError(err, f"ChangeServiceConfig2W(SERVICE_CONFIG_PRESHUTDOWN_INFO) failed ({err})")


def register_service_in_scm(
    *,
    service_name: str = SERVICE_NAME,
    display_name: str = SERVICE_DISPLAY_NAME,
    description: str = SERVICE_DESCRIPTION,
    base_python: str | Path,
    service_host_py: str | Path,
    preshutdown_timeout_ms: int = DEFAULT_PRESHUTDOWN_TIMEOUT_MS,
    win32service_mod: Any = None,
    advapi_dll: Any = None,
) -> dict[str, Any]:
    """Create or update the Windows Service via Win32 SCM APIs (zero sc.exe quoting fragility)."""
    w32s = win32service_mod if win32service_mod is not None else win32service
    bin_path = build_service_bin_path(base_python, service_host_py)

    hscm = w32s.OpenSCManager(None, None, w32s.SC_MANAGER_ALL_ACCESS)
    action = "created"
    hsvc = None
    try:
        try:
            hsvc = w32s.OpenService(hscm, service_name, w32s.SERVICE_ALL_ACCESS)
            action = "updated"
            w32s.ChangeServiceConfig(
                hsvc,
                w32s.SERVICE_WIN32_OWN_PROCESS,
                w32s.SERVICE_AUTO_START,
                w32s.SERVICE_ERROR_NORMAL,
                bin_path,
                None,
                0,
                None,
                "LocalSystem",
                "",
                display_name,
            )
        except Exception as exc:
            winerr = getattr(exc, "winerror", None)
            if winerr != ERROR_SERVICE_DOES_NOT_EXIST:
                raise
            hsvc = w32s.CreateService(
                hscm,
                service_name,
                display_name,
                w32s.SERVICE_ALL_ACCESS,
                w32s.SERVICE_WIN32_OWN_PROCESS,
                w32s.SERVICE_AUTO_START,
                w32s.SERVICE_ERROR_NORMAL,
                bin_path,
                None,
                0,
                None,
                "LocalSystem",
                "",
            )

        w32s.ChangeServiceConfig2(hsvc, w32s.SERVICE_CONFIG_DESCRIPTION, description)
        w32s.ChangeServiceConfig2(hsvc, w32s.SERVICE_CONFIG_DELAYED_AUTO_START_INFO, False)
        w32s.ChangeServiceConfig2(
            hsvc,
            w32s.SERVICE_CONFIG_FAILURE_ACTIONS,
            {
                "ResetPeriod": 86400,
                "RebootMsg": "",
                "Command": "",
                "Actions": (
                    (w32s.SC_ACTION_RESTART, 5000),
                    (w32s.SC_ACTION_RESTART, 10000),
                    (w32s.SC_ACTION_RESTART, 30000),
                ),
            },
        )
        w32s.ChangeServiceConfig2(hsvc, w32s.SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, True)
        set_service_preshutdown_timeout(hsvc, preshutdown_timeout_ms, advapi_dll=advapi_dll)

        return {
            "action": action,
            "service_name": service_name,
            "display_name": display_name,
            "bin_path": bin_path,
            "preshutdown_timeout_ms": int(preshutdown_timeout_ms),
        }
    finally:
        if hsvc is not None:
            w32s.CloseServiceHandle(hsvc)
        w32s.CloseServiceHandle(hscm)


class _WTS_SESSION_INFOW(ctypes.Structure):
    _fields_ = [
        ("SessionId", ctypes.c_uint32),
        ("pWinStationName", ctypes.c_wchar_p),
        ("State", ctypes.c_int),
    ]


def enumerate_active_user_sessions() -> list[int]:
    """Query currently logged-in interactive user session IDs (SessionId > 0) via wtsapi32."""
    try:
        wts = ctypes.WinDLL("wtsapi32", use_last_error=True)
        wts.WTSEnumerateSessionsW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.POINTER(_WTS_SESSION_INFOW)),
            ctypes.POINTER(ctypes.c_uint32),
        ]
        wts.WTSEnumerateSessionsW.restype = ctypes.c_int
        wts.WTSFreeMemory.argtypes = [ctypes.c_void_p]
        wts.WTSFreeMemory.restype = None

        ptr = ctypes.POINTER(_WTS_SESSION_INFOW)()
        count = ctypes.c_uint32(0)
        ok = wts.WTSEnumerateSessionsW(None, 0, 1, ctypes.byref(ptr), ctypes.byref(count))
        if not ok or not ptr:
            return []
        try:
            out: list[int] = []
            for i in range(count.value):
                sid = int(ptr[i].SessionId)
                state = int(ptr[i].State)
                if sid > 0 and state in (_WTS_ACTIVE, _WTS_DISCONNECTED):
                    out.append(sid)
            return sorted(set(out))
        finally:
            wts.WTSFreeMemory(ptr)
    except Exception:
        return []


@dataclass(slots=True)
class UserSessionState:
    session_id: int
    locked: bool = False


class SessionPhaseCoordinator:
    """Thread-safe multi-session state machine mapping SCM session/power events to SessionPhase.

    Invariants:
    - Never emits SessionPhase.PRE_ENGINE_BOOT (reserved for Event Log reconstruction).
    - Never regresses from POST_LOGIN/NORMAL back to BOOT once a user session has logged on.
    - Tracks multiple user sessions independently so logging off session B does not revert
      to PRE_LOGIN while session A remains logged in.
    - Lock/unlock updates metadata only without blocking HIGH_LOAD classification.
    """

    def __init__(
        self,
        *,
        login_window_s: float = 15.0,
        post_login_window_s: float = 45.0,
        resumed_window_s: float = 30.0,
    ) -> None:
        self.login_window_s = max(0.0, float(login_window_s))
        self.post_login_window_s = max(0.0, float(post_login_window_s))
        self.resumed_window_s = max(0.0, float(resumed_window_s))

        self._lock = threading.Lock()
        self._sessions: dict[int, UserSessionState] = {}
        self._boot_phase_completed = False
        self._suspended = False
        self._shutting_down = False
        self._login_until_mono = 0.0
        self._post_login_until_mono = 0.0
        self._resumed_until_mono = 0.0

    def seed_active_sessions(self, session_ids: Iterable[int]) -> None:
        """Seed currently logged-in user sessions (SessionId > 0) at service startup."""
        with self._lock:
            for sid in session_ids:
                if int(sid) > 0:
                    self._sessions[int(sid)] = UserSessionState(session_id=int(sid), locked=False)
            if self._sessions:
                self._boot_phase_completed = True

    @property
    def active_session_count(self) -> int:
        with self._lock:
            return len(self._sessions)

    @property
    def all_sessions_locked(self) -> bool:
        with self._lock:
            return bool(self._sessions) and all(s.locked for s in self._sessions.values())

    def on_session_change(
        self,
        event_type: int,
        session_id: int,
        *,
        now_mono: float | None = None,
    ) -> tuple[SessionPhase | None, bool]:
        """Process a SERVICE_CONTROL_SESSIONCHANGE notification and return updated phase."""
        now = time.monotonic() if now_mono is None else now_mono
        sid = int(session_id)
        with self._lock:
            if sid > 0:
                if event_type == WTS_SESSION_LOGON:
                    was_empty = len(self._sessions) == 0
                    self._sessions[sid] = UserSessionState(session_id=sid, locked=False)
                    self._boot_phase_completed = True
                    if was_empty:
                        self._login_until_mono = now + self.login_window_s
                        self._post_login_until_mono = (
                            self._login_until_mono + self.post_login_window_s
                        )
                elif event_type == WTS_SESSION_LOGOFF:
                    self._sessions.pop(sid, None)
                    if not self._sessions:
                        self._login_until_mono = 0.0
                        self._post_login_until_mono = 0.0
                elif event_type == WTS_SESSION_LOCK:
                    entry = self._sessions.get(sid)
                    if entry is None:
                        self._sessions[sid] = UserSessionState(session_id=sid, locked=True)
                        self._boot_phase_completed = True
                    else:
                        entry.locked = True
                elif event_type == WTS_SESSION_UNLOCK:
                    entry = self._sessions.get(sid)
                    if entry is None:
                        self._sessions[sid] = UserSessionState(session_id=sid, locked=False)
                        self._boot_phase_completed = True
                    else:
                        entry.locked = False
            return self._resolve_locked(now)

    def on_power_event(
        self,
        event_type: int,
        *,
        now_mono: float | None = None,
    ) -> tuple[SessionPhase | None, bool]:
        """Process a SERVICE_CONTROL_POWEREVENT notification and return updated phase."""
        now = time.monotonic() if now_mono is None else now_mono
        with self._lock:
            if event_type == PBT_APMSUSPEND:
                self._suspended = True
                self._resumed_until_mono = 0.0
            elif event_type in (PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND):
                self._suspended = False
                self._resumed_until_mono = now + self.resumed_window_s
            return self._resolve_locked(now)

    def on_shutdown_requested(self) -> tuple[SessionPhase | None, bool]:
        """Mark terminal SHUTDOWN phase (irreversible for the current service run)."""
        with self._lock:
            self._shutting_down = True
            self._boot_phase_completed = True
            return SessionPhase.SHUTDOWN, True

    def resolve(self, *, now_mono: float | None = None) -> tuple[SessionPhase | None, bool]:
        """Resolve (phase_override, boot_phase_completed) at current monotonic time."""
        now = time.monotonic() if now_mono is None else now_mono
        with self._lock:
            return self._resolve_locked(now)

    def _resolve_locked(self, now: float) -> tuple[SessionPhase | None, bool]:
        if self._shutting_down:
            return SessionPhase.SHUTDOWN, True
        if self._suspended:
            return SessionPhase.SUSPENDED, self._boot_phase_completed
        if now < self._resumed_until_mono:
            return SessionPhase.RESUMED, self._boot_phase_completed
        if not self._sessions:
            return SessionPhase.PRE_LOGIN, self._boot_phase_completed
        if now < self._login_until_mono:
            return SessionPhase.LOGIN, True
        if now < self._post_login_until_mono:
            return SessionPhase.POST_LOGIN, True
        return None, True


def setup_service_logger(
    log_dir: Path,
    *,
    level: str = "INFO",
    max_file_size_mb: int = 5,
    backup_count: int = 5,
) -> logging.Logger:
    """Configure a dedicated rotating service.log file without clobbering wsm.engine handlers."""
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / "service.log"

    svc_logger = logging.getLogger("wsm.service_host")
    svc_logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    svc_logger.propagate = False

    for handler in list(svc_logger.handlers):
        handler.close()
        svc_logger.removeHandler(handler)

    formatter = logging.Formatter(
        fmt="%(asctime)s.%(msecs)03d | %(levelname)-7s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    fh = RotatingFileHandler(
        filename=str(log_path),
        maxBytes=max_file_size_mb * 1024 * 1024,
        backupCount=backup_count,
        encoding="utf-8",
    )
    fh.setFormatter(formatter)
    svc_logger.addHandler(fh)
    return svc_logger


class ServiceRuntimeController:
    """Testable runtime bridge between SCM service callbacks and MonitorEngine.

    Owns DataDirLock, SessionPhaseCoordinator, service.log, and teardown timing without
    coupling MonitorEngine itself to Windows SCM APIs.
    """

    def __init__(
        self,
        config: AppConfig,
        *,
        coordinator: SessionPhaseCoordinator | None = None,
        enable_ipc: bool | None = None,
        restrict_lock_acl: bool = True,
        teardown_budget_s: float = DEFAULT_TEARDOWN_BUDGET_S,
        checkpoint_interval_s: float = DEFAULT_CHECKPOINT_INTERVAL_S,
    ) -> None:
        self.config = config
        self.coordinator = coordinator or SessionPhaseCoordinator()
        self.enable_ipc = config.engine.enable_ipc if enable_ipc is None else bool(enable_ipc)
        self.restrict_lock_acl = restrict_lock_acl
        self.teardown_budget_s = max(2.0, float(teardown_budget_s))
        self.checkpoint_interval_s = max(0.1, float(checkpoint_interval_s))

        self._stop_signal = threading.Event()
        self._stop_reason = ""
        self._stop_requested_mono: float | None = None
        self._engine: MonitorEngine | None = None
        self._engine_lock = threading.Lock()
        self._logger = logging.getLogger("wsm.service_host")
        self.last_teardown_metrics: dict[str, Any] = {}
        self.last_error: str | None = None

    @property
    def engine(self) -> MonitorEngine | None:
        with self._engine_lock:
            return self._engine

    def request_stop(self, *, reason: str = "stop") -> None:
        """Signal graceful stop immediately (safe to call from SCM handler thread)."""
        if not self._stop_signal.is_set():
            self._stop_reason = reason
            self._stop_requested_mono = time.monotonic()
            self._stop_signal.set()
        phase, boot_done = self.coordinator.on_shutdown_requested()
        with self._engine_lock:
            eng = self._engine
        if eng is not None:
            eng.set_session_phase_override(phase, mark_boot_completed=boot_done)
            eng.request_stop()

    def request_preshutdown(self) -> None:
        """Signal SERVICE_CONTROL_PRESHUTDOWN cleanly and immediately."""
        self.request_stop(reason="preshutdown")

    def handle_power_event(self, event_type: int) -> None:
        phase, boot_done = self.coordinator.on_power_event(event_type)
        with self._engine_lock:
            eng = self._engine
        if eng is not None:
            eng.set_session_phase_override(phase, mark_boot_completed=boot_done)
        self._logger.info("SCM POWEREVENT type=0x%X -> phase=%s", event_type, phase)

    def handle_session_change(self, event_type: int, session_id: int) -> None:
        phase, boot_done = self.coordinator.on_session_change(event_type, session_id)
        with self._engine_lock:
            eng = self._engine
        if eng is not None:
            eng.set_session_phase_override(phase, mark_boot_completed=boot_done)
        self._logger.info(
            "SCM SESSIONCHANGE type=0x%X sid=%d -> active=%d phase=%s boot_done=%s",
            event_type,
            session_id,
            self.coordinator.active_session_count,
            phase,
            boot_done,
        )

    def run(
        self,
        *,
        report_status: Callable[..., Any] | None = None,
        seed_sessions: Iterable[int] | None = None,
    ) -> bool:
        """Execute full service lifecycle on the calling thread (SvcDoRun)."""
        self.config.ensure_directories()
        setup_logging(
            log_dir=self.config.resolved_log_dir,
            level=self.config.logging.level,
            max_file_size_mb=self.config.logging.max_file_size_mb,
            backup_count=self.config.logging.backup_count,
            console=False,
        )
        self._logger = setup_service_logger(
            log_dir=self.config.resolved_log_dir,
            level=self.config.logging.level,
            max_file_size_mb=self.config.logging.max_file_size_mb,
            backup_count=self.config.logging.backup_count,
        )

        self._logger.info(
            "Service %s v%s starting | base_dir=%s | db=%s | ipc=%s",
            SERVICE_NAME,
            APP_VERSION,
            self.config.base_dir,
            self.config.resolved_db_path,
            self.enable_ipc,
        )

        if report_status is not None:
            report_status(
                win32service.SERVICE_START_PENDING,
                waitHint=DEFAULT_STOP_WAIT_HINT_MS,
            )

        data_lock = DataDirLock(
            self.config.resolved_db_path,
            mode="service",
            restrict_acl=self.restrict_lock_acl,
        )
        lock_res = data_lock.acquire()
        if not lock_res.acquired:
            msg = (
                f"DataDirLock refused for '{lock_res.lock_path}': "
                f"{lock_res.reason} (win32_error={lock_res.win32_error})"
            )
            self.last_error = msg
            self._logger.error(msg)
            return False

        engine_thread: threading.Thread | None = None
        engine_exc: list[BaseException] = []
        try:
            active_sids = (
                list(seed_sessions)
                if seed_sessions is not None
                else enumerate_active_user_sessions()
            )
            self.coordinator.seed_active_sessions(active_sids)
            init_phase, init_boot_done = self.coordinator.resolve()

            engine = MonitorEngine(
                config=self.config,
                service_mode=True,
                instance_lock=data_lock,
                enable_ipc=self.enable_ipc,
                phase_refresh_callback=self.coordinator.resolve,
            )
            engine.set_session_phase_override(init_phase, mark_boot_completed=init_boot_done)
            with self._engine_lock:
                self._engine = engine

            started_ev = threading.Event()

            def _engine_worker() -> None:
                try:
                    engine.start()
                    started_ev.set()
                    interval = self.config.engine.sample_interval_seconds
                    while not engine._stop_event.is_set():
                        tick_t0 = time.monotonic()
                        try:
                            engine.run_step()
                        except Exception as exc:
                            self._logger.exception("MonitorEngine tick isolated error: %s", exc)
                        sleep_s = max(0.05, interval - (time.monotonic() - tick_t0))
                        engine._stop_event.wait(timeout=sleep_s)
                except BaseException as exc:
                    engine_exc.append(exc)
                    started_ev.set()
                finally:
                    try:
                        engine.stop()
                    except Exception as exc:
                        self._logger.exception("MonitorEngine stop error: %s", exc)

            engine_thread = threading.Thread(
                target=_engine_worker,
                name="wsm-service-engine",
            )
            engine_thread.start()

            # Wait for Engine start while keeping SCM responsive
            # Note: pywin32 ReportServiceStatus auto-increments checkPoint internally
            while not started_ev.wait(timeout=self.checkpoint_interval_s):
                if report_status is not None:
                    report_status(
                        win32service.SERVICE_START_PENDING,
                        waitHint=DEFAULT_STOP_WAIT_HINT_MS,
                    )

            if engine_exc:
                self.last_error = f"{type(engine_exc[0]).__name__}: {engine_exc[0]}"
                self._logger.error("MonitorEngine failed during start: %s", self.last_error)
                return False

            if report_status is not None:
                report_status(win32service.SERVICE_RUNNING)
            self._logger.info(
                "Service %s RUNNING | initial_sessions=%d | phase=%s",
                SERVICE_NAME,
                self.coordinator.active_session_count,
                init_phase,
            )

            # Wait until STOP / PRESHUTDOWN or unexpected engine exit
            while not self._stop_signal.is_set() and engine_thread.is_alive():
                self._stop_signal.wait(timeout=0.5)

            teardown_t0 = self._stop_requested_mono or time.monotonic()
            engine.request_stop()

            # Cooperatively report SERVICE_STOP_PENDING checkpoints while engine exits
            cp_stop = 1
            deadline = time.monotonic() + self.teardown_budget_s
            while engine_thread.is_alive() and time.monotonic() < deadline:
                cp_stop += 1
                if report_status is not None:
                    report_status(
                        win32service.SERVICE_STOP_PENDING,
                        waitHint=DEFAULT_STOP_WAIT_HINT_MS,
                    )
                engine_thread.join(timeout=self.checkpoint_interval_s)

            engine_exit_ms = round((time.monotonic() - teardown_t0) * 1000.0, 2)
            still_alive = engine_thread.is_alive()
            if still_alive:
                self._logger.error(
                    "MonitorEngine thread did not exit within %.1fs budget!",
                    self.teardown_budget_s,
                )

            lock_t0 = time.monotonic()
            data_lock.release()
            lock_release_ms = round((time.monotonic() - lock_t0) * 1000.0, 2)
            total_ms = round((time.monotonic() - teardown_t0) * 1000.0, 2)

            self.last_teardown_metrics = {
                "stop_reason": self._stop_reason or "engine_exited",
                "engine_exit_ms": engine_exit_ms,
                "lock_release_ms": lock_release_ms,
                "total_teardown_ms": total_ms,
                "engine_thread_alive_after_budget": still_alive,
                "stop_checkpoints_sent": cp_stop,
            }
            self._logger.info(
                "Service %s teardown complete | reason=%s | engine_exit_ms=%.1f | total_ms=%.1f",
                SERVICE_NAME,
                self.last_teardown_metrics["stop_reason"],
                engine_exit_ms,
                total_ms,
            )
            return not still_alive and not engine_exc
        finally:
            if engine_thread is not None and engine_thread.is_alive():
                with self._engine_lock:
                    if self._engine is not None:
                        self._engine.request_stop()
                engine_thread.join(timeout=3.0)
            data_lock.release()
            with self._engine_lock:
                self._engine = None


class WindowsSystemMonitorService(win32serviceutil.ServiceFramework):
    """Thin pywin32 ServiceFramework adapter delegating all work to ServiceRuntimeController."""

    _svc_name_ = SERVICE_NAME
    _svc_display_name_ = SERVICE_DISPLAY_NAME
    _svc_description_ = SERVICE_DESCRIPTION

    def __init__(self, args: Any) -> None:
        win32serviceutil.ServiceFramework.__init__(self, args)
        self._controller: ServiceRuntimeController | None = None

    def GetAcceptedControls(self) -> int:
        """Explicitly advertise STOP, PRESHUTDOWN, POWEREVENT, and SESSIONCHANGE."""
        rc = win32serviceutil.ServiceFramework.GetAcceptedControls(self)
        rc |= (
            win32service.SERVICE_ACCEPT_STOP
            | win32service.SERVICE_ACCEPT_PRESHUTDOWN
            | win32service.SERVICE_ACCEPT_POWEREVENT
            | win32service.SERVICE_ACCEPT_SESSIONCHANGE
        )
        # Prefer PRESHUTDOWN over legacy SHUTDOWN to avoid duplicate shutdown notifications
        rc &= ~win32service.SERVICE_ACCEPT_SHUTDOWN
        return int(rc)

    def SvcStop(self) -> None:
        self.ReportServiceStatus(
            win32service.SERVICE_STOP_PENDING,
            waitHint=DEFAULT_STOP_WAIT_HINT_MS,
        )
        if self._controller is not None:
            self._controller.request_stop(reason="stop")

    def SvcOtherEx(self, control: int, event_type: int, data: Any) -> None:
        """Handle extended SCM controls without blocking the SCM dispatcher thread."""
        if control == win32service.SERVICE_CONTROL_PRESHUTDOWN:
            self.ReportServiceStatus(
                win32service.SERVICE_STOP_PENDING,
                waitHint=DEFAULT_STOP_WAIT_HINT_MS,
            )
            if self._controller is not None:
                self._controller.request_preshutdown()
        elif control == win32service.SERVICE_CONTROL_POWEREVENT:
            if self._controller is not None:
                self._controller.handle_power_event(int(event_type))
        elif control == win32service.SERVICE_CONTROL_SESSIONCHANGE:
            session_id = _extract_session_id(data)
            if self._controller is not None and session_id is not None:
                self._controller.handle_session_change(int(event_type), session_id)

    def SvcRun(self) -> None:
        """Override ServiceFramework.SvcRun to control START_PENDING and non-zero failure exits.

        - Avoids reporting SERVICE_RUNNING before MonitorEngine.start() finishes.
        - On startup/runtime failure (SvcDoRun returns False), reports a non-zero service exit
          code (ERROR_SERVICE_SPECIFIC_ERROR, svcExitCode=1) and raises so the SCM triggers
          configured sc failure recovery actions (with failureflag=1).
        """
        self.ReportServiceStatus(
            win32service.SERVICE_START_PENDING,
            waitHint=DEFAULT_STOP_WAIT_HINT_MS,
        )
        ok = bool(self.SvcDoRun())
        if not ok:
            err_msg = (
                self._controller.last_error
                if self._controller is not None and self._controller.last_error
                else "WindowsSystemMonitorService runtime failed"
            )
            self.ReportServiceStatus(
                win32service.SERVICE_STOPPED,
                waitHint=0,
                win32ExitCode=ERROR_SERVICE_SPECIFIC_ERROR,
                svcExitCode=1,
            )
            raise RuntimeError(err_msg)
        self.ReportServiceStatus(
            win32service.SERVICE_STOP_PENDING,
            waitHint=DEFAULT_STOP_WAIT_HINT_MS,
        )

    def SvcDoRun(self) -> bool:
        config = load_config(service_mode=True)
        # M4: Honor config.engine.enable_ipc (defaults to True in service_mode, overridable via settings.json)
        self._controller = ServiceRuntimeController(
            config=config,
            enable_ipc=None,
            restrict_lock_acl=True,
        )
        return self._controller.run(report_status=self.ReportServiceStatus)


def _extract_session_id(data: Any) -> int | None:
    """Extract Windows SessionId from pywin32 SvcOtherEx SESSIONCHANGE payload."""
    if isinstance(data, int):
        return data
    if isinstance(data, (tuple, list)) and data:
        # pywin32 passes (session_id,) or WTSSESSION_NOTIFICATION tuple
        for item in data:
            if isinstance(item, int):
                return item
    return None


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if "--service" in args or (getattr(sys, "frozen", False) and not args):
        servicemanager.Initialize(SERVICE_NAME, None)
        servicemanager.PrepareToHostSingle(WindowsSystemMonitorService)
        servicemanager.StartServiceCtrlDispatcher()
        return 0

    print(
        f"{SERVICE_NAME} v{APP_VERSION}\n"
        "Use '--service' only when invoked by the Windows Service Control Manager (SCM).\n"
        "To install, uninstall, or control the service, use scripts/install_service.ps1, "
        "scripts/uninstall_service.ps1, or scripts/service_control.ps1.",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
