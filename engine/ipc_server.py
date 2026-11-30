"""Strictly unidirectional read-only Named Pipe IPC server (PIPE_ACCESS_OUTBOUND).

Security model:
- Pipe direction is strictly PIPE_ACCESS_OUTBOUND (server -> client only).
- Explicit SDDL DACL grants Full Control to LocalSystem (SY) and Administrators (BA),
  and Read-only (GR) to Interactive Users (IU) by default (never write/control).
- Zero commands are accepted from the client: on connect, the server writes a minimized
  JSON status snapshot and immediately disconnects.
- Sensitive fields (process lists, PIDs, command lines, user names, full DB paths)
  are excluded by an explicit allowlist sanitizer.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from collections.abc import Callable
from typing import Any

import pywintypes
import win32api
import win32con
import win32event
import win32file
import win32pipe
import win32security

from shared.constants import IPC_PIPE_NAME

logger = logging.getLogger("wsm.ipc")

# Default SDDL: LocalSystem=Full, Administrators=Full, Interactive Users=Read-only
DEFAULT_IPC_SDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;IU)"
AUTHENTICATED_USERS_IPC_SDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;AU)"

PIPE_ACCESS_OUTBOUND = win32pipe.PIPE_ACCESS_OUTBOUND
FILE_FLAG_OVERLAPPED = win32file.FILE_FLAG_OVERLAPPED
FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000

ERROR_IO_PENDING = 997
ERROR_PIPE_CONNECTED = 535
ERROR_BROKEN_PIPE = 109
ERROR_NO_DATA = 232
ERROR_PIPE_BUSY = 231
ERROR_ACCESS_DENIED = 5
ERROR_SEM_TIMEOUT = 121

# Explicit allowlist of fields permitted in the read-only IPC snapshot
_TOP_LEVEL_ALLOWLIST = frozenset(
    {
        "schema_version",
        "app_version",
        "service_name",
        "service_state",
        "service_mode",
        "session_id",
        "started_utc",
        "windows_boot_utc",
        "uptime_seconds",
        "snapshot_utc",
        "session_phase",
        "engine",
        "etw",
        "latest_metrics",
    }
)
_ENGINE_ALLOWLIST = frozenset(
    {
        "samples_collected",
        "samples_flushed",
        "engine_rss_mb",
        "engine_cpu_percent",
        "db_schema_version",
    }
)
_ETW_ALLOWLIST = frozenset(
    {
        "session_status",
        "events_received",
        "events_processed",
        "etw_events_lost",
        "etw_buffers_lost",
        "app_queue_dropped",
        "active_tracked_processes",
        "short_lived_detected",
        "last_event_utc",
        "last_activity_utc",
    }
)
_GPU_ALLOWLIST = frozenset(
    {
        "gpu_index",
        "name",
        "status",
        "util_gpu_percent",
        "temp_c",
        "power_w",
        "vram_used_bytes",
        "vram_total_bytes",
        # Additive schema v4 hybrid GPU telemetry/identity fields (never PIDs/paths/internal details)
        "adapter_luid",
        "vendor_id",
        "device_id",
        "gpu_role",
        "runtime_state",
        "pnp_power_state",
        "pnp_power_semantics",
        "shared_mem_used_bytes",
        "shared_mem_total_bytes",
        "power_status",
        "nvml_authorized",
        "pstate",
    }
)
_SENSOR_ALLOWLIST = frozenset(
    {
        "hardware_type",
        "sensor_name",
        "value",
        "unit",
        "status",
        "source_provider",
        "provenance",
    }
)


def sanitize_ipc_snapshot(raw: dict[str, Any]) -> dict[str, Any]:
    """Filter snapshot through an explicit allowlist so private/internal fields never leak."""
    out: dict[str, Any] = {}
    for k in _TOP_LEVEL_ALLOWLIST:
        if k in raw:
            out[k] = raw[k]

    if isinstance(out.get("engine"), dict):
        out["engine"] = {k: v for k, v in out["engine"].items() if k in _ENGINE_ALLOWLIST}

    if isinstance(out.get("etw"), dict):
        out["etw"] = {k: v for k, v in out["etw"].items() if k in _ETW_ALLOWLIST}

    lm = out.get("latest_metrics")
    if isinstance(lm, dict):
        clean_lm: dict[str, Any] = {}
        for k in (
            "timestamp_utc",
            "cpu_percent",
            "cpu_freq_mhz",
            "cpu_temp_c",
            "cpu_temp_status",
            "ram_percent",
            "ram_used_bytes",
            "ram_total_bytes",
        ):
            if k in lm:
                clean_lm[k] = lm[k]
        if isinstance(lm.get("gpus"), list):
            clean_lm["gpus"] = [
                {k: v for k, v in g.items() if k in _GPU_ALLOWLIST}
                for g in lm["gpus"]
                if isinstance(g, dict)
            ]
        if isinstance(lm.get("sensors"), list):
            clean_lm["sensors"] = [
                {k: v for k, v in s.items() if k in _SENSOR_ALLOWLIST}
                for s in lm["sensors"]
                if isinstance(s, dict)
            ]
        out["latest_metrics"] = clean_lm

    return out


def build_security_attributes(sddl: str = DEFAULT_IPC_SDDL) -> win32security.SECURITY_ATTRIBUTES:
    """Convert an SDDL string into Win32 SECURITY_ATTRIBUTES for CreateNamedPipe."""
    sd = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
        sddl, win32security.SDDL_REVISION_1
    )
    sa = win32security.SECURITY_ATTRIBUTES()
    sa.SECURITY_DESCRIPTOR = sd
    sa.bInheritHandle = False
    return sa


def inspect_pipe_sddl(pipe_handle: Any) -> str:
    """Read the effective kernel DACL SDDL from an open Named Pipe handle."""
    sd = win32security.GetSecurityInfo(
        pipe_handle,
        win32security.SE_KERNEL_OBJECT,
        win32security.DACL_SECURITY_INFORMATION,
    )
    return str(
        win32security.ConvertSecurityDescriptorToStringSecurityDescriptor(
            sd,
            win32security.SDDL_REVISION_1,
            win32security.DACL_SECURITY_INFORMATION,
        )
    )


class ReadOnlyIpcServer:
    """Unidirectional PIPE_ACCESS_OUTBOUND Named Pipe server pushing JSON snapshots on connect."""

    def __init__(
        self,
        snapshot_provider: Callable[[], dict[str, Any]],
        *,
        pipe_name: str = IPC_PIPE_NAME,
        sddl: str = DEFAULT_IPC_SDDL,
        write_timeout_ms: int = 1000,
        out_buffer_bytes: int = 65536,
    ) -> None:
        self._snapshot_provider = snapshot_provider
        self.pipe_name = pipe_name
        self.sddl = sddl
        self.write_timeout_ms = max(100, int(write_timeout_ms))
        self.out_buffer_bytes = max(4096, int(out_buffer_bytes))

        self._stop_flag = threading.Event()
        self._stop_win_event: Any = None
        self._thread: threading.Thread | None = None
        self._active_pipe_handle: Any = None
        self._handle_lock = threading.Lock()
        self._started_event = threading.Event()
        self._start_error: Exception | None = None

        self.snapshots_served = 0
        self.write_errors = 0

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive() and not self._stop_flag.is_set()

    def get_effective_sddl(self) -> str | None:
        """Inspect the active kernel DACL SDDL on the live pipe handle (for diagnostics/tests)."""
        with self._handle_lock:
            h = self._active_pipe_handle
            if h is None:
                return None
            try:
                return inspect_pipe_sddl(h)
            except Exception:
                return None

    def _create_pipe_instance(self) -> Any:
        sa = build_security_attributes(self.sddl)
        open_mode = PIPE_ACCESS_OUTBOUND | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE
        pipe_mode = win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_WAIT
        return win32pipe.CreateNamedPipe(
            self.pipe_name,
            open_mode,
            pipe_mode,
            1,  # Single exclusive instance; works under strict SDDL without secondary CreateNamedPipe
            self.out_buffer_bytes,
            0,  # Inbound buffer = 0 (strictly outbound)
            self.write_timeout_ms,
            sa,
        )

    def _serve_loop(self) -> None:
        io_event = win32event.CreateEvent(None, True, False, None)
        pipe_handle: Any = None
        try:
            try:
                pipe_handle = self._create_pipe_instance()
                with self._handle_lock:
                    self._active_pipe_handle = pipe_handle
            except Exception as exc:
                self._start_error = exc
                self._started_event.set()
                logger.error("Failed to create Named Pipe '%s': %s", self.pipe_name, exc)
                return

            self._started_event.set()
            logger.info("Read-only IPC Named Pipe listening on %s", self.pipe_name)

            while not self._stop_flag.is_set():
                win32event.ResetEvent(io_event)
                ov_conn = pywintypes.OVERLAPPED()
                ov_conn.hEvent = io_event

                connected = False
                try:
                    rc = win32pipe.ConnectNamedPipe(pipe_handle, ov_conn)
                    if rc in (0, ERROR_PIPE_CONNECTED):
                        connected = True
                    elif rc == ERROR_IO_PENDING:
                        wait_rc = win32event.WaitForMultipleObjects(
                            [io_event, self._stop_win_event],
                            False,
                            win32event.INFINITE,
                        )
                        if wait_rc == win32event.WAIT_OBJECT_0:
                            try:
                                win32file.GetOverlappedResult(pipe_handle, ov_conn, False)
                                connected = True
                            except pywintypes.error:
                                connected = False
                        else:
                            # Stop requested while waiting for client
                            try:
                                win32file.CancelIo(pipe_handle)
                            except Exception:
                                pass
                            break
                except pywintypes.error as exc:
                    if exc.winerror == ERROR_PIPE_CONNECTED:
                        connected = True
                    elif self._stop_flag.is_set():
                        break
                    else:
                        logger.debug("ConnectNamedPipe error: %s", exc)
                        time.sleep(0.05)
                        continue

                if connected and not self._stop_flag.is_set():
                    self._push_snapshot(pipe_handle, io_event)

                try:
                    win32pipe.DisconnectNamedPipe(pipe_handle)
                except pywintypes.error:
                    pass
        finally:
            with self._handle_lock:
                self._active_pipe_handle = None
            if pipe_handle is not None:
                try:
                    win32file.CloseHandle(pipe_handle)
                except Exception:
                    pass
            try:
                win32api.CloseHandle(io_event)
            except Exception:
                pass

    def _push_snapshot(self, pipe_handle: Any, io_event: Any) -> None:
        try:
            raw_snapshot = self._snapshot_provider()
            clean = sanitize_ipc_snapshot(raw_snapshot)
            payload = (json.dumps(clean, ensure_ascii=False, separators=(",", ":")) + "\n").encode(
                "utf-8"
            )
        except Exception as exc:
            self.write_errors += 1
            logger.warning("IPC snapshot serialization error: %s", exc)
            return

        win32event.ResetEvent(io_event)
        ov_write = pywintypes.OVERLAPPED()
        ov_write.hEvent = io_event
        try:
            rc, _ = win32file.WriteFile(pipe_handle, payload, ov_write)
            if rc == ERROR_IO_PENDING:
                wait_rc = win32event.WaitForMultipleObjects(
                    [io_event, self._stop_win_event],
                    False,
                    self.write_timeout_ms,
                )
                if wait_rc == win32event.WAIT_OBJECT_0:
                    win32file.GetOverlappedResult(pipe_handle, ov_write, False)
                else:
                    try:
                        win32file.CancelIo(pipe_handle)
                    except Exception:
                        pass
                    self.write_errors += 1
                    return

            self.snapshots_served += 1

            # Bounded flush: wait for client to drain bytes, with watchdog DisconnectNamedPipe
            # so a stalled client that never reads cannot block the server indefinitely.
            watchdog = threading.Timer(
                self.write_timeout_ms / 1000.0,
                self._force_disconnect,
                args=(pipe_handle,),
            )
            watchdog.daemon = True
            watchdog.start()
            try:
                win32file.FlushFileBuffers(pipe_handle)
            except pywintypes.error:
                pass
            finally:
                watchdog.cancel()
        except pywintypes.error as exc:
            if exc.winerror not in (ERROR_BROKEN_PIPE, ERROR_NO_DATA):
                self.write_errors += 1
                logger.debug("IPC WriteFile error: %s", exc)

    @staticmethod
    def _force_disconnect(pipe_handle: Any) -> None:
        try:
            win32pipe.DisconnectNamedPipe(pipe_handle)
        except Exception:
            pass

    def start(self, timeout_seconds: float = 3.0) -> bool:
        """Start the background Named Pipe server thread."""
        if self._thread is not None and self._thread.is_alive():
            return True
        self._stop_flag.clear()
        self._started_event.clear()
        self._start_error = None
        self._stop_win_event = win32event.CreateEvent(None, True, False, None)

        self._thread = threading.Thread(
            target=self._serve_loop,
            name="wsm-ipc-server",
            daemon=True,
        )
        self._thread.start()
        self._started_event.wait(timeout=timeout_seconds)
        if self._start_error is not None:
            self.stop()
            return False
        return True

    def stop(self, timeout_seconds: float = 2.0) -> None:
        """Stop the Named Pipe server promptly and release all kernel handles."""
        self._stop_flag.set()
        if self._stop_win_event is not None:
            try:
                win32event.SetEvent(self._stop_win_event)
            except Exception:
                pass
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout_seconds)
        self._thread = None
        if self._stop_win_event is not None:
            try:
                win32api.CloseHandle(self._stop_win_event)
            except Exception:
                pass
            self._stop_win_event = None


def read_ipc_snapshot(
    pipe_name: str = IPC_PIPE_NAME,
    *,
    timeout_ms: int = 2000,
) -> dict[str, Any]:
    """Connect to the read-only Named Pipe with GENERIC_READ and decode one JSON snapshot."""
    deadline = time.monotonic() + (timeout_ms / 1000.0)
    handle: Any = None
    while True:
        try:
            handle = win32file.CreateFile(
                pipe_name,
                win32con.GENERIC_READ,
                0,
                None,
                win32con.OPEN_EXISTING,
                0,
                None,
            )
            break
        except pywintypes.error as exc:
            if exc.winerror == ERROR_PIPE_BUSY and time.monotonic() < deadline:
                remaining_ms = max(50, int((deadline - time.monotonic()) * 1000))
                try:
                    win32pipe.WaitNamedPipe(pipe_name, min(remaining_ms, 500))
                except pywintypes.error:
                    time.sleep(0.02)
                continue
            raise

    chunks: list[bytes] = []
    try:
        while True:
            try:
                _hr, data = win32file.ReadFile(handle, 16384)
                if not data:
                    break
                chunk = bytes(data)
                chunks.append(chunk)
                if b"\n" in chunk:
                    break
            except pywintypes.error as exc:
                if exc.winerror in (ERROR_BROKEN_PIPE, ERROR_NO_DATA):
                    break
                raise
    finally:
        win32file.CloseHandle(handle)

    raw_bytes = b"".join(chunks).strip()
    if not raw_bytes:
        raise ValueError("Empty snapshot received from IPC Named Pipe")
    parsed = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("Expected JSON object from IPC Named Pipe")
    return parsed
