"""Exclusive per-data-directory instance lock for MonitorEngine (Win32 LockFileEx + in-process guard).

Policy:
- Two instances targeting the same canonical database directory can NEVER collect simultaneously
  (whether service vs service, service vs CLI, CLI vs CLI, or two instances in the same process).
- CLI and Service CAN coexist if and only if they use different canonical data directories.
- Isolated tests using distinct tmp_path directories never block each other.
- Ownership is bound to the active kernel lock handle, NOT file existence on disk; the lock file
  is intentionally never deleted on release to avoid STATUS_DELETE_PENDING races, and crashes
  automatically release the kernel lock on process exit.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import json
import logging
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from shared.constants import LOCK_FILENAME

logger = logging.getLogger("wsm.lock")

# Win32 constants
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
OPEN_ALWAYS = 4
FILE_ATTRIBUTE_NORMAL = 0x00000080
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

LOCKFILE_FAIL_IMMEDIATELY = 0x00000001
LOCKFILE_EXCLUSIVE_LOCK = 0x00000002

# Lock 1 byte far beyond the diagnostic JSON header so metadata remains readable while locked
LOCK_BYTE_OFFSET = 0x7FFF0000
LOCK_BYTE_LENGTH = 1

ERROR_ACCESS_DENIED = 5
ERROR_SHARING_VIOLATION = 32
ERROR_LOCK_VIOLATION = 33
SDDL_REVISION_1 = 1

# Explicit DACL for service data-dir lock file: SYSTEM/Admins Full, Authenticated Users Read-only
SERVICE_LOCK_SDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;AU)"


class _SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", wt.DWORD),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", wt.BOOL),
    ]


class _OVERLAPPED_OFFSET(ctypes.Structure):
    _fields_ = [
        ("Offset", wt.DWORD),
        ("OffsetHigh", wt.DWORD),
    ]


class _OVERLAPPED_UNION(ctypes.Union):
    _fields_ = [
        ("s", _OVERLAPPED_OFFSET),
        ("Pointer", ctypes.c_void_p),
    ]


class _OVERLAPPED(ctypes.Structure):
    _anonymous_ = ("u",)
    _fields_ = [
        ("Internal", ctypes.c_size_t),
        ("InternalHigh", ctypes.c_size_t),
        ("u", _OVERLAPPED_UNION),
        ("hEvent", ctypes.c_void_p),
    ]


# Process-local guard complementing kernel LockFileEx so multiple instances within
# the same process are guaranteed to block each other deterministically.
_IN_PROCESS_GUARD = threading.Lock()
_IN_PROCESS_KEYS: set[str] = set()


def _format_utc_now() -> str:
    ns = time.time_ns()
    sec, rem = divmod(ns, 1_000_000_000)
    ms = rem // 1_000_000
    t = time.gmtime(sec)
    return time.strftime("%Y-%m-%dT%H:%M:%S", t) + f".{ms:03d}Z"


def canonicalize_data_dir(db_path: str | Path) -> Path:
    """Resolve the canonical effective data directory for a database path on Windows."""
    raw = Path(db_path)
    # Resolve symlinks/junctions/relative segments on the parent directory (db file may not exist yet)
    parent = raw.parent
    try:
        resolved_parent = Path(os.path.realpath(str(parent)))
    except OSError:
        resolved_parent = parent.resolve()
    return resolved_parent


def canonical_lock_key(lock_path: Path) -> str:
    """Return a normalized case-insensitive key identifying a lock file on Windows."""
    try:
        real = os.path.realpath(str(lock_path))
    except OSError:
        real = str(lock_path.resolve())
    # Strip extended-length prefix if present so \\?\C:\... and C:\... normalize identically
    if real.startswith("\\\\?\\"):
        real = real[4:]
    return os.path.normcase(os.path.normpath(real))


@dataclass(slots=True)
class LockAcquireResult:
    acquired: bool
    lock_path: Path
    canonical_key: str
    reason: str
    win32_error: int = 0
    holder_metadata: dict[str, Any] | None = None


def read_lock_metadata(lock_path: str | Path) -> dict[str, Any] | None:
    """Best-effort read of diagnostic JSON metadata from a lock file (never alters lock state)."""
    path = Path(lock_path)
    if not path.exists():
        return None
    try:
        raw = path.read_bytes()
        if not raw:
            return None
        text = raw.decode("utf-8", errors="ignore").strip()
        if not text:
            return None
        data = json.loads(text)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


class DataDirLock:
    """Exclusive per-data-directory lock backed by Win32 LockFileEx + in-process registry."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        mode: str = "cli",
        restrict_acl: bool = False,
        sddl: str = SERVICE_LOCK_SDDL,
    ) -> None:
        self.db_path = Path(db_path)
        self.data_dir = canonicalize_data_dir(self.db_path)
        self.lock_path = self.data_dir / LOCK_FILENAME
        self.canonical_key = canonical_lock_key(self.lock_path)
        self.mode = mode
        self.restrict_acl = restrict_acl
        self.sddl = sddl

        self._handle: int | None = None
        self._held = False
        self._owner_thread_id: int | None = None
        self._op_lock = threading.Lock()

        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        self._configure_apis()

    def _configure_apis(self) -> None:
        k32 = self._kernel32
        k32.CreateFileW.argtypes = [
            wt.LPCWSTR,
            wt.DWORD,
            wt.DWORD,
            ctypes.c_void_p,
            wt.DWORD,
            wt.DWORD,
            wt.HANDLE,
        ]
        k32.CreateFileW.restype = wt.HANDLE

        k32.LockFileEx.argtypes = [
            wt.HANDLE,
            wt.DWORD,
            wt.DWORD,
            wt.DWORD,
            wt.DWORD,
            ctypes.POINTER(_OVERLAPPED),
        ]
        k32.LockFileEx.restype = wt.BOOL

        k32.UnlockFileEx.argtypes = [
            wt.HANDLE,
            wt.DWORD,
            wt.DWORD,
            wt.DWORD,
            ctypes.POINTER(_OVERLAPPED),
        ]
        k32.UnlockFileEx.restype = wt.BOOL

        k32.SetFilePointerEx.argtypes = [
            wt.HANDLE,
            ctypes.c_int64,
            ctypes.POINTER(ctypes.c_int64),
            wt.DWORD,
        ]
        k32.SetFilePointerEx.restype = wt.BOOL

        k32.WriteFile.argtypes = [
            wt.HANDLE,
            ctypes.c_void_p,
            wt.DWORD,
            ctypes.POINTER(wt.DWORD),
            ctypes.c_void_p,
        ]
        k32.WriteFile.restype = wt.BOOL

        k32.SetEndOfFile.argtypes = [wt.HANDLE]
        k32.SetEndOfFile.restype = wt.BOOL

        k32.FlushFileBuffers.argtypes = [wt.HANDLE]
        k32.FlushFileBuffers.restype = wt.BOOL

        k32.CloseHandle.argtypes = [wt.HANDLE]
        k32.CloseHandle.restype = wt.BOOL

        k32.LocalFree.argtypes = [ctypes.c_void_p]
        k32.LocalFree.restype = ctypes.c_void_p

        a32 = self._advapi32
        a32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wt.LPCWSTR,
            wt.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wt.ULONG),
        ]
        a32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wt.BOOL

    @property
    def is_held(self) -> bool:
        with self._op_lock:
            return self._held

    def _write_metadata(self, handle: int) -> None:
        payload = (
            json.dumps(
                {
                    "pid": os.getpid(),
                    "mode": self.mode,
                    "data_dir": str(self.data_dir),
                    "acquired_utc": _format_utc_now(),
                },
                ensure_ascii=False,
            )
            + "\n"
        ).encode("utf-8")
        new_pos = ctypes.c_int64(0)
        self._kernel32.SetFilePointerEx(handle, 0, ctypes.byref(new_pos), 0)
        written = wt.DWORD(0)
        self._kernel32.WriteFile(handle, payload, len(payload), ctypes.byref(written), None)
        self._kernel32.SetEndOfFile(handle)
        self._kernel32.FlushFileBuffers(handle)

    def acquire(self) -> LockAcquireResult:
        """Attempt non-blocking exclusive acquisition of the data-directory lock."""
        with self._op_lock:
            if self._held:
                return LockAcquireResult(
                    acquired=True,
                    lock_path=self.lock_path,
                    canonical_key=self.canonical_key,
                    reason="already_held_by_self",
                )

            # 1. Process-local guard (guarantees exclusion across multiple instances in one process)
            with _IN_PROCESS_GUARD:
                if self.canonical_key in _IN_PROCESS_KEYS:
                    return LockAcquireResult(
                        acquired=False,
                        lock_path=self.lock_path,
                        canonical_key=self.canonical_key,
                        reason="already_locked_in_process",
                        win32_error=ERROR_LOCK_VIOLATION,
                        holder_metadata=read_lock_metadata(self.lock_path),
                    )
                _IN_PROCESS_KEYS.add(self.canonical_key)

            sd_ptr = ctypes.c_void_p(0)
            handle: int | None = None
            try:
                try:
                    self.data_dir.mkdir(parents=True, exist_ok=True)
                except PermissionError:
                    return LockAcquireResult(
                        acquired=False,
                        lock_path=self.lock_path,
                        canonical_key=self.canonical_key,
                        reason="access_denied",
                        win32_error=ERROR_ACCESS_DENIED,
                        holder_metadata=read_lock_metadata(self.lock_path),
                    )

                sa_ptr: Any = None
                if self.restrict_acl:
                    ok_sd = self._advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        self.sddl,
                        SDDL_REVISION_1,
                        ctypes.byref(sd_ptr),
                        None,
                    )
                    if ok_sd and sd_ptr.value:
                        sa = _SECURITY_ATTRIBUTES(
                            nLength=ctypes.sizeof(_SECURITY_ATTRIBUTES),
                            lpSecurityDescriptor=sd_ptr.value,
                            bInheritHandle=False,
                        )
                        sa_ptr = ctypes.byref(sa)

                ctypes.set_last_error(0)
                raw_handle = self._kernel32.CreateFileW(
                    str(self.lock_path),
                    GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    sa_ptr,
                    OPEN_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL,
                    None,
                )
                if raw_handle == INVALID_HANDLE_VALUE or raw_handle is None:
                    err = ctypes.get_last_error()
                    reason = (
                        "access_denied"
                        if err == ERROR_ACCESS_DENIED
                        else (
                            "sharing_violation"
                            if err == ERROR_SHARING_VIOLATION
                            else f"create_file_failed_{err}"
                        )
                    )
                    return LockAcquireResult(
                        acquired=False,
                        lock_path=self.lock_path,
                        canonical_key=self.canonical_key,
                        reason=reason,
                        win32_error=err,
                        holder_metadata=read_lock_metadata(self.lock_path),
                    )

                handle = int(raw_handle)
                ov = _OVERLAPPED()
                ov.u.s.Offset = LOCK_BYTE_OFFSET
                ov.u.s.OffsetHigh = 0

                ctypes.set_last_error(0)
                locked = self._kernel32.LockFileEx(
                    handle,
                    LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                    0,
                    LOCK_BYTE_LENGTH,
                    0,
                    ctypes.byref(ov),
                )
                if not locked:
                    err = ctypes.get_last_error()
                    self._kernel32.CloseHandle(handle)
                    handle = None
                    reason = (
                        "already_locked"
                        if err in (ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION)
                        else f"lock_failed_{err}"
                    )
                    return LockAcquireResult(
                        acquired=False,
                        lock_path=self.lock_path,
                        canonical_key=self.canonical_key,
                        reason=reason,
                        win32_error=err,
                        holder_metadata=read_lock_metadata(self.lock_path),
                    )

                try:
                    self._write_metadata(handle)
                except Exception as exc:
                    logger.debug("Non-fatal lock metadata write warning: %s", exc)

                self._handle = handle
                self._held = True
                self._owner_thread_id = threading.get_ident()
                handle = None  # Ownership transferred to self._handle
                return LockAcquireResult(
                    acquired=True,
                    lock_path=self.lock_path,
                    canonical_key=self.canonical_key,
                    reason="acquired",
                )
            finally:
                if sd_ptr.value:
                    self._kernel32.LocalFree(sd_ptr)
                if handle is not None:
                    self._kernel32.CloseHandle(handle)
                if not self._held:
                    with _IN_PROCESS_GUARD:
                        _IN_PROCESS_KEYS.discard(self.canonical_key)

    def release(self) -> None:
        """Unlock and close the kernel handle without deleting the lock file on disk."""
        with self._op_lock:
            if not self._held:
                return
            handle = self._handle
            self._handle = None
            self._held = False
            self._owner_thread_id = None

            if handle is not None:
                ov = _OVERLAPPED()
                ov.u.s.Offset = LOCK_BYTE_OFFSET
                ov.u.s.OffsetHigh = 0
                try:
                    self._kernel32.UnlockFileEx(
                        handle,
                        0,
                        LOCK_BYTE_LENGTH,
                        0,
                        ctypes.byref(ov),
                    )
                except Exception as exc:
                    logger.debug("UnlockFileEx warning during release: %s", exc)
                try:
                    self._kernel32.CloseHandle(handle)
                except Exception as exc:
                    logger.debug("CloseHandle warning during release: %s", exc)

            with _IN_PROCESS_GUARD:
                _IN_PROCESS_KEYS.discard(self.canonical_key)

    def __enter__(self) -> DataDirLock:
        res = self.acquire()
        if not res.acquired:
            raise RuntimeError(
                f"Failed to acquire DataDirLock at '{self.lock_path}': "
                f"{res.reason} (win32_error={res.win32_error})"
            )
        return self

    def __exit__(self, *_exc: object) -> None:
        self.release()
