"""MonitorEngine main runtime loop and CLI entry point.

Designed to run continuously and headlessly with low memory overhead,
batched SQLite WAL writes, crash recovery, and clean shutdown.
"""

from __future__ import annotations

import argparse
import logging
import signal
import sys
import threading
import time
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

from engine.collector import TelemetryCollector, build_session_record
from engine.config import AppConfig, load_config
from engine.database import MonitorDatabase, format_utc_from_ns
from engine.etw_process_monitor import EtwProcessMonitor
from engine.event_monitor import (
    DEFAULT_CORE_WINDOWS_SERVICES,
    DEFAULT_MONITOR_SERVICES,
    EventLogMonitor,
    ScmClassificationConfig,
)
from engine.instance_lock import DataDirLock
from engine.logging_setup import setup_logging
from shared.constants import (
    APP_VERSION,
    DB_SCHEMA_VERSION,
    SERVICE_NAME,
    DataProvenance,
    SessionPhase,
)
from shared.models import StartupEvent, TelemetryBatchItem

logger = logging.getLogger("wsm.engine")


class MonitorEngine:
    """Core background telemetry engine (decoupled from Windows SCM)."""

    def __init__(
        self,
        config: AppConfig,
        *,
        service_mode: bool = False,
        instance_lock: DataDirLock | None = None,
        enable_ipc: bool | None = None,
        phase_refresh_callback: Callable[[], tuple[SessionPhase | None, bool | None]] | None = None,
    ) -> None:
        self.config = config
        self.service_mode = service_mode
        self.session_id = uuid.uuid4().hex
        self.db = MonitorDatabase(
            db_path=config.resolved_db_path,
            busy_timeout_ms=config.storage.sqlite_busy_timeout_ms,
        )
        self.collector = TelemetryCollector(config=config, session_id=self.session_id)
        scm_cfg = ScmClassificationConfig(
            monitor_services=(
                tuple(config.engine.event_log_monitor_services)
                if config.engine.event_log_monitor_services
                else DEFAULT_MONITOR_SERVICES
            ),
            core_windows_services=(
                tuple(config.engine.event_log_core_windows_services)
                if config.engine.event_log_core_windows_services
                else DEFAULT_CORE_WINDOWS_SERVICES
            ),
        )
        self.event_monitor = EventLogMonitor(
            enabled=config.engine.enable_event_log,
            lookback_days=config.engine.event_log_lookback_days,
            poll_interval_seconds=config.engine.event_log_poll_interval_seconds,
            scm_config=scm_cfg,
        )
        self.etw_monitor = EtwProcessMonitor(
            enabled=config.engine.enable_etw,
            session_name=config.engine.etw_session_name,
            max_queue_size=config.engine.etw_queue_max_size,
            short_lived_threshold_ms=config.engine.etw_short_lived_threshold_ms,
        )
        self._instance_lock = instance_lock
        self._lock_acquired_internally = False
        self._enable_ipc = config.engine.enable_ipc if enable_ipc is None else bool(enable_ipc)
        self._ipc_server: Any = None
        self._phase_refresh_callback = phase_refresh_callback

        self._stop_event = threading.Event()
        self._snapshot_lock = threading.Lock()
        self._latest_item: TelemetryBatchItem | None = None
        self._engine_start_utc: str = ""
        self._windows_boot_utc: str = ""
        self._engine_start_mono: float = 0.0
        self._service_state: str = "stopped"

        self._buffer: list[TelemetryBatchItem] = []
        self._samples_collected = 0
        self._samples_flushed = 0
        self._last_flush_mono = 0.0
        self._last_cleanup_mono = 0.0
        self._last_etw_stats_mono = 0.0
        self._started = False

    @property
    def samples_collected(self) -> int:
        return self._samples_collected

    @property
    def samples_flushed(self) -> int:
        return self._samples_flushed

    @property
    def buffer_depth(self) -> int:
        return len(self._buffer)

    @property
    def ipc_server(self) -> Any:
        return self._ipc_server

    def set_session_phase_override(
        self,
        phase: SessionPhase | None,
        *,
        mark_boot_completed: bool | None = None,
    ) -> None:
        """Delegate session phase override cleanly to TelemetryCollector."""
        self.collector.set_phase_override(phase, mark_boot_completed=mark_boot_completed)

    def get_status_snapshot(self) -> dict[str, Any]:
        """Build a minimized, privacy-safe live status snapshot for read-only IPC consumers."""
        now_ns = time.time_ns()
        with self._snapshot_lock:
            item = self._latest_item
            state = self._service_state
            started_utc = self._engine_start_utc
            boot_utc = self._windows_boot_utc
            start_mono = self._engine_start_mono
            samples_collected = self._samples_collected
            samples_flushed = self._samples_flushed

        uptime_s = round(max(0.0, time.monotonic() - start_mono), 1) if start_mono > 0 else 0.0
        etw_st = self.etw_monitor.build_stats_record()

        latest_metrics: dict[str, Any] | None = None
        current_phase = str(SessionPhase.NORMAL)
        rss_mb = 0.0
        cpu_pct = 0.0
        if item is not None:
            current_phase = str(item.session_phase)
            rss_mb = item.engine_rss_mb
            cpu_pct = item.engine_cpu_percent
            latest_metrics = {
                "timestamp_utc": item.timestamp_utc,
                "cpu_percent": item.cpu.total_percent,
                "cpu_freq_mhz": item.cpu.freq_current_mhz,
                "cpu_temp_c": item.cpu.temp_c,
                "cpu_temp_status": str(item.cpu.temp_status),
                "ram_percent": item.ram.percent,
                "ram_used_bytes": item.ram.used_bytes,
                "ram_total_bytes": item.ram.total_bytes,
                "gpus": [
                    {
                        "gpu_index": g.gpu_index,
                        "name": g.name,
                        "status": str(g.status),
                        "util_gpu_percent": g.util_gpu_percent,
                        "temp_c": g.temp_c,
                        "power_w": g.power_w,
                        "vram_used_bytes": g.vram_used_bytes,
                        "vram_total_bytes": g.vram_total_bytes,
                        "adapter_luid": g.adapter_luid,
                        "vendor_id": g.vendor_id,
                        "device_id": g.device_id,
                        "gpu_role": g.gpu_role,
                        "runtime_state": g.runtime_state,
                        "pnp_power_state": g.pnp_power_state,
                        "pnp_power_semantics": g.pnp_power_semantics,
                        "shared_mem_used_bytes": g.shared_mem_used_bytes,
                        "shared_mem_total_bytes": g.shared_mem_total_bytes,
                        "power_status": (
                            str(g.power_status) if g.power_status is not None else None
                        ),
                        "nvml_authorized": g.nvml_authorized,
                        "pstate": g.pstate,
                    }
                    for g in item.gpus
                ],
                "sensors": [
                    {
                        "hardware_type": s.hardware_type,
                        "sensor_name": s.sensor_name,
                        "value": s.value,
                        "unit": s.unit,
                        "status": str(s.status),
                        "source_provider": s.source_provider,
                        "provenance": str(s.provenance),
                    }
                    for s in item.sensors
                ],
            }

        return {
            "schema_version": 1,
            "app_version": APP_VERSION,
            "service_name": SERVICE_NAME,
            "service_state": state,
            "service_mode": self.service_mode,
            "session_id": self.session_id,
            "started_utc": started_utc,
            "windows_boot_utc": boot_utc,
            "uptime_seconds": uptime_s,
            "snapshot_utc": format_utc_from_ns(now_ns),
            "session_phase": current_phase,
            "engine": {
                "samples_collected": samples_collected,
                "samples_flushed": samples_flushed,
                "engine_rss_mb": rss_mb,
                "engine_cpu_percent": cpu_pct,
                "db_schema_version": DB_SCHEMA_VERSION,
            },
            "etw": {
                "session_status": etw_st.session_status,
                "events_received": etw_st.events_received,
                "events_processed": etw_st.events_processed,
                "etw_events_lost": etw_st.etw_events_lost,
                "etw_buffers_lost": etw_st.etw_buffers_lost,
                "app_queue_dropped": etw_st.app_queue_dropped,
                "active_tracked_processes": etw_st.active_tracked_processes,
                "short_lived_detected": etw_st.short_lived_detected,
                "last_event_utc": etw_st.last_event_utc,
                "last_activity_utc": etw_st.last_activity_utc,
            },
            "latest_metrics": latest_metrics,
        }

    def start(self) -> None:
        if self._started:
            return

        if self._instance_lock is not None and not self._instance_lock.is_held:
            lock_res = self._instance_lock.acquire()
            if not lock_res.acquired:
                raise RuntimeError(
                    f"Another MonitorEngine instance already holds data-directory lock "
                    f"'{lock_res.lock_path}' ({lock_res.reason}, win32_error={lock_res.win32_error})"
                )
            self._lock_acquired_internally = True

        try:
            self.db.open()

            start_ns = time.time_ns()
            session = build_session_record(self.session_id, start_ns)
            self.db.register_session(session)

            with self._snapshot_lock:
                self._engine_start_utc = session.engine_start_utc
                self._windows_boot_utc = session.windows_boot_utc
                self._engine_start_mono = time.monotonic()
                self._service_state = "running"

            self.db.insert_startup_events(
                self.session_id,
                [
                    StartupEvent(
                        timestamp_utc=session.engine_start_utc,
                        timestamp_ns=start_ns,
                        category="engine_lifecycle",
                        source_name="MonitorEngine",
                        description=(
                            f"MonitorEngine v{APP_VERSION} started active collection "
                            f"(Windows boot: {session.windows_boot_utc}, service_mode={self.service_mode})"
                        ),
                        status="started",
                        provenance=DataProvenance.MEASURED,
                    )
                ],
            )
            self.db.insert_engine_log(
                session_id=self.session_id,
                timestamp_utc=session.engine_start_utc,
                timestamp_ns=start_ns,
                level="INFO",
                component="engine",
                message=f"Engine started (session={self.session_id}, service_mode={self.service_mode})",
            )

            self.collector.initialize()
            if self.config.engine.enable_etw:
                self.etw_monitor.start()
                self.collector.processes.set_etw_active(self.etw_monitor.is_running)
                try:
                    self.db.insert_etw_stats(self.session_id, self.etw_monitor.build_stats_record())
                except Exception as exc:
                    logger.warning("Failed to persist initial etw_stats: %s", exc)
            if self.config.engine.enable_event_log:
                cursors = self.db.get_last_system_event_record_ids()
                self.event_monitor.initialize(initial_cursors=cursors)
                # Kick off initial non-blocking Windows Event Log query
                self.event_monitor.poll_nonblocking()

            if self._enable_ipc:
                from engine.ipc_server import ReadOnlyIpcServer

                self._ipc_server = ReadOnlyIpcServer(
                    snapshot_provider=self.get_status_snapshot,
                    pipe_name=self.config.engine.ipc_pipe_name,
                    sddl=self.config.engine.ipc_sddl,
                )
                if not self._ipc_server.start():
                    logger.warning(
                        "Read-only IPC Named Pipe '%s' failed to start; continuing telemetry collection",
                        self.config.engine.ipc_pipe_name,
                    )
                    self._ipc_server = None

            now_mono = time.monotonic()
            self._last_flush_mono = now_mono
            self._last_cleanup_mono = now_mono
            self._last_etw_stats_mono = now_mono
            self._started = True
            logger.info(
                "MonitorEngine v%s started | session=%s | db=%s | interval=%.1fs | service_mode=%s",
                APP_VERSION,
                self.session_id,
                self.config.resolved_db_path,
                self.config.engine.sample_interval_seconds,
                self.service_mode,
            )
        except Exception:
            if self._ipc_server is not None:
                try:
                    self._ipc_server.stop()
                except Exception:
                    pass
                self._ipc_server = None
            if self.config.engine.enable_etw:
                try:
                    self.etw_monitor.stop()
                except Exception:
                    pass
            try:
                self.event_monitor.shutdown()
            except Exception:
                pass
            try:
                self.collector.shutdown()
            except Exception:
                pass
            try:
                self.db.close()
            except Exception:
                pass
            if self._lock_acquired_internally and self._instance_lock is not None:
                self._instance_lock.release()
                self._lock_acquired_internally = False
            raise

    def request_stop(self) -> None:
        self._stop_event.set()

    def _flush_buffer(self) -> int:
        if not self._buffer:
            return 0
        try:
            count = self.db.write_batch(self._buffer)
            self._buffer.clear()
            with self._snapshot_lock:
                self._samples_flushed += count
            self._last_flush_mono = time.monotonic()
            return count
        except Exception as exc:
            logger.exception("Failed to flush batch (%d items): %s", len(self._buffer), exc)
            # Cap memory growth on persistent DB errors
            max_keep = self.config.engine.max_buffered_samples * 3
            if len(self._buffer) > max_keep:
                dropped = len(self._buffer) - max_keep
                del self._buffer[:dropped]
                logger.error("Dropped %d oldest buffered samples to bound RAM usage", dropped)
            return 0

    def _maybe_run_retention(self) -> None:
        interval_s = self.config.storage.retention_cleanup_interval_minutes * 60.0
        now_mono = time.monotonic()
        if (now_mono - self._last_cleanup_mono) < interval_s:
            return
        self._last_cleanup_mono = now_mono
        try:
            deleted = self.db.purge_old_data(
                retention_days_raw=self.config.storage.retention_days_raw,
                retention_days_events=self.config.storage.retention_days_events,
            )
            if any(deleted.values()):
                logger.info("Retention cleanup removed old rows: %s", deleted)
        except Exception as exc:
            logger.exception("Retention cleanup failed: %s", exc)

    def run_step(self) -> TelemetryBatchItem:
        """Collect one tick and flush if buffer/time threshold is reached."""
        if self._phase_refresh_callback is not None:
            try:
                phase_ov, boot_done = self._phase_refresh_callback()
                self.collector.set_phase_override(phase_ov, mark_boot_completed=boot_done)
            except Exception as exc:
                logger.debug("Phase refresh callback warning: %s", exc)

        if self.config.engine.enable_etw:
            self.etw_monitor.maybe_reconnect()
            self.collector.processes.set_etw_active(self.etw_monitor.is_running)

        item = self.collector.collect_once()

        if self.config.engine.enable_etw:
            etw_events = self.etw_monitor.drain_events()
            if etw_events:
                item.process_events.extend(etw_events)

        self._buffer.append(item)
        with self._snapshot_lock:
            self._latest_item = item
            self._samples_collected += 1

        now_mono = time.monotonic()
        should_flush = (
            len(self._buffer) >= self.config.engine.max_buffered_samples
            or (now_mono - self._last_flush_mono) >= self.config.engine.flush_interval_seconds
        )
        if should_flush:
            self._flush_buffer()

        self._maybe_persist_etw_stats(now_mono)
        self._poll_event_log()
        self._maybe_run_retention()
        return item

    def _maybe_persist_etw_stats(self, now_mono: float) -> None:
        if not self.config.engine.enable_etw:
            return
        if (now_mono - self._last_etw_stats_mono) < self.config.engine.etw_stats_interval_seconds:
            return
        self._last_etw_stats_mono = now_mono
        try:
            self.db.insert_etw_stats(self.session_id, self.etw_monitor.build_stats_record())
        except Exception as exc:
            logger.warning("Failed to persist periodic etw_stats: %s", exc)

    def _poll_event_log(self) -> None:
        if not self.config.engine.enable_event_log:
            return
        try:
            result = self.event_monitor.poll_nonblocking()
            if result is None:
                return
            for st in result.channel_statuses:
                if st.status not in ("ok", "empty"):
                    logger.warning(
                        "EventLog channel '%s' status=%s win32_error=%d (%s)",
                        st.channel,
                        st.status,
                        st.win32_error,
                        st.detail,
                    )
            if result.events:
                inserted = self.db.insert_system_events(self.session_id, result.events)
                if inserted > 0:
                    logger.info(
                        "Persisted %d new Windows Event Log event(s) (scanned=%d)",
                        inserted,
                        len(result.events),
                    )
        except Exception as exc:
            logger.warning("EventLog non-blocking poll isolated error: %s", exc)

    def run(self, max_duration_seconds: float | None = None) -> None:
        """Run the continuous collection loop until stopped or duration expires."""
        self.start()
        deadline = (
            time.monotonic() + max_duration_seconds
            if max_duration_seconds is not None
            else None
        )
        interval = self.config.engine.sample_interval_seconds

        try:
            while not self._stop_event.is_set():
                tick_start = time.monotonic()
                try:
                    self.run_step()
                except Exception as exc:
                    logger.exception("Unhandled error in collection tick: %s", exc)

                if deadline is not None and time.monotonic() >= deadline:
                    break

                elapsed = time.monotonic() - tick_start
                sleep_time = max(0.05, interval - elapsed)
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    sleep_time = min(sleep_time, remaining)

                self._stop_event.wait(timeout=sleep_time)
        finally:
            self.stop()

    def stop(self) -> None:
        if not self._started:
            return
        self._stop_event.set()
        with self._snapshot_lock:
            self._service_state = "stopping"

        if self._ipc_server is not None:
            try:
                self._ipc_server.stop()
            except Exception as exc:
                logger.warning("Error stopping read-only IPC server: %s", exc)
            self._ipc_server = None

        if self.config.engine.enable_etw:
            try:
                remaining_etw = self.etw_monitor.stop()
                if remaining_etw:
                    self.db.insert_process_events(self.session_id, remaining_etw)
                self.db.insert_etw_stats(self.session_id, self.etw_monitor.build_stats_record())
            except Exception as exc:
                logger.warning("Error stopping ETW monitor: %s", exc)

        self._flush_buffer()

        end_ns = time.time_ns()
        end_utc = format_utc_from_ns(end_ns)
        try:
            self.db.insert_engine_log(
                session_id=self.session_id,
                timestamp_utc=end_utc,
                timestamp_ns=end_ns,
                level="INFO",
                component="engine",
                message=(
                    f"Engine stopped cleanly (collected={self._samples_collected}, "
                    f"flushed={self._samples_flushed})"
                ),
            )
            self.db.close_session(self.session_id, end_utc)
        except Exception as exc:
            logger.warning("Error recording session end: %s", exc)

        self.event_monitor.shutdown()
        self.collector.shutdown()
        self.db.close()
        self._started = False
        with self._snapshot_lock:
            self._service_state = "stopped"
        if self._lock_acquired_internally and self._instance_lock is not None:
            self._instance_lock.release()
            self._lock_acquired_internally = False
        logger.info(
            "MonitorEngine stopped cleanly | collected=%d | flushed=%d",
            self._samples_collected,
            self._samples_flushed,
        )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Windows System Monitor — MonitorEngine")
    parser.add_argument("--config", type=Path, default=None, help="Path to settings.json")
    parser.add_argument("--db", type=Path, default=None, help="Optional database path override")
    parser.add_argument(
        "--duration",
        type=float,
        default=None,
        help="Optional finite run duration in seconds (for diagnostics/testing)",
    )
    parser.add_argument(
        "--console",
        action="store_true",
        help="Also mirror logs to stderr (useful during interactive development)",
    )
    parser.add_argument(
        "--no-etw",
        action="store_true",
        help="Disable ETW collector (useful when coexisting with active service)",
    )
    parser.add_argument(
        "--etw-session-name",
        type=str,
        default=None,
        help="Optional alternate ETW session name",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    config = load_config(config_path=args.config)
    if args.db is not None:
        config.storage.database_path = str(args.db)
        config.ensure_directories()
    if args.no_etw:
        config.engine.enable_etw = False
    if args.etw_session_name:
        config.engine.etw_session_name = args.etw_session_name

    setup_logging(
        log_dir=config.resolved_log_dir,
        level=config.logging.level,
        max_file_size_mb=config.logging.max_file_size_mb,
        backup_count=config.logging.backup_count,
        console=args.console,
    )

    lock = DataDirLock(config.resolved_db_path, mode="cli")
    lock_res = lock.acquire()
    if not lock_res.acquired:
        logger.error(
            "Cannot start MonitorEngine: data directory '%s' is already locked (%s, win32_error=%d)",
            lock.data_dir,
            lock_res.reason,
            lock_res.win32_error,
        )
        return 2

    try:
        engine = MonitorEngine(config=config, service_mode=False, instance_lock=lock)

        def _handle_signal(signum: int, _frame: object) -> None:
            logger.info("Received signal %d; stopping MonitorEngine...", signum)
            engine.request_stop()

        signal.signal(signal.SIGINT, _handle_signal)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, _handle_signal)

        engine.run(max_duration_seconds=args.duration)
        return 0
    finally:
        lock.release()


if __name__ == "__main__":
    sys.exit(main())
