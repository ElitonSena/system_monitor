"""Constants and enumerations shared between MonitorEngine and Dashboard."""

from enum import StrEnum

APP_NAME = "WindowsSystemMonitor"
ENGINE_NAME = "MonitorEngine"
SERVICE_NAME = "WindowsSystemMonitorEngine"
SERVICE_DISPLAY_NAME = "Windows System Monitor Engine"
SERVICE_DESCRIPTION = (
    "Continuous read-only Windows hardware, thermal, boot, and process telemetry service."
)
IPC_PIPE_NAME = r"\\.\pipe\WindowsSystemMonitor_Status"
LOCK_FILENAME = ".monitor_engine.lock"
APP_VERSION = "0.4.6"
DB_SCHEMA_VERSION = 4


class SensorStatus(StrEnum):
    """Explicit operational state for every hardware sensor.

    Never fabricate readings; every sensor reports one of these states.
    """

    AVAILABLE = "available"
    UNAVAILABLE = "unavailable"
    NOT_SUPPORTED = "not_supported"
    READ_ERROR = "read_error"


class PowerMetricStatus(StrEnum):
    """Explicit operational state for GPU power telemetry.

    Distinguishes intentionally skipped polling (e.g., NVML withheld in D3/idle),
    unavailable telemetry, unsupported hardware, read errors, and anomalous
    readings (such as sentinel/corrupt values during Optimus power transitions).
    """

    AVAILABLE = "available"
    SKIPPED = "skipped"
    UNAVAILABLE = "unavailable"
    NOT_SUPPORTED = "not_supported"
    ERROR = "error"
    ANOMALY = "anomaly"


POWER_TO_SENSOR_STATUS: dict[PowerMetricStatus, SensorStatus] = {
    PowerMetricStatus.AVAILABLE: SensorStatus.AVAILABLE,
    PowerMetricStatus.SKIPPED: SensorStatus.UNAVAILABLE,
    PowerMetricStatus.UNAVAILABLE: SensorStatus.UNAVAILABLE,
    PowerMetricStatus.NOT_SUPPORTED: SensorStatus.NOT_SUPPORTED,
    PowerMetricStatus.ERROR: SensorStatus.READ_ERROR,
    PowerMetricStatus.ANOMALY: SensorStatus.READ_ERROR,
}


def power_status_to_sensor_status(
    status: PowerMetricStatus | str | None,
) -> SensorStatus:
    """Map PowerMetricStatus explicitly to SensorStatus without altering SensorStatus.

    Raises ValueError for unrecognized non-None string values rather than silently coercing.
    """
    if status is None:
        return SensorStatus.UNAVAILABLE
    resolved = status if isinstance(status, PowerMetricStatus) else PowerMetricStatus(status)
    return POWER_TO_SENSOR_STATUS[resolved]


class DataProvenance(StrEnum):
    """Strict provenance tag distinguishing measurement sources."""

    MEASURED = "measured"
    ETW_EVENT = "etw_event"
    EVENT_LOG_RECONSTRUCTED = "event_log_reconstructed"
    USER_MARKER = "user_marker"
    DERIVED = "derived"


class SessionPhase(StrEnum):
    """Lifecycle phase of the monitored Windows session."""

    PRE_ENGINE_BOOT = "pre_engine_boot"
    BOOT = "boot"
    PRE_LOGIN = "pre_login"
    LOGIN = "login"
    POST_LOGIN = "post_login"
    NORMAL = "normal"
    HIGH_LOAD = "high_load"
    IDLE = "idle"
    SUSPENDED = "suspended"
    RESUMED = "resumed"
    SHUTDOWN = "shutdown"


class ProcessEventType(StrEnum):
    """Lifecycle and behavioral events recorded for processes."""

    CREATED = "created"
    TERMINATED = "terminated"
    HIGH_USAGE = "high_usage"
    USAGE_SPIKE = "usage_spike"
    SHORT_LIVED = "short_lived"
    MEMORY_GROWTH = "memory_growth"


class AlertSeverity(StrEnum):
    """Severity level for diagnostic alerts."""

    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"
