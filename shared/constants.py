"""Constants and enumerations shared between MonitorEngine and Dashboard."""

from enum import StrEnum

APP_NAME = "WindowsSystemMonitor"
ENGINE_NAME = "MonitorEngine"
APP_VERSION = "0.4.0"
DB_SCHEMA_VERSION = 3


class SensorStatus(StrEnum):
    """Explicit operational state for every hardware sensor.

    Never fabricate readings; every sensor reports one of these states.
    """

    AVAILABLE = "available"
    UNAVAILABLE = "unavailable"
    NOT_SUPPORTED = "not_supported"
    READ_ERROR = "read_error"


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
