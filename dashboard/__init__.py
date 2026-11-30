"""Windows System Monitor read-only query layer and Tkinter Dashboard package."""

from dashboard.data_provider import DashboardDataProvider, DashboardViewModel
from dashboard.queries import TelemetryQueryService

__all__ = ["DashboardDataProvider", "DashboardViewModel", "TelemetryQueryService"]
