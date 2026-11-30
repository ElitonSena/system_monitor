"""Lightweight responsive vector time-series chart widget for Tkinter Canvas.

Strict data-integrity rule:
- `None` values create explicit breaks/gaps in plotted lines (NEVER plotted as 0).
- Legitimate `0.0` values are plotted faithfully at Y = 0.
- Empty or all-None datasets render an explicit empty-state notice.
"""

from __future__ import annotations

import tkinter as tk
from collections.abc import Sequence
from dataclasses import dataclass

CHART_PALETTE: tuple[str, ...] = (
    "#38BDF8",  # Sky blue
    "#A78BFA",  # Violet
    "#22C55E",  # Emerald
    "#F59E0B",  # Amber
    "#FB7185",  # Rose
    "#2DD4BF",  # Teal
)


@dataclass(slots=True)
class ChartSeries:
    label: str
    color: str
    values: list[float | None]


def compute_y_bounds(
    series_list: Sequence[ChartSeries],
    *,
    fixed_min: float | None = None,
    fixed_max: float | None = None,
) -> tuple[float, float] | None:
    """Compute Y-axis bounds across all non-None values; returns None if no valid values exist."""
    valid = [v for s in series_list for v in s.values if v is not None]
    if not valid:
        return None
    y_min = fixed_min if fixed_min is not None else min(0.0, min(valid))
    y_max = fixed_max if fixed_max is not None else max(valid)
    if y_max <= y_min:
        y_max = y_min + (10.0 if y_min == 0.0 else abs(y_min) * 0.25 + 1.0)
    elif fixed_max is None:
        # Add 10% headroom for readability
        y_max = y_max + (y_max - y_min) * 0.1
    return y_min, y_max


def compute_series_segments(
    values: Sequence[float | None],
    *,
    width: float,
    height: float,
    y_min: float,
    y_max: float,
    pad_left: float = 54.0,
    pad_right: float = 16.0,
    pad_top: float = 14.0,
    pad_bottom: float = 24.0,
) -> list[list[tuple[float, float]]]:
    """Convert a value sequence with None gaps into contiguous screen-space polyline segments."""
    n = len(values)
    if n == 0 or y_max <= y_min:
        return []
    plot_w = max(1.0, width - pad_left - pad_right)
    plot_h = max(1.0, height - pad_top - pad_bottom)
    y_span = y_max - y_min

    segments: list[list[tuple[float, float]]] = []
    current: list[tuple[float, float]] = []

    for idx, val in enumerate(values):
        if val is None:
            if current:
                segments.append(current)
                current = []
            continue
        x = pad_left + (plot_w * 0.5 if n == 1 else (idx / float(n - 1)) * plot_w)
        clamped = max(y_min, min(y_max, float(val)))
        y = pad_top + plot_h * (1.0 - (clamped - y_min) / y_span)
        current.append((x, y))

    if current:
        segments.append(current)
    return segments


class TimeSeriesChart(tk.Frame):
    """Responsive multi-series line chart rendered on a Tkinter Canvas."""

    def __init__(
        self,
        master: tk.Misc,
        *,
        title: str,
        unit: str = "",
        fixed_min: float | None = None,
        fixed_max: float | None = None,
        min_height: int = 165,
        bg_color: str = "#1E293B",
        plot_bg: str = "#0F172A",
    ) -> None:
        super().__init__(master, bg=bg_color, highlightthickness=1, highlightbackground="#334155")
        self._title = title
        self._unit = unit
        self._fixed_min = fixed_min
        self._fixed_max = fixed_max
        self._bg_color = bg_color
        self._plot_bg = plot_bg
        self._series: list[ChartSeries] = []
        self._timestamps: list[str] = []
        self._empty_message = "Sem dados disponíveis no período"

        header = tk.Frame(self, bg=bg_color)
        header.pack(fill="x", padx=10, pady=(8, 2))
        self._title_label = tk.Label(
            header,
            text=title,
            bg=bg_color,
            fg="#F8FAFC",
            font=("Segoe UI", 10, "bold"),
            anchor="w",
        )
        self._title_label.pack(side="left")

        self._legend_frame = tk.Frame(header, bg=bg_color)
        self._legend_frame.pack(side="right")

        self.canvas = tk.Canvas(
            self,
            bg=plot_bg,
            height=min_height,
            highlightthickness=0,
        )
        self.canvas.pack(fill="both", expand=True, padx=8, pady=(2, 8))
        self.canvas.bind("<Configure>", lambda _evt: self.redraw())

    @property
    def has_plotted_data(self) -> bool:
        return any(v is not None for s in self._series for v in s.values)

    def set_data(
        self,
        series: Sequence[ChartSeries],
        timestamps: Sequence[str] = (),
        *,
        empty_message: str = "Sem dados disponíveis no período",
    ) -> None:
        self._series = list(series)
        self._timestamps = list(timestamps)
        self._empty_message = empty_message
        self._rebuild_legend()
        self.redraw()

    def _rebuild_legend(self) -> None:
        for child in self._legend_frame.winfo_children():
            child.destroy()
        for s in self._series:
            lbl = tk.Label(
                self._legend_frame,
                text=f"● {s.label}",
                bg=self._bg_color,
                fg=s.color,
                font=("Segoe UI", 8, "bold"),
            )
            lbl.pack(side="left", padx=(8, 0))

    def redraw(self) -> None:
        c = self.canvas
        c.delete("all")
        w = max(240, c.winfo_width())
        h = max(120, c.winfo_height())

        pad_l, pad_r, pad_t, pad_b = 54.0, 16.0, 14.0, 24.0
        bounds = compute_y_bounds(
            self._series, fixed_min=self._fixed_min, fixed_max=self._fixed_max
        )
        if bounds is None:
            c.create_text(
                w / 2.0,
                h / 2.0,
                text=self._empty_message,
                fill="#94A3B8",
                font=("Segoe UI", 9),
            )
            return

        y_min, y_max = bounds
        plot_h = max(1.0, h - pad_t - pad_b)

        # Horizontal gridlines & Y labels (min, mid, max)
        for frac in (0.0, 0.5, 1.0):
            y = pad_t + plot_h * (1.0 - frac)
            val = y_min + (y_max - y_min) * frac
            c.create_line(pad_l, y, w - pad_r, y, fill="#1E293B", dash=(2, 3))
            txt = f"{val:.0f}{self._unit}" if abs(val) >= 10 else f"{val:.1f}{self._unit}"
            c.create_text(
                pad_l - 6,
                y,
                text=txt,
                fill="#94A3B8",
                font=("Segoe UI", 8),
                anchor="e",
            )

        # X-axis start/end labels
        if self._timestamps:
            first_ts = self._short_time(self._timestamps[0])
            last_ts = self._short_time(self._timestamps[-1])
            c.create_text(
                pad_l, h - 8, text=first_ts, fill="#64748B", font=("Segoe UI", 8), anchor="w"
            )
            if len(self._timestamps) > 1:
                c.create_text(
                    w - pad_r, h - 8, text=last_ts, fill="#64748B", font=("Segoe UI", 8), anchor="e"
                )

        # Plot each series with explicit gap splitting on None
        for series in self._series:
            segments = compute_series_segments(
                series.values,
                width=float(w),
                height=float(h),
                y_min=y_min,
                y_max=y_max,
                pad_left=pad_l,
                pad_right=pad_r,
                pad_top=pad_t,
                pad_bottom=pad_b,
            )
            for seg in segments:
                if len(seg) == 1:
                    x, y = seg[0]
                    c.create_oval(x - 2.5, y - 2.5, x + 2.5, y + 2.5, fill=series.color, outline="")
                else:
                    flat: list[float] = []
                    for x, y in seg:
                        flat.extend((x, y))
                    c.create_line(*flat, fill=series.color, width=2.0, smooth=False)

    @staticmethod
    def _short_time(ts_utc: str) -> str:
        if "T" in ts_utc:
            part = ts_utc.split("T", 1)[1]
            return part[:8]
        return ts_utc[:10]
