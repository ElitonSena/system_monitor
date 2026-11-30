"""Functional responsive Tkinter Dashboard for Windows System Monitor.

Consumes:
- Real-time status via existing read-only Named Pipe IPC (`read_ipc_snapshot`).
- Historical telemetry via read-only SQLite queries (`TelemetryQueryService`, `?mode=ro`).

Never alters the Windows service, never opens SQLite for writing, never executes NVML,
and never displays artificial zeros when metrics are unavailable, skipped, or anomalous.
"""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from dashboard.charts import CHART_PALETTE, ChartSeries, TimeSeriesChart
from dashboard.data_provider import DashboardDataProvider, DashboardViewModel
from dashboard.formatting import (
    format_bytes,
    format_gpu_power,
    format_gpu_role,
    format_memory_pair,
    format_mhz,
    format_percent,
    format_pnp_power,
    format_rate_bytes_s,
    format_runtime_state,
    format_temperature,
    format_uptime,
)
from dashboard.queries import GpuAdapterInfo, GpuHistoryPoint, ProcessUsageRow

_LEGACY_OPTIMUS_ANOMALY_W = 590.006

_BG = "#0F172A"
_CARD_BG = "#1E293B"
_BORDER = "#334155"
_FG = "#F8FAFC"
_MUTED = "#94A3B8"
_ACCENT = "#38BDF8"

_STATE_BADGES: dict[str, tuple[str, str]] = {
    "live": ("AO VIVO", "#16A34A"),
    "ipc_only": ("IPC AO VIVO", "#0284C7"),
    "db_only": ("HISTÓRICO RO", "#2563EB"),
    "stale": ("DESATUALIZADO", "#D97706"),
    "unavailable": ("INDISPONÍVEL", "#DC2626"),
}

_PERIOD_LABELS: tuple[tuple[str, str], ...] = (
    ("5m", "Últimos 5 min"),
    ("15m", "Últimos 15 min"),
    ("1h", "Última 1 hora"),
    ("6h", "Últimas 6 horas"),
    ("24h", "Últimas 24 horas"),
    ("all", "Todo o histórico"),
)

_SORT_OPTIONS: tuple[tuple[str, str], ...] = (
    ("cpu", "CPU"),
    ("ram", "Memória RAM"),
    ("disk", "Disco R/W"),
    ("gpu", "GPU"),
)


def _short_luid(luid: str | None) -> str:
    if not luid:
        return "Legado v3"
    return luid.replace("luid_", "")


def _validated_chart_power_w(pt: GpuHistoryPoint) -> float | None:
    """Return validated GPU power for charting, excluding non-available v4 and 590.006 W v3 anomalies."""
    if pt.power_w is None:
        return None
    if pt.power_status is not None:
        return pt.power_w if pt.power_status == "available" else None
    if pt.is_legacy_v3 and (
        pt.power_w < 0.0 or abs(pt.power_w - _LEGACY_OPTIMUS_ANOMALY_W) < 0.05
    ):
        return None
    return pt.power_w


def _align_chronological_series(
    named_points: list[tuple[str, str, list[tuple[int, str, float | None]]]],
) -> tuple[list[ChartSeries], list[str]]:
    """Align multiple timestamped series onto a unified chronological X-axis without overlap."""
    ts_map: dict[int, str] = {}
    for _label, _color, pts in named_points:
        for ts_ns, ts_utc, _val in pts:
            ts_map.setdefault(ts_ns, ts_utc)
    if not ts_map:
        return [], []
    sorted_ns = sorted(ts_map.keys())
    ts_labels = [ts_map[ns] for ns in sorted_ns]
    aligned: list[ChartSeries] = []
    for label, color, pts in named_points:
        by_ns = {ts_ns: val for ts_ns, _ts_utc, val in pts}
        aligned.append(ChartSeries(label, color, [by_ns.get(ns) for ns in sorted_ns]))
    return aligned, ts_labels


def _format_process_gpu_adapters(proc: ProcessUsageRow) -> str:
    if not proc.gpu_by_adapter:
        return "—"
    parts: list[str] = []
    for luid, entry in sorted(proc.gpu_by_adapter.items()):
        role = format_gpu_role(entry.gpu_role)
        bits: list[str] = []
        if entry.peak_util_percent is not None:
            bits.append(f"{entry.peak_util_percent:.1f}%")
        if entry.dedicated_vram_bytes is not None:
            bits.append(format_bytes(entry.dedicated_vram_bytes))
        detail = " / ".join(bits) if bits else "ativo"
        parts.append(f"{role} ({_short_luid(luid)}): {detail}")
    return " | ".join(parts)


class SystemMonitorDashboardApp:
    """Main Tkinter Dashboard window with periodic refresh and responsive layout."""

    def __init__(
        self,
        root: tk.Tk,
        provider: DashboardDataProvider,
        *,
        refresh_interval_ms: int = 2000,
        initial_period: str = "15m",
        auto_refresh: bool = True,
    ) -> None:
        self.root = root
        self.provider = provider
        self.refresh_interval_ms = max(500, int(refresh_interval_ms))
        self._auto_refresh = auto_refresh
        self._after_id: str | None = None
        self._closed = False
        self.last_view_model: DashboardViewModel | None = None

        self._period_var = tk.StringVar(value=initial_period)
        self._sort_var = tk.StringVar(value="cpu")
        self._gpu_filter_var = tk.StringVar(value="Todos os adaptadores")
        self._gpu_filter_map: dict[str, str | None] = {"Todos os adaptadores": None}

        self.root.title("Windows System Monitor — Dashboard")
        self.root.geometry("1120x740")
        self.root.minsize(760, 520)
        self.root.configure(bg=_BG)
        self.root.protocol("WM_DELETE_WINDOW", self.close)

        self._configure_ttk_styles()
        self._build_layout()

        self.refresh_now()
        if self._auto_refresh:
            self._schedule_next_refresh()

    def _configure_ttk_styles(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("TNotebook", background=_BG, borderwidth=0)
        style.configure(
            "TNotebook.Tab",
            background="#1E293B",
            foreground="#CBD5E1",
            padding=(14, 6),
            font=("Segoe UI", 9, "bold"),
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", "#0EA5E9")],
            foreground=[("selected", "#0F172A")],
        )
        style.configure(
            "Dark.Treeview",
            background="#0F172A",
            fieldbackground="#0F172A",
            foreground=_FG,
            rowheight=24,
            font=("Segoe UI", 9),
        )
        style.configure(
            "Dark.Treeview.Heading",
            background="#1E293B",
            foreground="#CBD5E1",
            font=("Segoe UI", 9, "bold"),
        )

    def _build_layout(self) -> None:
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(1, weight=1)

        # --- Top Status & Controls Bar ---
        top_bar = tk.Frame(
            self.root, bg=_CARD_BG, highlightthickness=1, highlightbackground=_BORDER
        )
        top_bar.grid(row=0, column=0, sticky="ew", padx=10, pady=(10, 6))
        top_bar.columnconfigure(0, weight=1)

        left_hdr = tk.Frame(top_bar, bg=_CARD_BG)
        left_hdr.grid(row=0, column=0, sticky="w", padx=12, pady=8)

        title_row = tk.Frame(left_hdr, bg=_CARD_BG)
        title_row.pack(anchor="w")
        tk.Label(
            title_row,
            text="Windows System Monitor",
            bg=_CARD_BG,
            fg=_FG,
            font=("Segoe UI", 13, "bold"),
        ).pack(side="left")

        self.status_badge = tk.Label(
            title_row,
            text="INICIALIZANDO",
            bg="#475569",
            fg="#FFFFFF",
            font=("Segoe UI", 8, "bold"),
            padx=8,
            pady=2,
        )
        self.status_badge.pack(side="left", padx=(10, 0))

        self.system_subtitle_lbl = tk.Label(
            left_hdr,
            text="Carregando informações do sistema...",
            bg=_CARD_BG,
            fg=_MUTED,
            font=("Segoe UI", 9),
        )
        self.system_subtitle_lbl.pack(anchor="w", pady=(2, 0))

        self.status_detail_lbl = tk.Label(
            left_hdr,
            text="",
            bg=_CARD_BG,
            fg="#CBD5E1",
            font=("Segoe UI", 8),
        )
        self.status_detail_lbl.pack(anchor="w", pady=(1, 0))

        controls = tk.Frame(top_bar, bg=_CARD_BG)
        controls.grid(row=0, column=1, sticky="e", padx=12, pady=8)

        tk.Label(
            controls, text="Período:", bg=_CARD_BG, fg=_MUTED, font=("Segoe UI", 9)
        ).pack(side="left", padx=(0, 4))
        self.period_combo = ttk.Combobox(
            controls,
            state="readonly",
            width=16,
            values=[lbl for _, lbl in _PERIOD_LABELS],
        )
        self._label_to_period = {lbl: key for key, lbl in _PERIOD_LABELS}
        self._period_to_label = dict(_PERIOD_LABELS)
        self.period_combo.set(self._period_to_label.get(self._period_var.get(), "Últimos 15 min"))
        self.period_combo.bind("<<ComboboxSelected>>", self._on_period_change)
        self.period_combo.pack(side="left", padx=(0, 8))

        self.refresh_btn = tk.Button(
            controls,
            text="Atualizar",
            command=self.refresh_now,
            bg="#0284C7",
            fg="#FFFFFF",
            activebackground="#0369A1",
            activeforeground="#FFFFFF",
            relief="flat",
            padx=12,
            pady=3,
            font=("Segoe UI", 9, "bold"),
            cursor="hand2",
        )
        self.refresh_btn.pack(side="left")

        # --- Main Notebook ---
        self.notebook = ttk.Notebook(self.root)
        self.notebook.grid(row=1, column=0, sticky="nsew", padx=10, pady=(0, 10))

        self._build_overview_tab()
        self._build_charts_tab()
        self._build_processes_tab()

    def _build_overview_tab(self) -> None:
        tab = tk.Frame(self.notebook, bg=_BG)
        self.notebook.add(tab, text="Visão Geral")
        tab.columnconfigure(0, weight=1)
        tab.rowconfigure(1, weight=1)

        # Row 0: CPU, RAM, Storage KPI cards
        kpi_row = tk.Frame(tab, bg=_BG)
        kpi_row.grid(row=0, column=0, sticky="ew", pady=(8, 8))
        for col in range(3):
            kpi_row.columnconfigure(col, weight=1, uniform="kpi")

        self.cpu_val_lbl, self.cpu_sub_lbl = self._make_kpi_card(kpi_row, 0, "CPU", "#38BDF8")
        self.ram_val_lbl, self.ram_sub_lbl = self._make_kpi_card(
            kpi_row, 1, "Memória RAM", "#22C55E"
        )
        self.disk_val_lbl, self.disk_sub_lbl = self._make_kpi_card(
            kpi_row, 2, "Armazenamento", "#F59E0B"
        )

        # Row 1: Scrollable GPU cards section
        gpu_outer = tk.Frame(tab, bg=_BG)
        gpu_outer.grid(row=1, column=0, sticky="nsew")
        gpu_outer.columnconfigure(0, weight=1)
        gpu_outer.rowconfigure(1, weight=1)

        tk.Label(
            gpu_outer,
            text="Adaptadores GPU (Separados por LUID — iGPU / dGPU)",
            bg=_BG,
            fg=_FG,
            font=("Segoe UI", 10, "bold"),
            anchor="w",
        ).grid(row=0, column=0, sticky="w", pady=(2, 6))

        self.gpu_cards_frame = tk.Frame(gpu_outer, bg=_BG)
        self.gpu_cards_frame.grid(row=1, column=0, sticky="nsew")
        self.gpu_cards_frame.columnconfigure(0, weight=1)
        self.gpu_cards_frame.columnconfigure(1, weight=1)

    def _make_kpi_card(
        self, parent: tk.Frame, col: int, title: str, accent: str
    ) -> tuple[tk.Label, tk.Label]:
        card = tk.Frame(parent, bg=_CARD_BG, highlightthickness=1, highlightbackground=_BORDER)
        pad_l = 0 if col == 0 else 6
        pad_r = 0 if col == 2 else 6
        card.grid(row=0, column=col, sticky="nsew", padx=(pad_l, pad_r))
        tk.Label(
            card, text=title, bg=_CARD_BG, fg=accent, font=("Segoe UI", 10, "bold"), anchor="w"
        ).pack(fill="x", padx=12, pady=(10, 2))
        val_lbl = tk.Label(
            card, text="—", bg=_CARD_BG, fg=_FG, font=("Segoe UI", 18, "bold"), anchor="w"
        )
        val_lbl.pack(fill="x", padx=12)
        sub_lbl = tk.Label(
            card,
            text="Aguardando dados...",
            bg=_CARD_BG,
            fg=_MUTED,
            font=("Segoe UI", 9),
            justify="left",
            anchor="w",
        )
        sub_lbl.pack(fill="x", padx=12, pady=(4, 10))
        return val_lbl, sub_lbl

    def _build_charts_tab(self) -> None:
        tab = tk.Frame(self.notebook, bg=_BG)
        self.notebook.add(tab, text="Histórico & Gráficos")
        tab.columnconfigure(0, weight=1)
        tab.columnconfigure(1, weight=1)
        tab.rowconfigure(0, weight=1)
        tab.rowconfigure(1, weight=1)

        self.cpu_ram_chart = TimeSeriesChart(
            tab, title="CPU & Memória RAM (%)", unit="%", fixed_min=0.0, fixed_max=100.0
        )
        self.cpu_ram_chart.grid(row=0, column=0, sticky="nsew", padx=(0, 6), pady=(8, 6))

        self.gpu_util_chart = TimeSeriesChart(
            tab,
            title="Utilização de GPU por Adaptador (%)",
            unit="%",
            fixed_min=0.0,
            fixed_max=100.0,
        )
        self.gpu_util_chart.grid(row=0, column=1, sticky="nsew", padx=(6, 0), pady=(8, 6))

        self.temp_chart = TimeSeriesChart(tab, title="Temperaturas (°C)", unit="°C")
        self.temp_chart.grid(row=1, column=0, sticky="nsew", padx=(0, 6), pady=(6, 0))

        self.gpu_power_chart = TimeSeriesChart(tab, title="Potência GPU Validada (W)", unit="W")
        self.gpu_power_chart.grid(row=1, column=1, sticky="nsew", padx=(6, 0), pady=(6, 0))

    def _build_processes_tab(self) -> None:
        tab = tk.Frame(self.notebook, bg=_BG)
        self.notebook.add(tab, text="Processos & Armazenamento")
        tab.columnconfigure(0, weight=1)
        tab.rowconfigure(1, weight=3)
        tab.rowconfigure(3, weight=1)

        ctrl = tk.Frame(tab, bg=_BG)
        ctrl.grid(row=0, column=0, sticky="ew", pady=(8, 6))

        tk.Label(
            ctrl, text="Ordenar por:", bg=_BG, fg=_MUTED, font=("Segoe UI", 9)
        ).pack(side="left", padx=(0, 4))
        self._sort_label_to_key = {lbl: key for key, lbl in _SORT_OPTIONS}
        self.sort_combo = ttk.Combobox(
            ctrl, state="readonly", width=14, values=[lbl for _, lbl in _SORT_OPTIONS]
        )
        self.sort_combo.set("CPU")
        self.sort_combo.bind("<<ComboboxSelected>>", self._on_sort_change)
        self.sort_combo.pack(side="left", padx=(0, 12))

        tk.Label(
            ctrl, text="Adaptador GPU:", bg=_BG, fg=_MUTED, font=("Segoe UI", 9)
        ).pack(side="left", padx=(0, 4))
        self.gpu_filter_combo = ttk.Combobox(
            ctrl, state="readonly", width=34, values=["Todos os adaptadores"]
        )
        self.gpu_filter_combo.set("Todos os adaptadores")
        self.gpu_filter_combo.bind("<<ComboboxSelected>>", lambda _e: self.refresh_now())
        self.gpu_filter_combo.pack(side="left")

        # Process Treeview (privacy-safe: no PIDs, exe paths, or usernames)
        proc_frame = tk.Frame(tab, bg=_CARD_BG, highlightthickness=1, highlightbackground=_BORDER)
        proc_frame.grid(row=1, column=0, sticky="nsew", pady=(0, 8))
        proc_frame.columnconfigure(0, weight=1)
        proc_frame.rowconfigure(0, weight=1)

        cols = ("name", "cpu", "ram", "disk", "gpu_peak", "gpu_adapters")
        self.proc_tree = ttk.Treeview(
            proc_frame, columns=cols, show="headings", style="Dark.Treeview"
        )
        headers = (
            ("name", "Processo", 180, "w"),
            ("cpu", "CPU %", 80, "e"),
            ("ram", "RAM", 100, "e"),
            ("disk", "Disco R/W", 130, "e"),
            ("gpu_peak", "GPU Pico", 90, "e"),
            ("gpu_adapters", "Uso GPU por Adaptador (Separado)", 380, "w"),
        )
        for cid, text, width, anchor in headers:
            self.proc_tree.heading(cid, text=text)
            self.proc_tree.column(cid, width=width, anchor=anchor)
        self.proc_tree.grid(row=0, column=0, sticky="nsew")

        proc_scroll = ttk.Scrollbar(proc_frame, orient="vertical", command=self.proc_tree.yview)
        self.proc_tree.configure(yscrollcommand=proc_scroll.set)
        proc_scroll.grid(row=0, column=1, sticky="ns")

        # Storage Devices Table
        tk.Label(
            tab,
            text="Dispositivos de Armazenamento",
            bg=_BG,
            fg=_FG,
            font=("Segoe UI", 10, "bold"),
            anchor="w",
        ).grid(row=2, column=0, sticky="w", pady=(2, 4))

        stor_frame = tk.Frame(tab, bg=_CARD_BG, highlightthickness=1, highlightbackground=_BORDER)
        stor_frame.grid(row=3, column=0, sticky="nsew")
        stor_frame.columnconfigure(0, weight=1)
        stor_frame.rowconfigure(0, weight=1)

        scols = ("device", "read", "write", "busy", "temp")
        self.storage_tree = ttk.Treeview(
            stor_frame, columns=scols, show="headings", style="Dark.Treeview", height=4
        )
        for cid, text, width, anchor in (
            ("device", "Dispositivo / Sensor", 260, "w"),
            ("read", "Leitura", 120, "e"),
            ("write", "Escrita", 120, "e"),
            ("busy", "Ocupação", 100, "e"),
            ("temp", "Temperatura", 140, "e"),
        ):
            self.storage_tree.heading(cid, text=text)
            self.storage_tree.column(cid, width=width, anchor=anchor)
        self.storage_tree.grid(row=0, column=0, sticky="nsew")

    def _on_period_change(self, _event: object = None) -> None:
        chosen = self._label_to_period.get(self.period_combo.get(), "15m")
        self._period_var.set(chosen)
        self.refresh_now()

    def _on_sort_change(self, _event: object = None) -> None:
        chosen = self._sort_label_to_key.get(self.sort_combo.get(), "cpu")
        self._sort_var.set(chosen)
        self.refresh_now()

    def _schedule_next_refresh(self) -> None:
        if self._closed:
            return
        self._after_id = self.root.after(self.refresh_interval_ms, self._periodic_tick)

    def _periodic_tick(self) -> None:
        if self._closed:
            return
        self.refresh_now()
        if self._auto_refresh and not self._closed:
            self._schedule_next_refresh()

    def refresh_now(self) -> DashboardViewModel:
        """Fetch latest live IPC + read-only SQLite history and update all widgets."""
        selected_luid = self._gpu_filter_map.get(self.gpu_filter_combo.get())
        vm = self.provider.fetch(
            period_key=self._period_var.get(),
            process_sort_by=self._sort_var.get(),
            process_adapter_luid=selected_luid,
        )
        self.last_view_model = vm
        self._render_view_model(vm)
        return vm

    def _render_view_model(self, vm: DashboardViewModel) -> None:
        # 1. Header & status badge
        badge_text, badge_color = _STATE_BADGES.get(vm.collection_state, ("DESCONHECIDO", "#475569"))
        self.status_badge.configure(text=badge_text, bg=badge_color)

        host_parts = [p for p in (vm.hostname, vm.cpu_model, vm.os_version) if p]
        self.system_subtitle_lbl.configure(
            text="  •  ".join(host_parts) if host_parts else "Informações do host indisponíveis"
        )

        schema_txt = (
            f"Schema v{vm.db_status.schema_version}"
            if (vm.db_status and vm.db_status.schema_version is not None)
            else "Schema —"
        )
        phase_txt = f"Fase: {vm.session_phase}" if vm.session_phase else "Fase: —"
        uptime_txt = f"Uptime: {format_uptime(vm.uptime_seconds)}"
        age_txt = (
            f"Última amostra: {vm.data_age_seconds:.0f}s atrás"
            if vm.data_age_seconds is not None
            else "Sem amostras"
        )
        self.status_detail_lbl.configure(
            text=f"{vm.status_message}  |  {schema_txt}  |  {phase_txt}  |  {uptime_txt}  |  {age_txt}"
        )

        # 2. KPI Cards
        self.cpu_val_lbl.configure(text=format_percent(vm.cpu_percent, unavailable_text="Indisponível"))
        self.cpu_sub_lbl.configure(
            text=(
                f"Frequência: {format_mhz(vm.cpu_freq_mhz)}\n"
                f"Temperatura: {format_temperature(vm.cpu_temp_c, vm.cpu_temp_status)}"
            )
        )

        self.ram_val_lbl.configure(text=format_percent(vm.ram_percent, unavailable_text="Indisponível"))
        self.ram_sub_lbl.configure(
            text=f"Uso: {format_memory_pair(vm.ram_used_bytes, vm.ram_total_bytes)}"
        )

        total_r = sum(d.read_bytes_s for d in vm.storage_devices if d.read_bytes_s is not None)
        total_w = sum(d.write_bytes_s for d in vm.storage_devices if d.write_bytes_s is not None)
        has_disk_io = any(
            d.read_bytes_s is not None or d.write_bytes_s is not None for d in vm.storage_devices
        )
        disk_temps = [d for d in vm.storage_devices if d.temp_c is not None or d.temp_status]
        temp_line = (
            format_temperature(disk_temps[0].temp_c, disk_temps[0].temp_status)
            if disk_temps
            else "Indisponível"
        )
        self.disk_val_lbl.configure(
            text=format_rate_bytes_s(total_r + total_w) if has_disk_io else "Indisponível"
        )
        self.disk_sub_lbl.configure(
            text=(
                f"Leitura: {format_rate_bytes_s(total_r) if has_disk_io else '—'}  |  "
                f"Escrita: {format_rate_bytes_s(total_w) if has_disk_io else '—'}\n"
                f"Temperatura: {temp_line}"
            )
        )

        # 3. GPU Cards (strictly separated per adapter_luid)
        self._render_gpu_cards(vm.gpus)
        self._refresh_gpu_filter_options(vm.gpus)

        # 4. Charts
        self._render_charts(vm)

        # 5. Process & Storage tables
        self._render_tables(vm)

    def _render_gpu_cards(self, gpus: list[GpuAdapterInfo]) -> None:
        for child in self.gpu_cards_frame.winfo_children():
            child.destroy()

        if not gpus:
            empty = tk.Frame(
                self.gpu_cards_frame,
                bg=_CARD_BG,
                highlightthickness=1,
                highlightbackground=_BORDER,
            )
            empty.grid(row=0, column=0, columnspan=2, sticky="ew", pady=4)
            tk.Label(
                empty,
                text="Nenhum adaptador GPU encontrado ou telemetria indisponível.",
                bg=_CARD_BG,
                fg=_MUTED,
                font=("Segoe UI", 10),
                pady=18,
            ).pack()
            return

        for idx, g in enumerate(gpus):
            row = idx // 2
            col = idx % 2
            pad_l = 0 if col == 0 else 6
            pad_r = 0 if (col == 1 or len(gpus) == 1) else 6
            colspan = 2 if len(gpus) == 1 else 1

            card = tk.Frame(
                self.gpu_cards_frame,
                bg=_CARD_BG,
                highlightthickness=1,
                highlightbackground=_BORDER,
            )
            card.grid(
                row=row, column=col, columnspan=colspan, sticky="nsew", padx=(pad_l, pad_r), pady=4
            )
            self.gpu_cards_frame.rowconfigure(row, weight=0)

            role_txt = format_gpu_role(g.gpu_role)
            role_color = "#A78BFA" if role_txt == "dGPU" else "#38BDF8"

            hdr = tk.Frame(card, bg=_CARD_BG)
            hdr.pack(fill="x", padx=12, pady=(10, 4))
            tk.Label(
                hdr,
                text=role_txt,
                bg=role_color,
                fg="#0F172A",
                font=("Segoe UI", 8, "bold"),
                padx=6,
                pady=1,
            ).pack(side="left")
            tk.Label(
                hdr,
                text=f"  {g.name}",
                bg=_CARD_BG,
                fg=_FG,
                font=("Segoe UI", 10, "bold"),
                anchor="w",
            ).pack(side="left", fill="x", expand=True)
            tk.Label(
                hdr,
                text=f"#{g.gpu_index} • {_short_luid(g.adapter_luid)}",
                bg=_CARD_BG,
                fg=_MUTED,
                font=("Segoe UI", 8),
            ).pack(side="right")

            body = tk.Frame(card, bg=_CARD_BG)
            body.pack(fill="x", padx=12, pady=(2, 10))
            body.columnconfigure(1, weight=1)
            body.columnconfigure(3, weight=1)

            nvml_txt = (
                "Sim"
                if g.nvml_authorized is True
                else ("Não" if g.nvml_authorized is False else "—")
            )
            pstate_txt = f"P{g.pstate}" if g.pstate is not None else "—"
            temp_fallback = (
                "not_supported"
                if (g.gpu_role == "igpu" and g.temp_c is None)
                else ("unavailable" if g.temp_c is None else "available")
            )

            rows_data = [
                (
                    "Estado:",
                    format_runtime_state(g.runtime_state),
                    "PnP:",
                    format_pnp_power(g.pnp_power_state, g.pnp_power_semantics),
                ),
                (
                    "Utilização:",
                    format_percent(g.util_gpu_percent, unavailable_text="Indisponível"),
                    "Temperatura:",
                    format_temperature(g.temp_c, temp_fallback),
                ),
                (
                    "VRAM Dedicada:",
                    format_memory_pair(g.vram_used_bytes, g.vram_total_bytes),
                    "Potência:",
                    format_gpu_power(g.power_w, g.power_status, is_legacy_v3=g.is_legacy_v3),
                ),
                (
                    "Mem. Compart.:",
                    format_memory_pair(g.shared_mem_used_bytes, g.shared_mem_total_bytes),
                    "NVML / P-State:",
                    f"{nvml_txt} / {pstate_txt}",
                ),
            ]
            for r_i, (k1, v1, k2, v2) in enumerate(rows_data):
                tk.Label(body, text=k1, bg=_CARD_BG, fg=_MUTED, font=("Segoe UI", 8), anchor="w").grid(
                    row=r_i, column=0, sticky="w", padx=(0, 6), pady=2
                )
                tk.Label(body, text=v1, bg=_CARD_BG, fg=_FG, font=("Segoe UI", 9, "bold"), anchor="w").grid(
                    row=r_i, column=1, sticky="w", padx=(0, 12), pady=2
                )
                tk.Label(body, text=k2, bg=_CARD_BG, fg=_MUTED, font=("Segoe UI", 8), anchor="w").grid(
                    row=r_i, column=2, sticky="w", padx=(0, 6), pady=2
                )
                tk.Label(body, text=v2, bg=_CARD_BG, fg=_FG, font=("Segoe UI", 9, "bold"), anchor="w").grid(
                    row=r_i, column=3, sticky="w", pady=2
                )

    def _refresh_gpu_filter_options(self, gpus: list[GpuAdapterInfo]) -> None:
        current_sel = self.gpu_filter_combo.get()
        mapping: dict[str, str | None] = {"Todos os adaptadores": None}
        for g in gpus:
            if g.adapter_luid:
                lbl = f"{format_gpu_role(g.gpu_role)} — {g.name} ({_short_luid(g.adapter_luid)})"
                mapping[lbl] = g.adapter_luid
        self._gpu_filter_map = mapping
        labels = list(mapping.keys())
        self.gpu_filter_combo.configure(values=labels)
        if current_sel in mapping:
            self.gpu_filter_combo.set(current_sel)
        else:
            self.gpu_filter_combo.set("Todos os adaptadores")

    def _render_charts(self, vm: DashboardViewModel) -> None:
        # 1. CPU & RAM
        cpu_ts = [p.timestamp_utc for p in vm.cpu_ram_history]
        self.cpu_ram_chart.set_data(
            [
                ChartSeries("CPU %", CHART_PALETTE[0], [p.cpu_percent for p in vm.cpu_ram_history]),
                ChartSeries("RAM %", CHART_PALETTE[2], [p.ram_percent for p in vm.cpu_ram_history]),
            ],
            cpu_ts,
        )

        # 2. GPU Utilization & Validated Power per adapter (chronologically aligned, never summed)
        gpu_util_raw: list[tuple[str, str, list[tuple[int, str, float | None]]]] = []
        gpu_pwr_raw: list[tuple[str, str, list[tuple[int, str, float | None]]]] = []
        for idx, (ad_key, pts) in enumerate(vm.gpu_history_by_adapter.items()):
            color = CHART_PALETTE[idx % len(CHART_PALETTE)]
            role = format_gpu_role(pts[-1].gpu_role) if pts else "GPU"
            short_name = f"{role} ({_short_luid(ad_key)})"
            gpu_util_raw.append(
                (short_name, color, [(p.timestamp_ns, p.timestamp_utc, p.util_gpu_percent) for p in pts])
            )
            gpu_pwr_raw.append(
                (
                    short_name,
                    color,
                    [(p.timestamp_ns, p.timestamp_utc, _validated_chart_power_w(p)) for p in pts],
                )
            )
        gpu_util_series, gpu_ts = _align_chronological_series(gpu_util_raw)
        gpu_pwr_series, gpu_pwr_ts = _align_chronological_series(gpu_pwr_raw)

        self.gpu_util_chart.set_data(
            gpu_util_series,
            gpu_ts,
            empty_message="Sem histórico de utilização GPU no período",
        )
        self.gpu_power_chart.set_data(
            gpu_pwr_series,
            gpu_pwr_ts,
            empty_message="Sem potência GPU validada no período (iGPU / D3 / anomalia)",
        )

        # 3. Temperatures (sensor_readings chronologically aligned + CPU EC fallback)
        temp_raw: list[tuple[str, str, list[tuple[int, str, float | None]]]] = []
        for idx, (label, pts) in enumerate(vm.temperature_history.items()):
            color = CHART_PALETTE[idx % len(CHART_PALETTE)]
            temp_raw.append(
                (label, color, [(p.timestamp_ns, p.timestamp_utc, p.value_c) for p in pts])
            )
        temp_series, temp_ts = _align_chronological_series(temp_raw)
        if not temp_series and any(p.cpu_temp_c is not None for p in vm.cpu_ram_history):
            temp_ts = cpu_ts
            temp_series.append(
                ChartSeries(
                    "CPU Temp", CHART_PALETTE[3], [p.cpu_temp_c for p in vm.cpu_ram_history]
                )
            )
        self.temp_chart.set_data(
            temp_series,
            temp_ts,
            empty_message="Sem temperaturas disponíveis no período",
        )

    def _render_tables(self, vm: DashboardViewModel) -> None:
        self.proc_tree.delete(*self.proc_tree.get_children())
        for p in vm.top_processes:
            read_txt = format_rate_bytes_s(p.disk_read_bytes_s)
            write_txt = format_rate_bytes_s(p.disk_write_bytes_s)
            disk_txt = f"{read_txt} / {write_txt}"
            self.proc_tree.insert(
                "",
                "end",
                values=(
                    p.name,
                    format_percent(p.cpu_percent),
                    format_bytes(p.ram_rss_bytes),
                    disk_txt,
                    format_percent(p.gpu_util_percent),
                    _format_process_gpu_adapters(p),
                ),
            )

        self.storage_tree.delete(*self.storage_tree.get_children())
        for d in vm.storage_devices:
            self.storage_tree.insert(
                "",
                "end",
                values=(
                    d.device,
                    format_rate_bytes_s(d.read_bytes_s),
                    format_rate_bytes_s(d.write_bytes_s),
                    format_percent(d.busy_percent),
                    format_temperature(d.temp_c, d.temp_status),
                ),
            )

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._after_id is not None:
            try:
                self.root.after_cancel(self._after_id)
            except tk.TclError:
                pass
            self._after_id = None
        try:
            self.root.destroy()
        except tk.TclError:
            pass
