"""Display formatting helpers for Windows System Monitor Dashboard.

Strict data-integrity rule:
- NEVER display artificial zeros ("0%", "0 W", "0 °C") when a metric is None,
  unavailable, not supported, skipped, errored, or anomalous.
- Always preserve legitimate numeric zero values (0, 0.0) distinctly from None.
"""

from __future__ import annotations

from shared.constants import PowerMetricStatus, SensorStatus

_RUNTIME_STATE_LABELS: dict[str, str] = {
    "ACTIVE": "Ativa",
    "IDLE": "Ociosa",
    "SUSPENDED": "Suspensa",
    "UNAVAILABLE": "Indisponível",
    "ERROR": "Erro",
    "UNKNOWN": "Desconhecido",
    "CONFLICT": "Conflito",
}

_GPU_ROLE_LABELS: dict[str, str] = {
    "igpu": "iGPU",
    "dgpu": "dGPU",
    "software": "Software",
}

_SENSOR_STATUS_LABELS: dict[str, str] = {
    SensorStatus.AVAILABLE.value: "Disponível",
    SensorStatus.UNAVAILABLE.value: "Indisponível",
    SensorStatus.NOT_SUPPORTED.value: "Não suportado",
    SensorStatus.READ_ERROR.value: "Erro de leitura",
}


def format_percent(value: float | None, *, unavailable_text: str = "—") -> str:
    if value is None:
        return unavailable_text
    return f"{float(value):.1f}%"


def format_mhz(value: float | None) -> str:
    if value is None:
        return "—"
    return f"{float(value):.0f} MHz"


def format_bytes(value: int | None) -> str:
    if value is None:
        return "—"
    n = int(value)
    if n >= 1024**3:
        return f"{n / (1024**3):.2f} GiB"
    if n >= 1024**2:
        return f"{n / (1024**2):.0f} MiB"
    if n >= 1024:
        return f"{n / 1024:.0f} KiB"
    return f"{n} B"


def format_memory_pair(used_bytes: int | None, total_bytes: int | None) -> str:
    if used_bytes is None and total_bytes is None:
        return "Indisponível"
    return f"{format_bytes(used_bytes)} / {format_bytes(total_bytes)}"


def format_rate_bytes_s(value: float | None) -> str:
    if value is None:
        return "—"
    v = float(value)
    if v >= 1024**2:
        return f"{v / (1024**2):.2f} MB/s"
    if v >= 1024:
        return f"{v / 1024:.1f} KB/s"
    return f"{v:.0f} B/s"


def format_temperature(
    value_c: float | None,
    status: SensorStatus | str | None = None,
) -> str:
    if value_c is not None:
        return f"{float(value_c):.1f} °C"
    st = str(status) if status is not None else ""
    return _SENSOR_STATUS_LABELS.get(st, "Indisponível")


def format_gpu_power(
    power_w: float | None,
    power_status: PowerMetricStatus | str | None,
    *,
    is_legacy_v3: bool = False,
) -> str:
    """Format GPU power preserving explicit status distinctions and never fabricating 0 W."""
    st = str(power_status) if power_status is not None else None
    if st == PowerMetricStatus.AVAILABLE.value:
        if power_w is not None:
            return f"{float(power_w):.1f} W"
        return "Indisponível"
    if st == PowerMetricStatus.SKIPPED.value:
        return "Ignorada (D3/ociosa)"
    if st == PowerMetricStatus.NOT_SUPPORTED.value:
        return "Não suportada"
    if st == PowerMetricStatus.UNAVAILABLE.value:
        return "Indisponível"
    if st == PowerMetricStatus.ERROR.value:
        return "Erro de leitura"
    if st == PowerMetricStatus.ANOMALY.value:
        return "Anomalia (descartada)"

    # Historical v3 rows have power_status = None
    if power_w is not None:
        suffix = " (v3)" if is_legacy_v3 else ""
        return f"{float(power_w):.1f} W{suffix}"
    return "Indisponível"


def format_runtime_state(state: str | None) -> str:
    if not state:
        return "—"
    return _RUNTIME_STATE_LABELS.get(state, state)


def format_gpu_role(role: str | None) -> str:
    if not role:
        return "GPU"
    return _GPU_ROLE_LABELS.get(role.lower(), role.upper())


def format_pnp_power(state: str | None, semantics: str | None) -> str:
    if not state:
        return "—"
    if semantics == "pnp_most_recent_reported":
        return f"{state} (último estado PnP)"
    if semantics:
        return f"{state} ({semantics})"
    return state


def format_uptime(seconds: float | None) -> str:
    if seconds is None:
        return "—"
    total = max(0, int(seconds))
    hours, rem = divmod(total, 3600)
    minutes, secs = divmod(rem, 60)
    if hours > 0:
        return f"{hours}h {minutes:02d}m {secs:02d}s"
    if minutes > 0:
        return f"{minutes}m {secs:02d}s"
    return f"{secs}s"
