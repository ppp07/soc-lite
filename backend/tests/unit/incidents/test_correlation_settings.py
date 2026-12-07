"""Correlation settings: safe defaults, bounds, and the mapping into the planner's config."""

from datetime import timedelta

import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.modules.events.schemas import Severity
from app.modules.incidents.auto_grouping import config_from


def test_defaults_are_off_and_conservative() -> None:
    s = Settings(_env_file=None)
    assert s.incident_correlation_enabled is False
    cfg = config_from(s)
    assert cfg.window == timedelta(hours=1)
    assert cfg.min_severity is Severity.MEDIUM
    assert cfg.solo_min_severity is Severity.HIGH
    assert cfg.min_alerts == 2
    assert cfg.reopen_window == timedelta(hours=24)


def test_environment_overrides_map_into_the_config(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SOC_INCIDENT_CORRELATION_WINDOW_SECONDS", "900")
    monkeypatch.setenv("SOC_INCIDENT_MIN_SEVERITY", "low")
    monkeypatch.setenv("SOC_INCIDENT_SOLO_MIN_SEVERITY", "critical")
    monkeypatch.setenv("SOC_INCIDENT_MIN_ALERTS", "3")
    monkeypatch.setenv("SOC_INCIDENT_REOPEN_WINDOW_SECONDS", "0")
    cfg = config_from(Settings(_env_file=None))
    assert cfg.window == timedelta(minutes=15)
    assert cfg.min_severity is Severity.LOW
    assert cfg.solo_min_severity is Severity.CRITICAL
    assert cfg.min_alerts == 3
    assert cfg.reopen_window == timedelta(0)  # 0 disables reopening


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("SOC_INCIDENT_CORRELATION_WINDOW_SECONDS", "10"),
        ("SOC_INCIDENT_CORRELATION_WINDOW_SECONDS", "999999"),
        ("SOC_INCIDENT_MIN_SEVERITY", "urgent"),
        ("SOC_INCIDENT_MIN_ALERTS", "0"),
        ("SOC_INCIDENT_CORRELATION_LOOKBACK_SECONDS", "60"),
        ("SOC_INCIDENT_MAX_ALERTS_PER_RUN", "5"),
    ],
)
def test_out_of_range_values_are_rejected_at_startup(
    monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    monkeypatch.setenv(name, value)
    with pytest.raises(ValidationError):
        Settings(_env_file=None)
