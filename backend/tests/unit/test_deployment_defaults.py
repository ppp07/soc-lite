"""The shipped deployment defaults must agree with each other and with the code (Day 29).

Day 28 found two mismatches: Compose allowed only the Vite origin although it publishes the UI on
``FRONTEND_PORT`` (refresh and logout then answer 403, so every page reload signed the user out),
and ``.env.example`` set ``SOC_LOG_JSON=false`` while the code and Compose default to true.
"""

import re
from pathlib import Path

from app.core.config import Settings

ROOT = Path(__file__).resolve().parents[3]
COMPOSE = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
ENV_EXAMPLE = (ROOT / ".env.example").read_text(encoding="utf-8")


def _compose_default(name: str) -> str:
    match = re.search(rf"^\s+{name}: \$\{{{name}:-(.*)\}}\s*$", COMPOSE, re.MULTILINE)
    assert match, f"{name} has no default in docker-compose.yml"
    return match.group(1)


def _active_env_example(name: str) -> str | None:
    match = re.search(rf"^{name}=(.*)$", ENV_EXAMPLE, re.MULTILINE)
    return match.group(1).strip() if match else None


def test_compose_allows_the_origin_it_publishes_the_ui_on() -> None:
    default = _compose_default("SOC_CORS_ALLOWED_ORIGINS")
    assert "${FRONTEND_PORT:-8080}" in default
    assert "http://localhost:" in default
    assert "http://127.0.0.1:" in default
    assert "5173" not in default


def test_env_example_does_not_pin_the_vite_origin_for_compose() -> None:
    # An uncommented value would override Compose's derived default for anyone who copies the file.
    assert _active_env_example("SOC_CORS_ALLOWED_ORIGINS") in (None, "")


def test_log_format_default_is_the_same_everywhere() -> None:
    code = Settings.model_fields["log_json"].default
    assert code is True
    assert _compose_default("SOC_LOG_JSON") == "true"
    assert _active_env_example("SOC_LOG_JSON") == "true"


def test_automatic_detection_and_correlation_differ_between_code_and_compose_on_purpose() -> None:
    """docs/configuration.md: code defaults are off; the Compose demonstration turns them on."""
    assert Settings.model_fields["incident_correlation_enabled"].default is False
    assert Settings.model_fields["detection_interval_seconds"].default == 0
    assert _compose_default("SOC_INCIDENT_CORRELATION_ENABLED") == "true"
    assert _compose_default("SOC_DETECTION_INTERVAL_SECONDS") == "60"
    assert _active_env_example("SOC_INCIDENT_CORRELATION_ENABLED") == "true"
    assert _active_env_example("SOC_DETECTION_INTERVAL_SECONDS") == "60"
