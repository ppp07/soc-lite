from pathlib import Path

import pytest

# Obviously fake, correctly shaped key. Never a real credential.
FAKE_KEY = "soclite_deadbeef_" + "x" * 43


@pytest.fixture
def key_file(tmp_path: Path) -> Path:
    path = tmp_path / "api.key"
    path.write_text(FAKE_KEY + "\n")
    path.chmod(0o600)
    return path


def base_config(**overrides: object) -> dict[str, object]:
    data: dict[str, object] = {
        "server": {"url": "https://soc.example.org"},
        "collector": {"state_dir": "/var/lib/soc-collector"},
        "sources": [{"path": "/var/log/auth.log", "timestamp_timezone": "Europe/Berlin"}],
    }
    data.update(overrides)
    return data
