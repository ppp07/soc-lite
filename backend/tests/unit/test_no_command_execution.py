"""ADR-0003 / security.md: ingestion and storage code must not be able to run commands or
reach out to the network. Static check over the packages that handle untrusted event data."""

import ast
from pathlib import Path

import pytest

APP = Path(__file__).resolve().parents[2] / "app"
PACKAGES = [
    "modules/ingestion",
    "modules/events",
    "modules/api_keys",
    "modules/detection",
    "modules/geoip",
    "modules/incidents",
    "modules/response",
    "modules/ml",
]
FORBIDDEN_MODULES = {
    "subprocess", "socket", "requests", "httpx", "httpx2", "urllib", "http.client",
    "aiohttp", "ftplib", "smtplib", "telnetlib", "pty", "ctypes", "multiprocessing",
}  # fmt: skip
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__", "system", "popen", "spawn"}


@pytest.mark.parametrize("package", PACKAGES)
def test_package_has_no_process_or_network_primitives(package: str) -> None:
    offenders: list[str] = []
    files = list((APP / package).rglob("*.py"))
    assert files
    for path in files:
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            offenders += [
                f"{path.name}: import {n}" for n in names if n.split(".")[0] in FORBIDDEN_MODULES
            ]
            if isinstance(node, ast.Call):
                func = node.func
                called = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
                if called in FORBIDDEN_CALLS:
                    offenders.append(f"{path.name}: call {called}()")
    assert offenders == []
