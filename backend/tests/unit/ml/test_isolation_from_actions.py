"""ADR-0006: an ML score may only ever become an advisory alert document.

Static guard: the ML package may not import anything that could block, disable or alter users,
API keys, sources, sessions, ingestion or incidents. (Reading the actor/role for RBAC and the
audit service for the record of who did what is allowed.)
"""

import ast
from pathlib import Path

import pytest

ML = Path(__file__).resolve().parents[3] / "app" / "modules" / "ml"
FORBIDDEN_PREFIXES = (
    "app.modules.users.repository",
    "app.modules.users.service",
    "app.modules.auth.service",
    "app.modules.auth.refresh",
    "app.modules.api_keys",
    "app.modules.sources",
    "app.modules.ingestion",
    "app.modules.incidents",
)


def imports(path: Path) -> list[str]:
    found: list[str] = []
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Import):
            found += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.append(node.module)
    return found


@pytest.mark.parametrize("path", sorted(ML.glob("*.py")), ids=lambda p: p.name)
def test_ml_code_cannot_reach_account_or_ingestion_controls(path: Path) -> None:
    offenders = [m for m in imports(path) if m.startswith(FORBIDDEN_PREFIXES)]
    assert offenders == []


def test_the_rule_engine_never_imports_the_ml_package() -> None:
    detection = ML.parent / "detection"
    offenders = [
        f"{p.name}: {m}"
        for p in detection.rglob("*.py")
        for m in imports(p)
        if m.startswith("app.modules.ml")
    ]
    assert offenders == []
