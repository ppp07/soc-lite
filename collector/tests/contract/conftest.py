"""Contract tests: collector output against the REAL backend code.

They need the backend importable, which the collector's own (standard-library-only)
environment deliberately is not, so they skip there. Run them with the backend's environment:

    cd collector
    PYTHONPATH=src:../backend uv run --project ../backend pytest tests/contract

Set ``TEST_MONGODB_URI`` (a throwaway MongoDB, e.g. ``scripts/test-mongo.sh up``) to also run the
deduplication tests against a real unique index; those skip without it.

CI sets ``SOC_CONTRACT_REQUIRED=1``: then a missing backend or a missing ``TEST_MONGODB_URI`` is a
FAILURE, never a skip, so the job cannot go green without actually running the contract.
"""

import importlib
import os
from types import SimpleNamespace
from typing import Any

import pytest

REQUIRED = os.environ.get("SOC_CONTRACT_REQUIRED") == "1"


@pytest.fixture(scope="session")
def backend() -> Any:
    if REQUIRED:
        importlib.import_module("app")  # ImportError fails the run instead of skipping it
    else:
        pytest.importorskip(
            "app", reason="backend environment not active (see tests/contract/conftest.py)"
        )

    def load(name: str) -> Any:
        return importlib.import_module(name)

    return SimpleNamespace(
        bson=load("bson"),
        pymongo=load("pymongo"),
        schemas=load("app.modules.events.schemas"),
        ingest_schemas=load("app.modules.ingestion.schemas"),
        ingest_service=load("app.modules.ingestion.service"),
        principal=load("app.modules.ingestion.principal"),
        api_keys=load("app.modules.api_keys.schemas"),
        sources=load("app.modules.sources.schemas"),
        config=load("app.core.config"),
        ratelimit=load("app.common.ratelimit"),
        errors=load("app.core.errors"),
        repository=load("app.modules.events.repository"),
        indexes=load("app.db.indexes"),
        normalization=load("app.modules.detection.normalization"),
        rules=load("app.modules.detection.rules"),
    )


@pytest.fixture(scope="session")
def mongo_uri() -> str:
    uri = os.environ.get("TEST_MONGODB_URI")
    if not uri:
        if REQUIRED:
            pytest.fail("SOC_CONTRACT_REQUIRED is set but TEST_MONGODB_URI is not")
        pytest.skip("TEST_MONGODB_URI is not set")
    return uri
