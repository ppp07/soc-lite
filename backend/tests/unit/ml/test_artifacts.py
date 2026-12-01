"""Secure model loading: only hash-verified bytes from the fixed directory are ever unpickled."""

import hashlib
import io
import os
from datetime import UTC, datetime
from pathlib import Path

import joblib
import numpy as np
import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.modules.ml import model as ml_model
from app.modules.ml.artifacts import (
    ModelIntegrityError,
    ModelLoadError,
    ModelStore,
    library_versions,
)
from app.modules.ml.schemas import ModelManifest, ModelStatus
from app.modules.ml.training import build_manifest
from tests.unit.ml.test_model import baseline_matrix

NOW = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)


@pytest.fixture(scope="module")
def fitted() -> ml_model.FittedModel:
    return ml_model.train(baseline_matrix(), min_windows=300)


@pytest.fixture
def store(tmp_path: Path) -> ModelStore:
    return ModelStore(tmp_path / "models")


def manifest_for(fitted: ml_model.FittedModel, store: ModelStore) -> ModelManifest:
    saved = store.save(fitted, now=NOW)
    return build_manifest(
        fitted, saved.version, saved.artifact, saved.sha256, saved.size_bytes,
        settings=Settings(_env_file=None), window_seconds=900,
        training={"data_kind": "synthetic", "windows": 400}, metrics={}, now=NOW,
    )  # fmt: skip


def artifact_path(store: ModelStore, manifest: ModelManifest) -> Path:
    return store._dir / manifest.artifact


def test_round_trip_returns_an_equivalent_estimator(
    fitted: ml_model.FittedModel, store: ModelStore
) -> None:
    manifest = manifest_for(fitted, store)
    loaded = store.load(manifest)
    sample = baseline_matrix(5, seed=4)
    assert np.allclose(ml_model.score(loaded, sample), ml_model.score(fitted.estimator, sample))


def test_directory_and_file_are_owner_only(fitted: ml_model.FittedModel, store: ModelStore) -> None:
    manifest = manifest_for(fitted, store)
    assert (store._dir.stat().st_mode & 0o777) == 0o700
    assert (artifact_path(store, manifest).stat().st_mode & 0o777) == 0o600


def test_version_embeds_a_prefix_of_the_content_hash(
    fitted: ml_model.FittedModel, store: ModelStore
) -> None:
    manifest = manifest_for(fitted, store)
    assert manifest.version.endswith(manifest.sha256[:8])


def test_saving_never_overwrites_an_existing_artifact(
    fitted: ml_model.FittedModel, store: ModelStore
) -> None:
    store.save(fitted, now=NOW)
    with pytest.raises(FileExistsError):
        store.save(fitted, now=NOW)


def test_a_modified_artifact_is_refused_before_it_is_deserialized(
    fitted: ml_model.FittedModel, store: ModelStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = manifest_for(fitted, store)
    path = artifact_path(store, manifest)
    data = bytearray(path.read_bytes())
    data[len(data) // 2] ^= 0xFF
    path.write_bytes(bytes(data))
    called = False

    def spy(*_a: object, **_k: object) -> object:
        nonlocal called
        called = True
        return None

    monkeypatch.setattr(joblib, "load", spy)
    with pytest.raises(ModelLoadError, match="manifest hash"):
        store.load(manifest)
    assert called is False  # nothing was unpickled


def test_a_swapped_malicious_pickle_is_refused_even_if_it_is_well_formed(
    fitted: ml_model.FittedModel, store: ModelStore
) -> None:
    manifest = manifest_for(fitted, store)

    class Payload:
        def __reduce__(self) -> tuple[object, tuple[str]]:
            return (os.system, ("echo pwned > /dev/null",))

    buffer = io.BytesIO()
    joblib.dump(Payload(), buffer)
    path = artifact_path(store, manifest)
    path.write_bytes(buffer.getvalue())
    with pytest.raises(ModelLoadError):
        store.load(manifest)


def test_a_verified_artifact_that_is_not_an_isolation_forest_is_refused(
    fitted: ml_model.FittedModel, store: ModelStore
) -> None:
    manifest = manifest_for(fitted, store)
    buffer = io.BytesIO()
    joblib.dump({"not": "a model"}, buffer)
    data = buffer.getvalue()
    artifact_path(store, manifest).write_bytes(data)
    forged = manifest.model_copy(
        update={"sha256": hashlib.sha256(data).hexdigest(), "size_bytes": len(data)}
    )
    with pytest.raises(ModelLoadError, match="IsolationForest"):
        store.load(forged)


def test_a_symlinked_artifact_is_refused(
    fitted: ml_model.FittedModel, store: ModelStore, tmp_path: Path
) -> None:
    manifest = manifest_for(fitted, store)
    path = artifact_path(store, manifest)
    elsewhere = tmp_path / "elsewhere.joblib"
    elsewhere.write_bytes(path.read_bytes())
    path.unlink()
    path.symlink_to(elsewhere)
    with pytest.raises(ModelLoadError, match="regular file"):
        store.load(manifest)


def test_an_artifact_writable_by_others_is_refused(
    fitted: ml_model.FittedModel, store: ModelStore
) -> None:
    manifest = manifest_for(fitted, store)
    artifact_path(store, manifest).chmod(0o666)
    with pytest.raises(ModelLoadError, match="writable"):
        store.load(manifest)


def test_a_directory_open_to_group_or_others_is_refused(
    fitted: ml_model.FittedModel, store: ModelStore
) -> None:
    manifest = manifest_for(fitted, store)
    store._dir.chmod(0o755)
    with pytest.raises(ModelLoadError, match="chmod 700"):
        store.load(manifest)


@pytest.mark.parametrize(
    "name",
    [
        "../evil.joblib",
        "/etc/passwd",
        "if-x.joblib",
        "if-20261201t090000z-abcdef12.pkl",
        "a/b.joblib",
        "",
    ],
)
def test_a_manifest_cannot_point_outside_the_model_directory(
    name: str, fitted: ml_model.FittedModel, store: ModelStore
) -> None:
    manifest = manifest_for(fitted, store)
    with pytest.raises(ValidationError):
        ModelManifest.model_validate({**manifest.model_dump(), "artifact": name})


def test_a_missing_artifact_is_a_load_error_not_a_crash(
    fitted: ml_model.FittedModel, store: ModelStore
) -> None:
    manifest = manifest_for(fitted, store)
    artifact_path(store, manifest).unlink()
    with pytest.raises(ModelLoadError):
        store.load(manifest)


def test_size_must_match_the_manifest(fitted: ml_model.FittedModel, store: ModelStore) -> None:
    manifest = manifest_for(fitted, store)
    with pytest.raises(ModelLoadError, match="size"):
        store.load(manifest.model_copy(update={"size_bytes": manifest.size_bytes + 1}))


def test_a_model_from_other_library_versions_is_refused(
    fitted: ml_model.FittedModel, store: ModelStore
) -> None:
    manifest = manifest_for(fitted, store)
    other = {**library_versions(), "scikit-learn": "0.0.1"}
    with pytest.raises(ModelLoadError, match="library versions"):
        store.load(manifest.model_copy(update={"library_versions": other}))


def test_a_changed_feature_schema_is_refused(
    fitted: ml_model.FittedModel, store: ModelStore
) -> None:
    manifest = manifest_for(fitted, store)
    with pytest.raises(ModelLoadError, match="feature schema"):
        store.load(manifest.model_copy(update={"feature_schema_version": 99}))
    reordered = list(reversed(manifest.feature_names))
    with pytest.raises(ModelLoadError, match="feature schema"):
        store.load(manifest.model_copy(update={"feature_names": reordered}))


def test_only_an_active_manifest_may_be_loaded(
    fitted: ml_model.FittedModel, store: ModelStore
) -> None:
    manifest = manifest_for(fitted, store)
    with pytest.raises(ModelLoadError, match="active"):
        store.load(manifest.model_copy(update={"status": ModelStatus.RETIRED}))


def reason_of(store: ModelStore, manifest: ModelManifest) -> str:
    with pytest.raises(ModelIntegrityError) as info:
        store.load(manifest)
    return info.value.reason


def test_integrity_failures_carry_a_machine_readable_reason(
    fitted: ml_model.FittedModel, store: ModelStore, tmp_path: Path
) -> None:
    manifest = manifest_for(fitted, store)
    path = artifact_path(store, manifest)
    assert (
        reason_of(store, manifest.model_copy(update={"size_bytes": manifest.size_bytes + 1}))
        == "size_mismatch"
    )
    data = bytearray(path.read_bytes())
    data[50] ^= 0xFF
    path.write_bytes(bytes(data))
    assert reason_of(store, manifest) == "hash_mismatch"
    path.chmod(0o666)
    assert reason_of(store, manifest) == "artifact_permissions"
    path.chmod(0o600)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_bytes(b"x")
    path.unlink()
    path.symlink_to(elsewhere)
    assert reason_of(store, manifest) == "not_regular_file"
    store._dir.chmod(0o755)
    assert reason_of(store, manifest) == "directory_permissions"


def test_a_directory_or_artifact_owned_by_someone_else_is_refused(
    fitted: ml_model.FittedModel, store: ModelStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = manifest_for(fitted, store)
    real_euid = os.geteuid()
    monkeypatch.setattr(os, "geteuid", lambda: real_euid + 1)  # we are now "someone else"
    assert reason_of(store, manifest) == "directory_owner"
    # Directory check passes (owner matches) but the artifact's owner does not:
    calls = {"n": 0}

    def flip() -> int:
        calls["n"] += 1
        return real_euid if calls["n"] == 1 else real_euid + 1

    monkeypatch.setattr(os, "geteuid", flip)
    assert reason_of(store, manifest) == "artifact_owner"


def test_a_verified_wrong_object_is_an_integrity_failure(
    fitted: ml_model.FittedModel, store: ModelStore
) -> None:
    manifest = manifest_for(fitted, store)
    buffer = io.BytesIO()
    joblib.dump({"not": "a model"}, buffer)
    data = buffer.getvalue()
    artifact_path(store, manifest).write_bytes(data)
    forged = manifest.model_copy(
        update={"sha256": hashlib.sha256(data).hexdigest(), "size_bytes": len(data)}
    )
    assert reason_of(store, forged) == "unexpected_object_type"


def test_operational_failures_are_not_integrity_failures(
    fitted: ml_model.FittedModel, store: ModelStore
) -> None:
    manifest = manifest_for(fitted, store)
    other = {**library_versions(), "scikit-learn": "0.0.1"}
    for bad in (
        manifest.model_copy(update={"library_versions": other}),
        manifest.model_copy(update={"feature_schema_version": 99}),
        manifest.model_copy(update={"status": ModelStatus.RETIRED}),
    ):
        with pytest.raises(ModelLoadError) as info:
            store.load(bad)
        assert not isinstance(info.value, ModelIntegrityError)
    artifact_path(store, manifest).unlink()
    with pytest.raises(ModelLoadError) as info:
        store.load(manifest)
    assert not isinstance(info.value, ModelIntegrityError)
