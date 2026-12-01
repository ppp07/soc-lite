"""Model artifact storage and verified loading.

Threat model: a scikit-learn artifact is a pickle, and unpickling untrusted bytes runs code. So:

  * there is no upload path; artifacts are written only by ``ModelStore.save`` during training
    (operator CLI), into one fixed directory;
  * the file name comes from the trusted manifest and must match a strict pattern: no separators,
    no traversal, no symlinks, regular files only, owner-only permissions, size-capped;
  * the SHA-256 of the exact bytes is compared with the manifest hash (constant time) BEFORE
    anything is deserialized, and the verified bytes themselves are what get loaded (no
    check-then-open race);
  * the manifest is stored in MongoDB, a separate trust domain from the model directory;
  * the artifact holds only the estimator: threshold, baseline and feature order come from the
    manifest and are cross-checked against the estimator after loading;
  * artifacts built with other library versions are refused (pickles are not portable).

Residual risk: someone who can write BOTH the model directory and the ``ml_models`` collection
can get code execution. Both are already full compromise of the deployment's data tier.
"""

import hashlib
import hmac
import io
import os
import re
import stat
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import joblib
import numpy as np
import sklearn
import structlog
from sklearn.ensemble import IsolationForest

from app.modules.ml.features import FEATURE_NAMES, FEATURE_SCHEMA_VERSION
from app.modules.ml.model import FittedModel
from app.modules.ml.schemas import ARTIFACT_PATTERN, ModelManifest, ModelStatus

MAX_ARTIFACT_BYTES = 64 * 1024 * 1024
_logger = structlog.get_logger(__name__)


def _owned_by_us(info: os.stat_result) -> bool:
    """True when the file/directory belongs to the account running this process.

    A model directory or artifact owned by someone else is not ours to trust, whatever its mode
    bits say. (Skipped on platforms without POSIX ownership.)
    """
    geteuid = getattr(os, "geteuid", None)
    return geteuid is None or info.st_uid == geteuid()


class ModelLoadError(Exception):
    """The artifact could not be trusted or loaded. The message is safe to show to operators."""


class ModelIntegrityError(ModelLoadError):
    """The artifact or its manifest failed an integrity or tamper check (a security signal).

    Distinct from operational failures (a missing file, library or schema drift), which are
    ordinary ``ModelLoadError``. ``reason`` is a short code that is safe to audit: it never
    contains paths, hashes or file content.
    """

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


def library_versions() -> dict[str, str]:
    return {"scikit-learn": sklearn.__version__, "numpy": np.__version__}


@dataclass(frozen=True, slots=True)
class SavedArtifact:
    version: str
    artifact: str
    sha256: str
    size_bytes: int


class ModelStore:
    def __init__(self, directory: str | Path) -> None:
        self._dir = Path(directory)

    def _ensure_dir(self) -> Path:
        self._dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        resolved = self._dir.resolve(strict=True)
        info = resolved.stat()
        if not _owned_by_us(info):
            msg = "the model directory is not owned by the account running SOC-Lite"
            raise ModelIntegrityError("directory_owner", msg)
        mode = stat.S_IMODE(info.st_mode)
        if mode & 0o077:
            # Refuse rather than silently chmod: an operator should know it was too open.
            msg = "the model directory must not be accessible to group or others (use chmod 700)"
            raise ModelIntegrityError("directory_permissions", msg)
        return resolved

    def save(self, fitted: FittedModel, *, now: datetime | None = None) -> SavedArtifact:
        """Serialize the estimator, write it exclusively with mode 0600, return its hash."""
        directory = self._ensure_dir()
        buffer = io.BytesIO()
        joblib.dump(fitted.estimator, buffer)
        data = buffer.getvalue()
        if len(data) > MAX_ARTIFACT_BYTES:
            msg = "the model artifact is larger than the allowed maximum"
            raise ModelLoadError(msg)
        digest = hashlib.sha256(data).hexdigest()
        stamp = (now or datetime.now(UTC)).strftime("%Y%m%dt%H%M%Sz")
        version = f"if-{stamp}-{digest[:8]}"
        name = f"{version}.joblib"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(directory / name, flags, 0o600)  # O_EXCL: never overwrites an artifact
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        return SavedArtifact(version, name, digest, len(data))

    def load(self, manifest: ModelManifest) -> IsolationForest:
        """Verify, then deserialize. Every failure is a ``ModelLoadError``."""
        try:
            return self._load(manifest)
        except ModelLoadError:
            raise
        except Exception as exc:  # corrupt pickle, missing file, OS errors: all untrusted
            _logger.error("ml.model_load_failed", version=manifest.version, exc_info=True)
            msg = "the model artifact could not be loaded"
            raise ModelLoadError(msg) from exc

    def _load(self, manifest: ModelManifest) -> IsolationForest:
        if manifest.status is not ModelStatus.ACTIVE:
            msg = "only the active model may be loaded"
            raise ModelLoadError(msg)
        if (
            manifest.feature_schema_version != FEATURE_SCHEMA_VERSION
            or tuple(manifest.feature_names) != FEATURE_NAMES
        ):
            msg = "the model was trained with a different feature schema: retrain it"
            raise ModelLoadError(msg)
        if manifest.library_versions != library_versions():
            msg = "the model was trained with different library versions: retrain it"
            raise ModelLoadError(msg)
        if not re.fullmatch(ARTIFACT_PATTERN, manifest.artifact):
            msg = "the manifest names an invalid artifact file"
            raise ModelIntegrityError("invalid_artifact_name", msg)
        directory = self._ensure_dir()
        path = directory / manifest.artifact
        info = path.lstat()  # lstat: a symlink is reported as a symlink, not followed
        if not stat.S_ISREG(info.st_mode):
            msg = "the model artifact is not a regular file"
            raise ModelIntegrityError("not_regular_file", msg)
        if not _owned_by_us(info):
            msg = "the model artifact is not owned by the account running SOC-Lite"
            raise ModelIntegrityError("artifact_owner", msg)
        if info.st_mode & 0o022:
            msg = "the model artifact is writable by group or others"
            raise ModelIntegrityError("artifact_permissions", msg)
        if info.st_size > MAX_ARTIFACT_BYTES or info.st_size != manifest.size_bytes:
            msg = "the model artifact size does not match the manifest"
            raise ModelIntegrityError("size_mismatch", msg)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(path, flags), "rb") as handle:
            data = handle.read(MAX_ARTIFACT_BYTES + 1)
        actual = hashlib.sha256(data).hexdigest()
        if not hmac.compare_digest(actual, manifest.sha256):
            _logger.error("ml.artifact_hash_mismatch", version=manifest.version)
            msg = "the model artifact does not match its manifest hash"
            raise ModelIntegrityError("hash_mismatch", msg)
        estimator = joblib.load(io.BytesIO(data))  # only reached for hash-verified bytes
        if not isinstance(estimator, IsolationForest):
            msg = "the model artifact does not contain an IsolationForest"
            raise ModelIntegrityError("unexpected_object_type", msg)
        if getattr(estimator, "n_features_in_", None) != len(manifest.feature_names):
            msg = "the model artifact does not match the manifest's feature count"
            raise ModelIntegrityError("feature_count_mismatch", msg)
        return estimator
