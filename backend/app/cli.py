"""Operator commands. Run inside the backend environment/container:

    python -m app.cli create-admin --username alice --email alice@example.com
    python -m app.cli reset-admin-password --username alice
    python -m app.cli detect
    python -m app.cli correlate
    python -m app.cli ml-train --data synthetic|stored [--days N]
    python -m app.cli ml-score

The password is read from an interactive prompt (never from argv or the environment, so it
cannot leak via process listings or shell history). The command refuses to run if an active
administrator already exists, unless ``--force`` is given, so it cannot be used as a backdoor
to mint extra admins without shell access to the deployment.

``reset-admin-password`` only changes the password of an existing, active administrator
(recovery); it never creates users and is audited without recording any secret.
"""

import argparse
import asyncio
import getpass
import sys

from pydantic import ValidationError
from pymongo.errors import PyMongoError

from app.core.config import get_settings
from app.core.errors import AppError
from app.db.client import create_client
from app.db.indexes import ensure_indexes
from app.modules.activity.repository import ActivityRepository
from app.modules.activity.service import ActivityService
from app.modules.audit.repository import AuditRepository
from app.modules.audit.schemas import AuditAction, AuditOutcome
from app.modules.audit.service import AuditService
from app.modules.auth.refresh_repository import RefreshTokensRepository
from app.modules.detection.repository import AlertsRepository
from app.modules.detection.runner import build_detection_service
from app.modules.events.repository import EventsRepository
from app.modules.incidents.auto_grouping import build_correlation_service
from app.modules.ml import model as ml_model
from app.modules.ml.artifacts import ModelLoadError, ModelStore
from app.modules.ml.deps import build_scoring_service
from app.modules.ml.repository import MlRepository
from app.modules.ml.training import train_from_stored, train_synthetic
from app.modules.users.repository import UsersRepository
from app.modules.users.schemas import Role, UserCreate
from app.modules.users.service import UsersService


async def create_admin(username: str, email: str, password: str, *, force: bool) -> str:
    settings = get_settings()
    if settings.mongodb_uri is None:
        msg = "SOC_MONGODB_URI is not configured"
        raise RuntimeError(msg)
    client = create_client(settings)
    try:
        database = client[settings.mongodb_db]
        await ensure_indexes(database, settings)
        repository = UsersRepository(database)
        if not force and await repository.count_active_admins() > 0:
            msg = "an active administrator already exists (use --force to add another)"
            raise RuntimeError(msg)
        service = UsersService(repository, AuditService(AuditRepository(database)))
        data = UserCreate.model_validate(
            {"username": username, "email": email, "password": password, "role": Role.ADMIN}
        )
        user = await service.create_user(data, actor=None, ip=None, request_id=None)
        return user.username
    finally:
        await client.close()


async def reset_admin_password(username: str, password: str) -> str:
    settings = get_settings()
    if settings.mongodb_uri is None:
        msg = "SOC_MONGODB_URI is not configured"
        raise RuntimeError(msg)
    client = create_client(settings)
    try:
        database = client[settings.mongodb_db]
        service = UsersService(
            UsersRepository(database),
            AuditService(AuditRepository(database)),
            sessions=RefreshTokensRepository(database),
        )
        user = await service.recover_admin_password(username, password)
        return user.username
    finally:
        await client.close()


# ``ml-score`` statuses that are not failures: a model that is absent or scoring switched off is
# a state, not an error. Everything else (error, model_error, timeout) exits non-zero.
ML_CLEAN_STATUSES = frozenset({"ok", "no_model", "disabled"})


async def detect() -> tuple[str, int]:
    """Run every enabled detection rule once. Records alerts only; takes no action.

    Returns the summary as JSON and the number of rule and detection errors in it.
    """
    settings = get_settings()
    if settings.mongodb_uri is None:
        msg = "SOC_MONGODB_URI is not configured"
        raise RuntimeError(msg)
    client = create_client(settings)
    try:
        database = client[settings.mongodb_db]
        await ensure_indexes(database, settings)
        summary = await build_detection_service(settings, database).run()
        return summary.model_dump_json(), summary.rule_errors + summary.detection_errors
    finally:
        await client.close()


async def correlate() -> tuple[str, int]:
    """Group related alerts into incidents once. Writes incident records only."""
    settings = get_settings()
    if settings.mongodb_uri is None:
        msg = "SOC_MONGODB_URI is not configured"
        raise RuntimeError(msg)
    client = create_client(settings)
    try:
        database = client[settings.mongodb_db]
        await ensure_indexes(database, settings)
        service = build_correlation_service(
            settings,
            database,
            ActivityService(ActivityRepository(database)),
            AuditService(AuditRepository(database)),
        )
        summary = await service.run()
        return summary.model_dump_json(), summary.errors
    finally:
        await client.close()


async def ml_train(data: str, days: int) -> str:
    """Train, register and activate a model. The only way a model artifact is ever created."""
    settings = get_settings()
    if settings.mongodb_uri is None:
        msg = "SOC_MONGODB_URI is not configured"
        raise RuntimeError(msg)
    client = create_client(settings)
    try:
        database = client[settings.mongodb_db]
        await ensure_indexes(database, settings)
        repo, store = MlRepository(database), ModelStore(settings.ml_model_dir)
        if data == "synthetic":
            manifest = await train_synthetic(settings, repo, store)
        else:
            manifest = await train_from_stored(
                settings, EventsRepository(database), AlertsRepository(database), repo, store,
                days=days,
            )  # fmt: skip
        kind = manifest.training["data_kind"]
        await AuditService(AuditRepository(database)).record(
            AuditAction.ML_MODEL_REGISTER,
            AuditOutcome.SUCCESS,
            target_type="ml_model",
            target_id=manifest.version,
            details={"data_kind": str(kind), "source": "cli"},  # operator action, no secrets
        )
        return (
            f"registered and activated model {manifest.version} (training data: {kind}; "
            f"sha256 {manifest.sha256[:12]}...)"
        )
    finally:
        await client.close()


async def ml_score() -> tuple[str, bool]:
    """Run one ML scoring pass. Records advisory alerts only; takes no action.

    Returns the summary as JSON and whether the pass was clean (``ok``, ``no_model`` or
    ``disabled`` with no persistence errors).
    """
    settings = get_settings()
    if settings.mongodb_uri is None:
        msg = "SOC_MONGODB_URI is not configured"
        raise RuntimeError(msg)
    client = create_client(settings)
    try:
        database = client[settings.mongodb_db]
        await ensure_indexes(database, settings)
        summary = await build_scoring_service(settings, database).run()
        clean = summary.status in ML_CLEAN_STATUSES and summary.persist_errors == 0
        return summary.model_dump_json(), clean
    finally:
        await client.close()


def _database_error() -> int:
    # Driver messages can contain topology/host details; keep the CLI output generic.
    print(
        "error: could not reach or authenticate to MongoDB (check SOC_MONGODB_*)", file=sys.stderr
    )
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    admin = sub.add_parser("create-admin", help="create the first administrator")
    admin.add_argument("--username", required=True)
    admin.add_argument("--email", required=True)
    admin.add_argument("--force", action="store_true", help="allow when an admin already exists")
    reset = sub.add_parser(
        "reset-admin-password", help="reset the password of an existing active administrator"
    )
    reset.add_argument("--username", required=True)
    sub.add_parser("detect", help="run all enabled detection rules once and record alerts")
    sub.add_parser("correlate", help="group related alerts into incidents once")
    train = sub.add_parser("ml-train", help="train, register and activate an anomaly model")
    train.add_argument("--data", choices=("synthetic", "stored"), required=True)
    train.add_argument("--days", type=int, default=14, help="history to use with --data stored")
    sub.add_parser("ml-score", help="run one ML scoring pass and record advisory alerts")
    args = parser.parse_args(argv)

    if args.command in ("ml-train", "ml-score"):
        try:
            if args.command == "ml-train":
                print(asyncio.run(ml_train(args.data, max(1, min(args.days, 90)))))
                return 0
            score_json, clean = asyncio.run(ml_score())
        except PyMongoError:
            return _database_error()
        except (ml_model.ModelError, ModelLoadError, AppError, RuntimeError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(score_json)  # the full summary, whatever the outcome
        if not clean:
            print("error: ML scoring did not complete cleanly (see the summary)", file=sys.stderr)
            return 1
        return 0

    if args.command == "correlate":
        try:
            summary_json, errors = asyncio.run(correlate())
        except PyMongoError:
            return _database_error()
        except (AppError, RuntimeError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(summary_json)
        if errors:
            print(f"error: correlation run had {errors} error(s)", file=sys.stderr)
            return 1
        return 0

    if args.command == "detect":
        try:
            summary_json, errors = asyncio.run(detect())
        except PyMongoError:
            return _database_error()
        except (AppError, RuntimeError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(summary_json)
        if errors:
            # Alerts that were created stay created; the exit code says the run was incomplete.
            print(f"error: detection run had {errors} rule/detection error(s)", file=sys.stderr)
            return 1
        return 0

    recovering = args.command == "reset-admin-password"
    password = getpass.getpass("New password: " if recovering else "Password: ")
    if password != getpass.getpass("Repeat password: "):
        print("error: passwords do not match", file=sys.stderr)
        return 2
    try:
        if recovering:
            username = asyncio.run(reset_admin_password(args.username, password))
        else:
            username = asyncio.run(
                create_admin(args.username, args.email, password, force=args.force)
            )
    except ValidationError as exc:
        # Only locations/messages: never echo the submitted password.
        for err in exc.errors():
            print(f"error: {'.'.join(map(str, err['loc']))}: {err['msg']}", file=sys.stderr)
        return 2
    except PyMongoError:
        return _database_error()
    except (AppError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if recovering:
        print(f"password reset for administrator '{username}'")
    else:
        print(f"created administrator '{username}'")
    return 0


if __name__ == "__main__":
    sys.exit(main())
