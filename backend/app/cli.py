"""Operator commands. Run inside the backend environment/container:

    python -m app.cli create-admin --username alice --email alice@example.com

The password is read from an interactive prompt (never from argv or the environment, so it
cannot leak via process listings or shell history). The command refuses to run if an active
administrator already exists, unless ``--force`` is given, so it cannot be used as a backdoor
to mint extra admins without shell access to the deployment.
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
from app.modules.audit.repository import AuditRepository
from app.modules.audit.service import AuditService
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    admin = sub.add_parser("create-admin", help="create the first administrator")
    admin.add_argument("--username", required=True)
    admin.add_argument("--email", required=True)
    admin.add_argument("--force", action="store_true", help="allow when an admin already exists")
    args = parser.parse_args(argv)

    password = getpass.getpass("Password: ")
    if password != getpass.getpass("Repeat password: "):
        print("error: passwords do not match", file=sys.stderr)
        return 2
    try:
        username = asyncio.run(create_admin(args.username, args.email, password, force=args.force))
    except ValidationError as exc:
        # Only locations/messages: never echo the submitted password.
        for err in exc.errors():
            print(f"error: {'.'.join(map(str, err['loc']))}: {err['msg']}", file=sys.stderr)
        return 2
    except PyMongoError:
        # Driver messages can contain topology/host details; keep the CLI output generic.
        print(
            "error: could not reach or authenticate to MongoDB (check SOC_MONGODB_*)",
            file=sys.stderr,
        )
        return 1
    except (AppError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"created administrator '{username}'")
    return 0


if __name__ == "__main__":
    sys.exit(main())
