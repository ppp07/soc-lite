"""API key handling: redacted wrapper and fail-closed key-file loading."""

import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path

from soc_collector.errors import ConfigError

ENV_API_KEY = "SOC_COLLECTOR_API_KEY"
ENV_API_KEY_FILE = "SOC_COLLECTOR_API_KEY_FILE"
MAX_KEY_FILE_BYTES = 1024
_KEY_SHAPE = re.compile(r"[A-Za-z0-9_-]{16,128}")


@dataclass(frozen=True, slots=True)
class Secret:
    """Holds a credential. ``repr``/``str`` are redacted so it cannot leak through logging."""

    _value: str = field(repr=False)

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "Secret(***)"

    __str__ = __repr__


def validate_key(value: str, origin: str) -> Secret:
    """Check the key's shape without ever echoing it."""
    if not _KEY_SHAPE.fullmatch(value):
        msg = f"The API key from {origin} is malformed (expected 16-128 characters of A-Za-z0-9_-)."
        raise ConfigError(msg)
    return Secret(value)


def read_key_file(path: Path) -> Secret:
    """Read a key file, refusing anything but a private regular file owned by this user."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        reason = "is a symbolic link" if path.is_symlink() else exc.strerror or "cannot be opened"
        msg = f"The API key file {path} {reason}."
        raise ConfigError(msg) from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            msg = f"The API key file {path} is not a regular file."
            raise ConfigError(msg)
        if info.st_uid != os.geteuid():
            msg = f"The API key file {path} is not owned by the user running the collector."
            raise ConfigError(msg)
        if info.st_mode & 0o077:
            mode = stat.S_IMODE(info.st_mode)
            msg = (
                f"The API key file {path} has unsafe permissions {mode:04o}: "
                "it must not be accessible by group or others (use chmod 600)."
            )
            raise ConfigError(msg)
        if info.st_size > MAX_KEY_FILE_BYTES:
            msg = f"The API key file {path} is unexpectedly large."
            raise ConfigError(msg)
        data = os.read(fd, MAX_KEY_FILE_BYTES + 1)
    finally:
        os.close(fd)
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        msg = f"The API key file {path} contains non-ASCII data."
        raise ConfigError(msg) from None
    return validate_key(text.removesuffix("\n").removesuffix("\r"), f"file {path}")
