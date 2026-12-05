"""Safe opening of log files. Only the final path component is checked: parent directories are
administrator-configured (``/var/log`` may itself be a symlink on some systems)."""

import errno
import os
import stat
from enum import StrEnum


class SourceProblem(StrEnum):
    MISSING = "missing"
    DENIED = "denied"
    SYMLINK = "symlink"
    NOT_REGULAR = "not_regular"
    IO = "io"


class SourceError(Exception):
    """A log file cannot be used. Carries a problem code only: never a path's content."""

    def __init__(self, problem: SourceProblem) -> None:
        super().__init__(problem.value)
        self.problem = problem


def open_regular(path: str) -> tuple[int, os.stat_result]:
    """Open a log read-only, refusing symlinks and anything that is not a regular file.

    ``O_NOFOLLOW`` stops a symlink planted at the log path from redirecting the read;
    ``O_NONBLOCK`` stops a FIFO from hanging the collector (it is then rejected by the type
    check). The returned stat describes the very file that was opened.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        raise SourceError(SourceProblem.MISSING) from None
    except PermissionError:
        raise SourceError(SourceProblem.DENIED) from None
    except OSError as exc:
        problem = SourceProblem.SYMLINK if exc.errno == errno.ELOOP else SourceProblem.IO
        raise SourceError(problem) from None
    try:
        info = os.fstat(fd)
    except OSError:
        os.close(fd)
        raise SourceError(SourceProblem.IO) from None
    if not stat.S_ISREG(info.st_mode):
        os.close(fd)
        raise SourceError(SourceProblem.NOT_REGULAR)
    return fd, info
