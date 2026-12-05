"""A disposable log directory plus a tailer/state pair that can be 'restarted' like a process."""

import os
import shutil
from pathlib import Path, PurePosixPath
from typing import Any

from soc_collector.state import CheckpointStore
from soc_collector.tailer import LogTailer, Notice, NoticeKind, Position, TailedLine


class Rig:
    def __init__(self, root: Path, *, from_start: bool = False, **tailer_options: Any) -> None:
        self.logs = root / "logs"
        self.logs.mkdir()
        self.state_dir = root / "state"
        self.log = self.logs / "auth.log"
        self.key = PurePosixPath(self.log)  # how the collector names the source
        self.from_start = from_start
        self.options = tailer_options
        self.notices: list[Notice] = []
        self.unacknowledged: Position | None = None
        self.store: CheckpointStore
        self.tailer: LogTailer
        self.open()

    def open(self) -> None:
        self.store = CheckpointStore.open(self.state_dir, [self.key])
        self.tailer = LogTailer(self.key, self.store, from_start=self.from_start, **self.options)

    def restart(self) -> None:
        """What a crash and relaunch looks like: nothing in memory survives, no clean shutdown."""
        self.tailer.close()
        self.store.close()
        self.unacknowledged = None  # whatever was not acknowledged is forgotten with the process
        self.open()

    # --- writing ---------------------------------------------------------------------------
    def append(self, text: str | bytes) -> None:
        data = text.encode() if isinstance(text, str) else text
        with self.log.open("ab") as handle:
            handle.write(data)

    def write_lines(self, *lines: str) -> None:
        self.append("".join(line + "\n" for line in lines))

    def rotate_rename(self, name: str = "auth.log.1", *, create: bool = True) -> None:
        """logrotate's default: rename the log, then create a fresh one."""
        os.replace(self.log, self.logs / name)
        if create:
            self.log.write_bytes(b"")

    def rotate_copytruncate(self, name: str = "auth.log.1") -> None:
        shutil.copyfile(self.log, self.logs / name)
        with self.log.open("r+b") as handle:
            handle.truncate(0)

    # --- reading ---------------------------------------------------------------------------
    def poll(self, *, commit: bool = True) -> list[TailedLine]:
        result = self.tailer.poll()
        self.notices += result.notices
        if result.lines:
            self.unacknowledged = result.lines[-1].end
        if commit and self.unacknowledged is not None:
            # acknowledges everything handed out so far, as a sender would once a batch landed
            self.tailer.commit(self.unacknowledged)
            self.unacknowledged = None
        return result.lines

    def drain(
        self, *, commit: bool = True, quiet_polls: int = 3, max_polls: int = 400
    ) -> list[TailedLine]:
        out: list[TailedLine] = []
        quiet = 0
        for _ in range(max_polls):
            lines = self.poll(commit=commit)
            out += lines
            quiet = 0 if lines else quiet + 1
            if quiet >= quiet_polls:
                break
        return out

    def kinds(self) -> list[NoticeKind]:
        return [n.kind for n in self.notices]


def texts(lines: list[TailedLine]) -> list[str]:
    return [line.text for line in lines]
