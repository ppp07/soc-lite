"""The operator-visible status file: ``state_dir/delivery_status.json``.

A small JSON document rewritten atomically (same temp-file-and-rename routine as the checkpoint)
holding the pipeline state, the reason delivery halted (if it did), what the operator should do,
and the metrics snapshot. It contains codes and counts only: no event content, usernames,
addresses, paths, or credentials. A failure to write it never affects delivery.
"""

import json
import logging
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from soc_collector.state import _atomic_write

STATUS_NAME = "delivery_status.json"
STATUS_VERSION = 1
_logger = logging.getLogger("soc_collector.status")


class StatusWriter:
    def __init__(
        self,
        state_dir: Path,
        *,
        min_interval: float = 5.0,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._dir = state_dir
        self._min_interval = min_interval
        self._monotonic = monotonic
        self._last: float | None = None
        self._last_state: str | None = None

    def write(self, document: dict[str, Any], *, state: str, force: bool = False) -> bool:
        """Write the status. Rate-limited unless the state changed or ``force``. True if written."""
        now = self._monotonic()
        changed = state != self._last_state
        if not (force or changed or self._last is None or now - self._last >= self._min_interval):
            return False
        payload = {
            "version": STATUS_VERSION,
            "updated_at": datetime.now(UTC).isoformat(timespec="seconds"),
            **document,
        }
        data = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
        try:
            _atomic_write(self._dir, STATUS_NAME, data)
        except OSError:
            _logger.warning("status file could not be written")
            return False
        self._last, self._last_state = now, state
        return True
