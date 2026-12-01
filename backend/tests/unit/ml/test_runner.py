import asyncio
from typing import Any

import pytest

from app.modules.ml.runner import run_periodically
from app.modules.ml.service_status import MlRuntimeState


class FlakyScorer:
    def __init__(self) -> None:
        self.calls = 0

    async def run(self) -> Any:
        self.calls += 1
        if self.calls == 1:
            raise RuntimeError("first run explodes")
        return None


@pytest.mark.anyio
async def test_the_periodic_loop_survives_a_failing_run_and_keeps_going() -> None:
    scorer = FlakyScorer()
    state = MlRuntimeState()
    task = asyncio.create_task(run_periodically(scorer, 1, state))  # type: ignore[arg-type]
    deadline = asyncio.get_running_loop().time() + 5
    while scorer.calls < 2 and asyncio.get_running_loop().time() < deadline:
        await asyncio.sleep(0.1)
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    assert scorer.calls >= 2
    assert not state.lock.locked()
