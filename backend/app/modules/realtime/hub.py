"""In-process invalidation hub (ADR-0002: single process, no external broker).

The stream carries *hints only* ("alerts changed"), never data: clients refetch through the
normal authenticated REST endpoints. That keeps RBAC in one place and makes the hub trivially
safe: a subscriber's memory is one small set of topic names, so a slow client cannot make the
server buffer an unbounded backlog (bursts coalesce into a single pending notification).
"""

import asyncio
from collections import Counter
from enum import StrEnum


class Topic(StrEnum):
    EVENTS = "events"
    ALERTS = "alerts"
    INCIDENTS = "incidents"
    DASHBOARD = "dashboard"


class CapacityError(Exception):
    """Too many subscribers (globally or for one user)."""


class Subscription:
    def __init__(self, hub: "RealtimeHub", user_id: str) -> None:
        self._hub = hub
        self.user_id = user_id
        self._pending: set[Topic] = set()
        self._signal = asyncio.Event()
        self._closed = False
        self.terminated = False

    def push(self, topics: frozenset[Topic]) -> None:
        if self._closed:
            return
        self._pending |= topics
        self._signal.set()

    async def next_batch(self, timeout: float) -> frozenset[Topic] | None:
        """Wait up to ``timeout`` seconds; the coalesced topics, or None on timeout."""
        try:
            await asyncio.wait_for(self._signal.wait(), timeout)
        except TimeoutError:
            return None
        batch = frozenset(self._pending)
        self._pending.clear()
        self._signal.clear()
        return batch

    def terminate(self) -> None:
        """Ask the stream to end (and the client to re-authenticate) as soon as it wakes."""
        self.terminated = True
        self._signal.set()

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._hub._remove(self)


class RealtimeHub:
    def __init__(self, max_subscribers: int = 200, max_per_user: int = 5) -> None:
        self._max = max_subscribers
        self._max_per_user = max_per_user
        self._subs: set[Subscription] = set()
        self._per_user: Counter[str] = Counter()

    @property
    def subscriber_count(self) -> int:
        return len(self._subs)

    def subscribe(self, user_id: str) -> Subscription:
        if len(self._subs) >= self._max or self._per_user[user_id] >= self._max_per_user:
            raise CapacityError
        sub = Subscription(self, user_id)
        self._subs.add(sub)
        self._per_user[user_id] += 1
        return sub

    def publish(self, *topics: Topic) -> None:
        """Synchronous and non-blocking: safe to call from any request path."""
        wanted = frozenset(topics)
        for sub in tuple(self._subs):
            sub.push(wanted)

    def disconnect_user(self, user_id: str) -> int:
        """End every open stream of a user (e.g. on logout). Returns how many were asked to end."""
        targets = [s for s in self._subs if s.user_id == user_id]
        for sub in targets:
            sub.terminate()
        return len(targets)

    def _remove(self, sub: Subscription) -> None:
        if sub in self._subs:
            self._subs.discard(sub)
            self._per_user[sub.user_id] -= 1
            if self._per_user[sub.user_id] <= 0:
                del self._per_user[sub.user_id]
