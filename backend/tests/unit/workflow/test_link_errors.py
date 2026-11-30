"""IncidentLinks error handling: only real duplicate-key errors mean "already linked"."""

from typing import Any

import pytest
from bson import ObjectId
from pymongo.errors import BulkWriteError, DuplicateKeyError, OperationFailure

from app.core.errors import ConflictError
from app.modules.incidents.links import IncidentLinks

pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


class FakeCollection:
    def __init__(self, *, error: Exception | None = None, total: int = 0) -> None:
        self.error = error
        self.total = total
        self.deleted: list[dict[str, Any]] = []
        self.inserted: list[dict[str, Any]] = []

    async def insert_many(self, docs: list[dict[str, Any]], ordered: bool) -> None:
        self.inserted.extend(docs)
        if self.error is not None:
            raise self.error

    async def delete_many(self, query: dict[str, Any]) -> None:
        self.deleted.append(query)

    async def count_documents(self, query: dict[str, Any]) -> int:
        return self.total


class FakeDatabase:
    def __init__(self, collection: FakeCollection) -> None:
        self.collection = collection

    def __getitem__(self, _name: str) -> FakeCollection:
        return self.collection


def links(collection: FakeCollection) -> IncidentLinks:
    return IncidentLinks(FakeDatabase(collection))  # type: ignore[arg-type]


def bulk_error(*codes: int) -> BulkWriteError:
    write_errors = [{"index": i, "code": c, "errmsg": "x"} for i, c in enumerate(codes)]
    return BulkWriteError({"writeErrors": write_errors, "nInserted": 0})


async def link(collection: FakeCollection, max_total: int = 500) -> None:
    await links(collection).link_many(
        ObjectId(), "INC-0001", [ObjectId(), ObjectId()], linked_by="u", max_total=max_total
    )


async def test_duplicate_key_bulk_error_is_a_conflict_and_rolls_back() -> None:
    collection = FakeCollection(error=bulk_error(11000))
    with pytest.raises(ConflictError, match="already linked"):
        await link(collection)
    assert len(collection.deleted) == 1  # links inserted by this call were removed


async def test_plain_duplicate_key_error_is_a_conflict() -> None:
    collection = FakeCollection(error=DuplicateKeyError("dup", 11000))
    with pytest.raises(ConflictError, match="already linked"):
        await link(collection)
    assert len(collection.deleted) == 1


@pytest.mark.parametrize("codes", [(121,), (11000, 121), (50,)])
async def test_unrelated_bulk_errors_are_rolled_back_and_re_raised(codes: tuple[int, ...]) -> None:
    error = bulk_error(*codes)
    collection = FakeCollection(error=error)
    with pytest.raises(BulkWriteError) as raised:
        await link(collection)
    assert raised.value is error  # not disguised as a conflict
    assert len(collection.deleted) == 1  # but nothing is left half-written


async def test_other_database_errors_propagate_untouched() -> None:
    collection = FakeCollection(error=OperationFailure("not authorized"))
    with pytest.raises(OperationFailure):
        await link(collection)


async def test_bulk_error_without_details_is_not_a_conflict() -> None:
    collection = FakeCollection(error=BulkWriteError({}))
    with pytest.raises(BulkWriteError):
        await link(collection)


async def test_cap_is_enforced_after_the_insert_and_rolls_back() -> None:
    collection = FakeCollection(total=4)
    with pytest.raises(ConflictError, match="at most 3"):
        await link(collection, max_total=3)
    assert collection.deleted


async def test_exactly_at_the_cap_is_allowed() -> None:
    collection = FakeCollection(total=3)
    await link(collection, max_total=3)
    assert not collection.deleted


async def test_rollback_targets_only_this_calls_batch() -> None:
    # Scoped by a per-call batch id (not a timestamp, not alert ids alone), so a rollback can
    # never remove another incident's links or links written by a concurrent request.
    collection = FakeCollection(error=bulk_error(11000))
    incident = ObjectId()
    with pytest.raises(ConflictError):
        await links(collection).link_many(
            incident, "INC-0001", [ObjectId()], linked_by="u", max_total=500
        )
    [query] = collection.deleted
    assert set(query) == {"incident_id", "batch"}
    assert query["incident_id"] == incident
    assert isinstance(query["batch"], ObjectId)
    assert collection.inserted[0]["batch"] == query["batch"]
