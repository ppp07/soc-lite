"""Opaque keyset-pagination cursors over (timestamp, _id).

A cursor only encodes a *position*; tampering can at worst move the position, never widen
access. It is still parsed strictly and rejected with a 422 if malformed.
"""

import base64
import binascii
import json
from datetime import UTC, datetime, timedelta

from bson import ObjectId

from app.core.errors import ValidationFailedError

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
MAX_LIMIT = 200
DEFAULT_LIMIT = 50


def encode_cursor(timestamp: datetime, object_id: ObjectId, *, ascending: bool) -> str:
    millis = (timestamp.astimezone(UTC) - _EPOCH) // timedelta(milliseconds=1)
    payload = json.dumps({"t": millis, "i": str(object_id), "a": ascending}, separators=(",", ":"))
    return base64.urlsafe_b64encode(payload.encode()).decode().rstrip("=")


def decode_cursor(cursor: str, *, ascending: bool) -> tuple[datetime, ObjectId]:
    invalid = ValidationFailedError("Invalid cursor.")
    if len(cursor) > 200:
        raise invalid
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
        data = json.loads(raw)
        millis, oid, asc = data["t"], data["i"], data["a"]
    except (binascii.Error, ValueError, KeyError, TypeError):
        raise invalid from None
    if not (
        isinstance(millis, int)
        and not isinstance(millis, bool)
        and isinstance(oid, str)
        and isinstance(asc, bool)
        and len(oid) == 24
        and ObjectId.is_valid(oid)
    ):
        raise invalid
    if asc != ascending:
        raise ValidationFailedError("Cursor was issued for a different sort order.")
    try:
        return _EPOCH + timedelta(milliseconds=millis), ObjectId(oid)
    except OverflowError:
        raise invalid from None
