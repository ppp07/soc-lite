from bson import ObjectId

from app.core.errors import NotFoundError


def parse_object_id(value: str) -> ObjectId:
    """Parse a path ID; malformed IDs are a 404, never a 500 or a query-shaped surprise."""
    if len(value) != 24 or not ObjectId.is_valid(value):
        raise NotFoundError
    return ObjectId(value)
