"""Read the current editable fields before a v1 full-object update."""

from dependency_track_mcp.client import DependencyTrackClient
from dependency_track_mcp.exceptions import NotFoundError


async def editable_fields(
    client: DependencyTrackClient,
    endpoint: str,
    key: str,
    value: str,
    fields: tuple[str, ...],
) -> dict:
    """These administrative resources have list endpoints but no GET by ID."""
    page = 1
    while True:
        rows, headers = await client.get_with_headers(
            endpoint, params={"pageNumber": page, "pageSize": 100}
        )
        for row in rows:
            if row[key] == value:
                return {key: value, **{k: row[k] for k in fields if k in row}}
        if not rows or page * 100 >= int(headers.get("X-Total-Count", len(rows))):
            raise NotFoundError(f"No matching {endpoint} entry")
        page += 1
