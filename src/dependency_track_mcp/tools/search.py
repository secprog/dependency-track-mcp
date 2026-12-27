"""Bounded searches using the list filters available in Dependency-Track 5.2."""

from typing import Annotated
from urllib.parse import quote

from fastmcp import FastMCP
from pydantic import Field

from dependency_track_mcp.client import get_client
from dependency_track_mcp.exceptions import DependencyTrackError
from dependency_track_mcp.scopes import Scopes
from dependency_track_mcp.tools.components import component_page

Query = Annotated[str, Field(min_length=1, description="Text to match")]
Page = Annotated[int, Field(ge=1, description="Page number")]
PageSize = Annotated[int, Field(ge=1, le=100, description="Items per page")]


async def _filtered_page(path: str, key: str, query: str, page: int, page_size: int) -> dict:
    try:
        data, headers = await get_client().get_with_headers(
            path, params={"filter": query, "pageNumber": page, "pageSize": page_size}
        )
        return {
            key: data,
            "total": int(headers.get("X-Total-Count", len(data))),
            "query": query,
            "page": page,
            "page_size": page_size,
        }
    except DependencyTrackError as e:
        return {"error": str(e), "details": e.details}


async def _components(query: str, page_size: int, page_token: str | None) -> dict:
    params = {"name_contains": query, "limit": page_size}
    if page_token:
        params["page_token"] = page_token
    try:
        data = await get_client().get_v2("/components", params=params)
        return {**component_page(data), "query": query, "page_size": page_size}
    except DependencyTrackError as e:
        return {"error": str(e), "details": e.details}


def register_search_tools(mcp: FastMCP) -> None:
    """Register supported filters. There is no Lucene index in v5."""

    @mcp.tool(
        description="Search the first page per type. Continue with the individual search tools.",
        tags=[Scopes.SEARCH],
    )
    async def search(query: Query, page_size: PageSize = 25) -> dict:
        """Return one bounded page per resource, including per-resource errors and totals."""
        results = {}
        pagination = {}
        errors = {}
        for key, path in (
            ("projects", "/project"),
            ("vulnerabilities", "/vulnerability"),
            ("licenses", "/license"),
            ("components", "/components"),
        ):
            if key == "components":
                result = await _components(query, page_size, None)
            else:
                result = await _filtered_page(path, key, query, 1, page_size)
            if "error" in result:
                errors[key] = result
            else:
                results[key] = result.pop(key)
                pagination[key] = result
        if not results:
            return {"error": "All searches failed", "details": errors}
        return {"query": query, "results": results, "pagination": pagination, "errors": errors}

    @mcp.tool(description="Filter projects by text", tags=[Scopes.SEARCH])
    async def search_projects(query: Query, page: Page = 1, page_size: PageSize = 100) -> dict:
        return await _filtered_page("/project", "projects", query, page, page_size)

    @mcp.tool(
        description="Search component names. Pass next_page_token as page_token to continue.",
        tags=[Scopes.SEARCH],
    )
    async def search_components(
        query: Query, page_size: PageSize = 100, page_token: str | None = None
    ) -> dict:
        return await _components(query, page_size, page_token)

    @mcp.tool(description="Filter vulnerabilities by vulnerability ID", tags=[Scopes.SEARCH])
    async def search_vulnerabilities(
        query: Query, page: Page = 1, page_size: PageSize = 100
    ) -> dict:
        return await _filtered_page("/vulnerability", "vulnerabilities", query, page, page_size)

    @mcp.tool(description="Filter licenses by name or license ID", tags=[Scopes.SEARCH])
    async def search_licenses(query: Query, page: Page = 1, page_size: PageSize = 100) -> dict:
        return await _filtered_page("/license", "licenses", query, page, page_size)

    @mcp.tool(description="Filter services by name within a project", tags=[Scopes.SEARCH])
    async def search_services(
        query: Query, project_uuid: str, page: Page = 1, page_size: PageSize = 100
    ) -> dict:
        return await _filtered_page(
            f"/service/project/{quote(project_uuid, safe='')}", "services", query, page, page_size
        )
