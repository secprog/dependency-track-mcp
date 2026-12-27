"""Contract tests for the v5 replacement of the removed Lucene resources."""

from unittest.mock import patch

import httpx
import pytest
from fastmcp import Client

from dependency_track_mcp.client import DependencyTrackClient
from dependency_track_mcp.tools.search import register_search_tools


@pytest.fixture
async def search_client(mcp, settings):
    register_search_tools(mcp)
    settings.url += "/dtrack"
    with patch.object(
        DependencyTrackClient, "get_instance", return_value=DependencyTrackClient(settings)
    ) as get:
        async with Client(mcp) as client:
            yield client
        await get.return_value.close()


@pytest.mark.parametrize(
    "tool, path, key, extra",
    [
        ("search_projects", "project", "projects", {}),
        ("search_licenses", "license", "licenses", {}),
        ("search_services", "service/project/p1", "services", {"project_uuid": "p1"}),
        ("search_vulnerabilities", "vulnerability", "vulnerabilities", {}),
    ],
)
@pytest.mark.parametrize("status", [200, 403])
async def test_resource_search(search_client, respx_mock, tool, path, key, extra, status):
    url = f"https://test.example.com/dtrack/api/v1/{path}"
    rows = [{"uuid": "id1"}]
    respx_mock.get(url, params={"filter": "abc", "pageNumber": 2, "pageSize": 5}).mock(
        return_value=httpx.Response(status, json=rows, headers={"x-total-count": "6"})
    )
    result = await search_client.call_tool(
        tool, {"query": "abc", "page": 2, "page_size": 5, **extra}
    )
    if status == 403:
        assert "Permission denied" in result.data["error"]
    else:
        assert result.data[key] == rows
        assert result.data["total"] == 6
        assert result.data["page"] == 2


async def test_search_components_token(search_client, respx_mock):
    url = "https://test.example.com/dtrack/api/v2/components"
    rows = [{"name": "lodash"}]
    respx_mock.get(url, params={"name_contains": "dash", "limit": 1, "page_token": "+/="}).respond(
        json={"items": rows, "total": {"count": 11, "type": "AT_LEAST"}, "next_page_token": "next"}
    )
    result = await search_client.call_tool(
        "search_components", {"query": "dash", "page_size": 1, "page_token": "+/="}
    )
    assert result.data["components"] == rows
    assert result.data["total"] == 11
    assert result.data["total_type"] == "AT_LEAST"
    assert result.data["next_page_token"] == "next"


async def test_component_problem_details(search_client, respx_mock):
    respx_mock.get("https://test.example.com/dtrack/api/v2/components").respond(
        400, json={"title": "Bad request", "detail": "Invalid page token"}
    )
    result = await search_client.call_tool("search_components", {"query": "demo"})
    assert result.data["error"] == "Invalid page token"


@pytest.mark.parametrize("status", [200, 403])
async def test_global_search(search_client, respx_mock, status):
    root = "https://test.example.com/dtrack/api"
    for resource in ["project", "license", "vulnerability"]:
        respx_mock.get(f"{root}/v1/{resource}").respond(status, json=[{"name": "demo"}])
    respx_mock.get(f"{root}/v2/components").respond(403, json={"title": "Forbidden"})
    tools = {t.name for t in await search_client.list_tools()}
    assert tools.isdisjoint({"reindex_search", "search_vulnerable_software"})
    result = await search_client.call_tool("search", {"query": "demo"})
    assert len(respx_mock.calls) == 4
    if status == 200:
        assert result.data["results"]["projects"] == [{"name": "demo"}]
        assert result.data["pagination"]["licenses"]["total"] == 1
        assert "components" in result.data["errors"]
    else:
        assert "error" in result.data
        assert len(result.data["details"]) == 4
