"""Cross-resource Dependency-Track 5.2 contracts, including the actual HTTP client."""

import json
from unittest.mock import patch

import pytest
from fastmcp import Client

from dependency_track_mcp.client import DependencyTrackClient
from dependency_track_mcp.tools import register_all_tools


@pytest.fixture
async def session(mcp, settings):
    register_all_tools(mcp)
    dt = DependencyTrackClient(settings)
    try:
        with patch.object(DependencyTrackClient, "get_instance", return_value=dt):
            async with Client(mcp) as client:
                yield client
    finally:
        await dt.close()


@pytest.mark.parametrize(
    "tool, arguments, path, key, row",
    [
        ("list_teams", {}, "team", "teams", {"uuid": "t1"}),
        (
            "get_affected_projects",
            {"source": "NVD", "vuln_id": "CVE-2025-0001"},
            "vulnerability/source/NVD/vuln/CVE-2025-0001/projects",
            "projects",
            {"uuid": "p1", "affectedComponentUuids": ["c1"]},
        ),
        (
            "list_project_findings",
            {"project_uuid": "p1", "is_kev": True},
            "finding/project/p1",
            "findings",
            {"vulnerability": {"cwes": [{"cweId": 80, "name": "Example"}]}},
        ),
    ],
)
async def test_page_after_first_hundred(session, respx_mock, tool, arguments, path, key, row):
    route = respx_mock.get(path="/api/v1/" + path).respond(
        json=[row], headers={"x-total-count": "101"}
    )
    result = await session.call_tool(tool, {**arguments, "page": 2})
    request = route.calls.last.request
    assert request.headers["X-Api-Key"] == "test-api-key"
    assert request.url.params["pageNumber"] == "2"
    assert request.url.params["pageSize"] == "100"
    if key == "findings":
        assert request.url.params["isKev"] == "true"
    assert result.data[key] == [row]
    assert result.data["total"] == 101


async def test_api_root_and_public_endpoints(session, respx_mock):
    respx_mock.get(path="/api/version").respond(json={"version": "5.2.1"})
    version = await session.call_tool("get_version", {})
    assert version.data["version"]["version"] == "5.2.1"
    oidc = respx_mock.get(path="/api/v1/oidc/available").respond(text="false")
    assert (await session.call_tool("oidc_available", {})).data == {"available": False}
    assert oidc.calls.last.request.headers["Accept"] == "text/plain"
    badge = respx_mock.get(path="/api/v1/badge/vulns/project/p1").respond(403)
    result = await session.call_tool("get_vulnerability_badge_by_uuid", {"project_uuid": "p1"})
    assert "disabled" in result.data["error"]
    assert "X-Api-Key" not in badge.calls.last.request.headers


async def test_v5_rule_update_keeps_configuration(session, respx_mock):
    path = "/api/v1/notification/rule"
    rule = {
        "uuid": "r1",
        "name": "demo",
        "scope": "PORTFOLIO",
        "enabled": True,
        "notificationLevel": "WARNING",
        "notifyOn": ["NEW_VULNERABILITY"],
        "publisherConfig": "{}",
        "publisher": {"uuid": "pub"},
    }
    respx_mock.get(path=path).respond(json=[rule])
    update = respx_mock.post(path=path).respond(json=rule)
    args = {"uuid": "r1", "filter_expression": "true"}
    result = await session.call_tool("update_notification_rule", args)
    assert "error" not in result.data
    payload = json.loads(update.calls.last.request.content)
    assert payload["filterExpression"] == "true"
    assert payload["level"] == "WARNING"
    assert payload["scope"] == "PORTFOLIO"
    assert payload["publisherConfig"] == "{}"
    assert "notificationLevel" not in payload and "publisher" not in payload


async def test_no_body_and_form_content_type(session, respx_mock):
    route = respx_mock.post(path="/api/v1/notification/publisher/test/r1").respond(200)
    result = await session.call_tool("test_notification_publisher", {"rule_uuid": "r1"})
    assert "error" not in result.data
    assert route.calls.last.request.headers["Content-Type"] == "application/x-www-form-urlencoded"


async def test_unsupported_v4_operations(session):
    tools = {t.name for t in await session.list_tools()}
    assert tools.isdisjoint(
        {
            "get_current_user",
            "restore_default_templates",
            "list_osv_ecosystems",
            "list_inactive_osv_ecosystems",
            "reindex_search",
            "validate_bom",
        }
    )
    for name, args in [
        ("add_permission_to_team", {"team_uuid": "t1", "permission": "VIEW_BADGES"}),
        ("update_notification_rule", {"uuid": "r1", "notify_on": ["INDEXING_SERVICE"]}),
    ]:
        result = await session.call_tool(name, args, raise_on_error=False)
        assert result.is_error
