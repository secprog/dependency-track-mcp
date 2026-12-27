"""Verify Dependency-Track 5.2 API requests through the MCP transport."""

import json
from unittest.mock import patch

import httpx
import pytest
from fastmcp import Client

from dependency_track_mcp.client import DependencyTrackClient
from dependency_track_mcp.tools.component_properties import register_component_property_tools
from dependency_track_mcp.tools.components import register_component_tools
from dependency_track_mcp.tools.project_properties import register_project_property_tools
from dependency_track_mcp.tools.projects import register_project_tools


@pytest.mark.parametrize(
    "register,tool,arguments",
    [
        (register_project_tools, "create_project", {"name": "demo", "classifier": "NONE"}),
        (
            register_component_tools,
            "create_component",
            {"project_uuid": "proj", "name": "demo", "classifier": "NONE"},
        ),
        (
            register_project_property_tools,
            "create_project_property",
            {"project_uuid": "proj", "property_type": "ENCRYPTEDSTRING"},
        ),
        (
            register_component_property_tools,
            "create_component_property",
            {"component_uuid": "comp", "property_type": "ENCRYPTEDSTRING"},
        ),
    ],
)
async def test_removed_v4_values_rejected_before_submission(
    mcp, mock_client, register, tool, arguments
):
    register(mcp)
    if "property_type" in arguments:
        arguments.update(group_name="example", property_name="example", property_value="value")
    with patch.object(DependencyTrackClient, "get_instance", return_value=mock_client):
        async with Client(mcp) as client:
            response = await client.call_tool(tool, arguments, raise_on_error=False)
    assert response.is_error
    mock_client._client.request.assert_not_awaited()


async def test_clone_history_flags_and_v2_response(mcp, settings):
    register_project_tools(mcp)
    source = "2ce1429f-c1c4-48b4-9cb6-6606d34a65fd"
    target = "e4094f40-02bd-49c5-b802-666205e3d3f4"

    def handle(request):
        assert request.method == "POST"
        assert request.url.path == f"/api/v2/projects/{source}/clone"
        payload = json.loads(request.content)
        assert payload["version"] == "2.0"
        assert payload["version_is_latest"] is True
        assert set(payload["includes"]) == {
            "COMPONENTS",
            "SERVICES",
            "FINDINGS",
            "FINDINGS_AUDIT_HISTORY",
            "POLICY_VIOLATIONS",
            "POLICY_VIOLATIONS_AUDIT_HISTORY",
            "TAGS",
            "PROPERTIES",
            "ACL",
        }
        return httpx.Response(201, json={"uuid": target})

    dt = DependencyTrackClient(settings)
    async with httpx.AsyncClient(
        base_url=settings.api_root_url, transport=httpx.MockTransport(handle)
    ) as http_client:
        dt._client = http_client
        with patch.object(DependencyTrackClient, "get_instance", return_value=dt):
            async with Client(mcp) as client:
                response = await client.call_tool(
                    "clone_project",
                    {
                        "uuid": source,
                        "version": "2.0",
                        "version_is_latest": True,
                        "include_audit_history": True,
                        "include_policy_violations": True,
                    },
                )
    assert response.data["project"] == {"uuid": target}
