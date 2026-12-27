"""Verify the v5 upload and export contracts at the HTTP boundary."""

import base64
from unittest.mock import patch

import httpx
import pytest
from fastmcp import Client

from dependency_track_mcp.client import DependencyTrackClient
from dependency_track_mcp.tools.bom import register_bom_tools
from dependency_track_mcp.tools.vex import register_vex_tools


@pytest.fixture
async def uploads(mcp, settings):
    register_bom_tools(mcp)
    register_vex_tools(mcp)
    client = DependencyTrackClient(settings)
    try:
        with patch.object(DependencyTrackClient, "get_instance", return_value=client):
            async with Client(mcp) as session:
                yield session
    finally:
        await client.close()


async def test_no_nonexistent_validation_route(uploads):
    assert "validate_bom" not in {tool.name for tool in await uploads.list_tools()}


@pytest.mark.parametrize("kind", ["bom", "vex"])
@pytest.mark.parametrize("method", ["POST", "PUT"])
async def test_cyclonedx_upload(uploads, respx_mock, kind, method):
    content = '{"bomFormat":"CycloneDX","metadata":{"supplier":{"name":"Água"}}}'
    target = respx_mock.route(method=method, path=f"/api/v1/{kind}").respond(
        json={"token": "token-1", "projectUuid": "project-1"}
    )
    tool = f"upload_{kind}" + ("_post" if method == "POST" else "")
    result = await uploads.call_tool(tool, {"project_uuid": "project-1", kind: content})
    assert result.data["token"] == "token-1"
    assert result.data["projectUuid"] == "project-1"
    request = target.calls.last.request
    if method == "POST":
        assert request.headers["Content-Type"].startswith("multipart/form-data; boundary=")
        assert f'name="{kind}"; filename='.encode() in request.content
        assert content.encode() in request.content
        assert b'name="project"' in request.content
    else:
        assert request.headers["Content-Type"] == "application/json"
        assert base64.b64encode(content.encode()) in request.content


@pytest.mark.parametrize("status", ["FAILED", "COMPLETED", None])
async def test_bom_terminal_status(uploads, respx_mock, status):
    payload = {"processing": False}
    if status:
        payload["status"] = status
    respx_mock.get(path="/api/v1/event/token/token-1").respond(json=payload)
    result = await uploads.call_tool("check_bom_processing", {"token": "token-1"})
    assert result.data["status"] == status
    assert (status or "No processing") in result.data["message"]


@pytest.mark.parametrize("variant", ["withVulnerabilities", "vdr"])
async def test_export_project_bom_xml(uploads, respx_mock, variant):
    route = respx_mock.get(path="/api/v1/bom/cyclonedx/project/p1").mock(
        return_value=httpx.Response(200, text="<bom/>")
    )
    result = await uploads.call_tool(
        "export_project_bom",
        {"project_uuid": "p1", "format": "xml", "variant": variant, "version": "1.6"},
    )
    request = route.calls.last.request
    assert request.headers["Accept"] == "application/vnd.cyclonedx+xml"
    assert dict(request.url.params) == {"format": "xml", "variant": variant, "version": "1.6"}
    assert result.data["bom"] == "<bom/>"
