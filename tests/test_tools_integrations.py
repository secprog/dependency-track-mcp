"""V5 integration tools."""

from unittest.mock import AsyncMock, patch

import pytest

from dependency_track_mcp.client import DependencyTrackClient
from dependency_track_mcp.exceptions import NotFoundError
from dependency_track_mcp.tools.integrations import register_integration_tools
from tests.utils import find_tool


@pytest.fixture
def register_tools(mcp):
    register_integration_tools(mcp)
    return mcp


def test_removed_osv_routes_are_not_exposed(register_tools):
    assert find_tool(register_tools, "list_osv_ecosystems") is None
    assert find_tool(register_tools, "list_inactive_osv_ecosystems") is None


async def test_mirror_status(register_tools):
    client = AsyncMock()
    client.get_v2.return_value = {"status": "COMPLETED"}
    with patch.object(DependencyTrackClient, "get_instance", return_value=client):
        tool = find_tool(register_tools, "get_latest_vuln_data_source_mirror_run")
        assert await tool.fn(source="osv") == {"run": {"status": "COMPLETED"}}
        client.get_v2.assert_awaited_once_with("/vuln-data-sources/osv/mirror-runs/latest")
        client.get_v2.side_effect = NotFoundError("No previous run")
        assert (await tool.fn(source="nvd"))["error"] == "No previous run"
