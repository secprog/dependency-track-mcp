"""Exercise the HTTP interface used by MCP clients with the installed FastMCP."""

import json
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from dependency_track_mcp import __version__
from dependency_track_mcp.main import app


def test_streamable_http_handshake_and_discovery():
    """Only token verification is mocked. Use the actual mounted MCP router and lifespan."""
    headers = {"Accept": "application/json, text/event-stream", "Authorization": "Bearer test"}
    verify = AsyncMock(return_value={"sub": "test-client"})
    with patch("dependency_track_mcp.main.verify_jwt_token", verify), TestClient(app) as client:

        def post(method, params, request_id=None):
            body = {"jsonrpc": "2.0", "method": method, "params": params}
            if request_id is not None:
                body["id"] = request_id
            response = client.post("/mcp", headers=headers, json=body)
            response.raise_for_status()
            if "mcp-session-id" in response.headers:
                headers["mcp-session-id"] = response.headers["mcp-session-id"]
            if request_id is not None:
                line = next(s for s in response.text.splitlines() if s.startswith("data: "))
                return json.loads(line[6:])["result"]
            return None

        assert app.version == __version__
        hello = post(
            "initialize",
            {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "integration-test", "version": "1"},
            },
            1,
        )
        assert "tools" in hello["capabilities"]
        assert hello["serverInfo"]["version"] == __version__
        post("notifications/initialized", {})
        listing = post("tools/list", {}, 2)
        assert "list_projects" in {tool["name"] for tool in listing["tools"]}
        assert verify.await_count == 3
