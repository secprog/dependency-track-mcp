"""Dependency-Track v5 integration tools."""

from typing import Annotated

from fastmcp import FastMCP
from pydantic import Field

from dependency_track_mcp.client import get_client
from dependency_track_mcp.exceptions import DependencyTrackError
from dependency_track_mcp.scopes import Scopes


def register_integration_tools(mcp: FastMCP) -> None:
    """Register data source integrations."""

    @mcp.tool(
        description="Get the most recent mirror run for a vulnerability data source",
        tags=[Scopes.READ_CONFIG],
    )
    async def get_latest_vuln_data_source_mirror_run(
        source: Annotated[
            str, Field(pattern=r"^[a-zA-Z0-9_-]+$", description="Source name, e.g. osv or nvd")
        ],
    ) -> dict:
        """Fetch the latest mirror status without triggering a sync."""
        try:
            client = get_client()
            data = await client.get_v2(f"/vuln-data-sources/{source}/mirror-runs/latest")
            return {"run": data}
        except DependencyTrackError as e:
            return {"error": str(e), "details": e.details}
