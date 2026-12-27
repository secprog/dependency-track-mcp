"""BOM (Software Bill of Materials) tools for Dependency Track."""

import base64
from typing import Annotated, Literal

from fastmcp import FastMCP
from pydantic import Field

from dependency_track_mcp.client import get_client
from dependency_track_mcp.exceptions import DependencyTrackError
from dependency_track_mcp.scopes import Scopes


async def _export_bom(endpoint: str, params: dict[str, str]) -> dict | str:
    client = get_client()
    if params["format"] == "xml":
        return await client.get_text(
            endpoint, params=params, accept="application/vnd.cyclonedx+xml"
        )
    return await client.get(endpoint, params=params, accept="application/vnd.cyclonedx+json")


def register_bom_tools(mcp: FastMCP) -> None:
    """Register BOM tools."""

    @mcp.tool(
        description="Upload a Software Bill of Materials (SBOM) to a project",
        tags=[Scopes.UPLOAD_BOM],
    )
    async def upload_bom(
        project_uuid: Annotated[
            str | None, Field(description="Target project UUID (required if not auto-creating)")
        ] = None,
        project_name: Annotated[
            str | None, Field(description="Project name (for auto-create)")
        ] = None,
        project_version: Annotated[
            str | None, Field(description="Project version (for auto-create)")
        ] = None,
        bom: Annotated[str, Field(description="CycloneDX SBOM content in JSON/XML format")] = "",
        auto_create: Annotated[
            bool, Field(description="Auto-create project if it doesn't exist")
        ] = False,
    ) -> dict:
        """
        Upload a Software Bill of Materials (SBOM) to Dependency Track.

        Supports CycloneDX in both JSON and XML.
        The BOM content should be provided as a string (raw JSON/XML).

        Either provide project_uuid for an existing project, or use
        auto_create=True with project_name and project_version to
        create a new project automatically.
        """
        try:
            if not project_uuid and not (auto_create and project_name):
                return {
                    "error": "Either project_uuid or (auto_create with project_name) is required"
                }

            if not bom:
                return {"error": "BOM content is required"}
            if not project_uuid and not project_version:
                return {"error": "project_version is required for auto-create"}

            client = get_client()

            # Base64 encode the BOM
            bom_encoded = base64.b64encode(bom.encode("utf-8")).decode("utf-8")

            payload = {"bom": bom_encoded}

            if project_uuid:
                payload["project"] = project_uuid
            if auto_create:
                payload["autoCreate"] = True
            if project_name:
                payload["projectName"] = project_name
            if project_version:
                payload["projectVersion"] = project_version

            data = await client.put("/bom", data=payload)

            return {
                "token": data.get("token"),
                "projectUuid": data.get("projectUuid"),
                "message": "BOM uploaded successfully. Use check_bom_processing to monitor status.",
            }
        except DependencyTrackError as e:
            return {"error": str(e), "details": e.details}

    @mcp.tool(
        description="Check the processing status of an uploaded BOM",
        tags=[Scopes.UPLOAD_BOM],
    )
    async def check_bom_processing(
        token: Annotated[str, Field(description="BOM upload token")],
    ) -> dict:
        """
        Check the processing status of an uploaded BOM.

        Returns processing status, including failures. Unknown tokens have no status.
        Use the token returned from upload_bom.
        """
        try:
            client = get_client()
            data = await client.get(f"/event/token/{token}")
            status = data.get("status")
            if status:
                message = f"BOM processing status: {status}"
            elif data["processing"]:
                message = "BOM is still processing"
            else:
                message = "No processing associated with this token"
            return {"processing": data["processing"], "status": status, "message": message}
        except DependencyTrackError as e:
            return {"error": str(e), "details": e.details}

    @mcp.tool(
        description="Export a project's BOM in CycloneDX format",
        tags=[Scopes.READ_COMPONENTS],
    )
    async def export_project_bom(
        project_uuid: Annotated[str, Field(description="Project UUID")],
        format: Literal["json", "xml"] = "json",
        variant: Literal["inventory", "withVulnerabilities", "vdr"] = "inventory",
        version: Annotated[str | None, Field(description="CycloneDX spec version")] = None,
    ) -> dict:
        """
        Export the inventory, inventory with vulnerabilities, or a VDR.

        The latter two require vulnerability read or analysis permissions.
        Use export_project_vex for a CycloneDX VEX document.
        """
        try:
            params = {"format": format, "variant": variant}
            if version:
                params["version"] = version
            data = await _export_bom(f"/bom/cyclonedx/project/{project_uuid}", params)
            return {"bom": data, "format": format, "variant": variant}
        except DependencyTrackError as e:
            return {"error": str(e), "details": e.details}

    @mcp.tool(
        description="Export a component's BOM in CycloneDX format",
        tags=[Scopes.READ_COMPONENTS],
    )
    async def export_component_bom(
        component_uuid: Annotated[str, Field(description="Component UUID")],
        format: Literal["json", "xml"] = "json",
        version: Annotated[str | None, Field(description="CycloneDX spec version")] = None,
    ) -> dict:
        """
        Export a component's information in CycloneDX BOM format.

        Returns the component with its metadata, license information,
        and hashes in CycloneDX format.
        """
        try:
            params = {"format": format}
            if version:
                params["version"] = version
            data = await _export_bom(f"/bom/cyclonedx/component/{component_uuid}", params)
            return {"bom": data, "format": format}
        except DependencyTrackError as e:
            return {"error": str(e), "details": e.details}

    @mcp.tool(
        description="Upload a BOM using POST method (alternative to PUT)",
        tags=[Scopes.UPLOAD_BOM],
    )
    async def upload_bom_post(
        project_uuid: Annotated[
            str | None, Field(description="Target project UUID (required if not auto-creating)")
        ] = None,
        project_name: Annotated[
            str | None, Field(description="Project name (for auto-create)")
        ] = None,
        project_version: Annotated[
            str | None, Field(description="Project version (for auto-create)")
        ] = None,
        bom: Annotated[str, Field(description="CycloneDX SBOM content in JSON/XML format")] = "",
        auto_create: Annotated[
            bool, Field(description="Auto-create project if it doesn't exist")
        ] = False,
    ) -> dict:
        """
        Upload a Software Bill of Materials using POST method.

        Alternative to upload_bom (PUT). Both methods achieve the same result.
        Use this when your infrastructure requires POST for uploads.
        """
        try:
            if not project_uuid and not (auto_create and project_name):
                return {
                    "error": "Either project_uuid or (auto_create with project_name) is required"
                }

            if not bom:
                return {"error": "BOM content is required"}
            if not project_uuid and not project_version:
                return {"error": "project_version is required for auto-create"}

            client = get_client()

            fields = {}
            if project_uuid:
                fields["project"] = project_uuid
            if auto_create:
                fields["autoCreate"] = "true"
            if project_name:
                fields["projectName"] = project_name
            if project_version:
                fields["projectVersion"] = project_version

            data = await client.post_multipart(
                "/bom",
                data=fields,
                files={"bom": ("bom", bom.encode(), "application/octet-stream")},
            )

            return {
                "token": data.get("token"),
                "projectUuid": data.get("projectUuid"),
                "message": "BOM uploaded successfully. Use check_bom_processing to monitor status.",
            }
        except DependencyTrackError as e:
            return {"error": str(e), "details": e.details}
