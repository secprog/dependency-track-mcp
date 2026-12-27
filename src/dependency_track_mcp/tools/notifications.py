"""Notification management tools for Dependency Track."""

from typing import Annotated, Literal

from fastmcp import FastMCP
from pydantic import Field

from dependency_track_mcp.client import get_client
from dependency_track_mcp.exceptions import DependencyTrackError
from dependency_track_mcp.scopes import Scopes
from dependency_track_mcp.tools._admin import editable_fields

ScheduledGroup = Literal["NEW_VULNERABILITIES_SUMMARY", "NEW_POLICY_VIOLATIONS_SUMMARY"]
NotificationGroup = Literal[
    ScheduledGroup,
    "CONFIGURATION",
    "DATASOURCE_MIRRORING",
    "REPOSITORY",
    "INTEGRATION",
    "FILE_SYSTEM",
    "ANALYZER",
    "NEW_VULNERABILITY",
    "NEW_VULNERABLE_DEPENDENCY",
    "VULNERABILITY_RETRACTED",
    "PROJECT_AUDIT_CHANGE",
    "BOM_CONSUMED",
    "BOM_PROCESSED",
    "BOM_PROCESSING_FAILED",
    "BOM_VALIDATION_FAILED",
    "VEX_CONSUMED",
    "VEX_PROCESSED",
    "POLICY_VIOLATION",
    "PROJECT_CREATED",
    "USER_CREATED",
    "USER_DELETED",
]

PUBLISHER_EXTENSIONS = "/extension-points/notification.publisher/extensions"


def register_notification_tools(mcp: FastMCP) -> None:
    """Register notification management tools."""

    @mcp.tool(
        description="List all notification publishers",
        tags=[Scopes.READ_NOTIFICATIONS],
    )
    async def list_notification_publishers(
        page: Annotated[int, Field(ge=1, description="Page number")] = 1,
        page_size: Annotated[int, Field(ge=1, le=100, description="Items per page")] = 100,
    ) -> dict:
        """
        List all notification publishers.

        Publishers define how notifications are delivered (email, webhook, etc.).
        """
        try:
            client = get_client()
            params = {"pageNumber": page, "pageSize": page_size}
            data, headers = await client.get_with_headers("/notification/publisher", params=params)
            total_count = headers.get("X-Total-Count", len(data))
            if "X-Total-Count" not in headers:
                # The v5 endpoint returns the entire collection without pagination.
                data = data[(page - 1) * page_size : page * page_size]

            return {
                "publishers": data,
                "total": int(total_count),
                "page": page,
                "page_size": page_size,
            }
        except DependencyTrackError as e:
            return {"error": str(e), "details": e.details}

    @mcp.tool(
        description="Create a notification publisher",
        tags=[Scopes.WRITE_NOTIFICATION_PUBLISHERS],
    )
    async def create_notification_publisher(
        name: Annotated[str, Field(description="Publisher name")],
        extension_name: Annotated[str, Field(description="Publisher extension name, e.g. email")],
        template: Annotated[str | None, Field(description="Notification template")] = None,
        template_mime_type: Annotated[str | None, Field(description="Template MIME type")] = None,
        description: str | None = None,
    ) -> dict:
        """
        Create a new notification publisher.
        """
        try:
            client = get_client()
            payload = {
                "name": name,
                "extensionName": extension_name,
                "template": template,
                "templateMimeType": template_mime_type,
                "description": description,
            }

            data = await client.put("/notification/publisher", data=payload)
            return {"publisher": data, "message": "Publisher created successfully"}
        except DependencyTrackError as e:
            return {"error": str(e), "details": e.details}

    @mcp.tool(
        description="Update a notification publisher",
        tags=[Scopes.WRITE_NOTIFICATION_PUBLISHERS],
    )
    async def update_notification_publisher(
        uuid: Annotated[str, Field(description="Publisher UUID")],
        name: Annotated[str | None, Field(description="New name")] = None,
        template: Annotated[str | None, Field(description="New template")] = None,
        template_mime_type: Annotated[str | None, Field(description="New MIME type")] = None,
        extension_name: str | None = None,
        description: str | None = None,
    ) -> dict:
        """
        Update a notification publisher.
        """
        try:
            client = get_client()
            payload = await editable_fields(
                client,
                "/notification/publisher",
                "uuid",
                uuid,
                ("name", "extensionName", "template", "templateMimeType", "description"),
            )

            if name is not None:
                payload["name"] = name
            if template is not None:
                payload["template"] = template
            if template_mime_type is not None:
                payload["templateMimeType"] = template_mime_type
            if extension_name is not None:
                payload["extensionName"] = extension_name
            if description is not None:
                payload["description"] = description

            data = await client.post("/notification/publisher", data=payload)
            return {"publisher": data, "message": "Publisher updated successfully"}
        except DependencyTrackError as e:
            return {"error": str(e), "details": e.details}

    @mcp.tool(
        description="Delete a notification publisher",
        tags=[Scopes.WRITE_NOTIFICATION_PUBLISHERS],
    )
    async def delete_notification_publisher(
        uuid: Annotated[str, Field(description="Publisher UUID")],
    ) -> dict:
        """
        Delete a notification publisher and all its associated rules.
        """
        try:
            client = get_client()
            await client.delete(f"/notification/publisher/{uuid}")
            return {"message": f"Publisher {uuid} deleted successfully"}
        except DependencyTrackError as e:
            return {"error": str(e), "details": e.details}

    @mcp.tool(
        description="List available notification publisher extensions",
        tags=[Scopes.READ_NOTIFICATIONS],
    )
    async def list_notification_publisher_extensions() -> dict:
        try:
            return await get_client().get_v2(PUBLISHER_EXTENSIONS)
        except DependencyTrackError as e:
            return {"error": str(e), "details": e.details}

    @mcp.tool(
        description="Get the publisher's rule configuration schema, if any",
        tags=[Scopes.READ_NOTIFICATIONS],
    )
    async def get_notification_publisher_config_schema(publisher_uuid: str) -> dict:
        try:
            schema = await get_client().get(
                f"/notification/publisher/{publisher_uuid}/configSchema"
            )
            return {"schema": schema}
        except DependencyTrackError as e:
            return {"error": str(e), "details": e.details}

    @mcp.tool(
        description="Test the configured SMTP connection without sending a message",
        tags=[Scopes.TEST_NOTIFICATIONS],
    )
    async def test_smtp_notification() -> dict:
        try:
            client = get_client()
            path = f"{PUBLISHER_EXTENSIONS}/email"
            settings = await client.get_v2(f"{path}/config")
            result = await client.post_v2(f"{path}/test", data={"config": settings["config"]})
            checks = result["checks"]
            if any(check["status"] == "FAILED" for check in checks):
                return {"checks": checks, "error": "SMTP connection test failed"}
            return {"checks": checks}
        except DependencyTrackError as e:
            return {"error": str(e), "details": e.details}

    @mcp.tool(
        description="Test a notification rule using its configured publisher",
        tags=[Scopes.TEST_NOTIFICATIONS],
    )
    async def test_notification_publisher(
        rule_uuid: Annotated[str, Field(description="Notification rule UUID to test")],
    ) -> dict:
        try:
            await get_client().post_form(f"/notification/publisher/test/{rule_uuid}", data={})
            return {"message": "Test notification request accepted"}
        except DependencyTrackError as e:
            return {"error": str(e), "details": e.details}

    @mcp.tool(
        description="List all notification rules",
        tags=[Scopes.READ_NOTIFICATIONS],
    )
    async def list_notification_rules(
        page: Annotated[int, Field(ge=1, description="Page number")] = 1,
        page_size: Annotated[int, Field(ge=1, le=100, description="Items per page")] = 100,
    ) -> dict:
        """
        List all notification rules.

        Rules define which events trigger notifications and to which publishers.
        """
        try:
            client = get_client()
            params = {"pageNumber": page, "pageSize": page_size}
            data, headers = await client.get_with_headers("/notification/rule", params=params)
            total_count = headers.get("X-Total-Count", len(data))

            return {
                "rules": data,
                "total": int(total_count),
                "page": page,
                "page_size": page_size,
            }
        except DependencyTrackError as e:
            return {"error": str(e), "details": e.details}

    @mcp.tool(
        description="Create a notification rule",
        tags=[Scopes.WRITE_NOTIFICATION_RULES],
    )
    async def create_notification_rule(
        name: Annotated[str, Field(description="Rule name")],
        publisher_uuid: Annotated[str, Field(description="Publisher UUID")],
        scope: Annotated[
            str,
            Field(description="Notification scope: PORTFOLIO, SYSTEM"),
        ],
        notification_level: Annotated[
            str, Field(description="Notification level: INFORMATIONAL, WARNING, ERROR")
        ] = "INFORMATIONAL",
    ) -> dict:
        """
        Create a new notification rule.
        """
        try:
            client = get_client()
            payload = {
                "name": name,
                "publisher": {"uuid": publisher_uuid},
                "scope": scope,
                "level": notification_level,
            }

            data = await client.put("/notification/rule", data=payload)
            return {"rule": data, "message": "Notification rule created successfully"}
        except DependencyTrackError as e:
            return {"error": str(e), "details": e.details}

    @mcp.tool(
        description="Create a scheduled notification rule",
        tags=[Scopes.WRITE_NOTIFICATION_RULES],
    )
    async def create_scheduled_notification_rule(
        name: Annotated[str, Field(description="Rule name")],
        publisher_uuid: Annotated[str, Field(description="Publisher UUID")],
        cron_config: Annotated[str, Field(description="Cron expression for schedule")],
        notify_on: Annotated[
            list[ScheduledGroup],
            Field(
                description="Scheduled notification groups, e.g. NEW_VULNERABILITIES_SUMMARY",
                min_length=1,
            ),
        ],
        publish_only_with_updates: Annotated[
            bool, Field(description="Only publish when there are updates")
        ] = True,
        enabled: Annotated[bool, Field(description="Enable the rule")] = True,
    ) -> dict:
        """
        Create a scheduled notification rule.

        Scheduled rules run on a cron schedule rather than being triggered by events.
        """
        try:
            client = get_client()
            payload = {
                "name": name,
                "publisher": {"uuid": publisher_uuid},
                "scope": "PORTFOLIO",
                "level": "INFORMATIONAL",
            }

            # v5 creates scheduled rules disabled. Set the schedule in a separate update.
            created = await client.put("/notification/rule/scheduled", data=payload)
            update = {
                "uuid": created["uuid"],
                "name": name,
                "scope": "PORTFOLIO",
                "level": "INFORMATIONAL",
                "enabled": enabled,
                "notifyOn": notify_on,
                "scheduleCron": cron_config,
                "scheduleSkipUnchanged": publish_only_with_updates,
            }
            if "publisherConfig" in created:
                update["publisherConfig"] = created["publisherConfig"]
            try:
                data = await client.post("/notification/rule", data=update)
            except DependencyTrackError as e:
                return {
                    "error": f"Rule created but schedule update failed: {e}",
                    "rule_uuid": created["uuid"],
                    "details": e.details,
                }
            return {"rule": data, "message": "Scheduled rule created successfully"}
        except DependencyTrackError as e:
            return {"error": str(e), "details": e.details}

    @mcp.tool(
        description="Update a notification rule",
        tags=[Scopes.WRITE_NOTIFICATION_RULES],
    )
    async def update_notification_rule(
        uuid: Annotated[str, Field(description="Rule UUID")],
        name: Annotated[str | None, Field(description="New name")] = None,
        notification_level: Annotated[
            str | None, Field(description="New notification level")
        ] = None,
        enabled: Annotated[bool | None, Field(description="Enable/disable")] = None,
        notify_on: Annotated[
            list[NotificationGroup] | None, Field(description="Notification groups")
        ] = None,
        publisher_config: Annotated[
            str | None,
            Field(
                description="Publisher config as JSON. Use managed secret names for secret fields."
            ),
        ] = None,
        filter_expression: Annotated[
            str | None,
            Field(max_length=2048, description="CEL filter for the notification payload"),
        ] = None,
        schedule_cron: str | None = None,
        schedule_skip_unchanged: bool | None = None,
    ) -> dict:
        """
        Update a notification rule.
        """
        try:
            client = get_client()
            payload = await editable_fields(
                client,
                "/notification/rule",
                "uuid",
                uuid,
                (
                    "name",
                    "scope",
                    "notificationLevel",
                    "level",
                    "enabled",
                    "notifyChildren",
                    "logSuccessfulPublish",
                    "notifyOn",
                    "publisherConfig",
                    "filterExpression",
                    "tags",
                    "scheduleCron",
                    "scheduleSkipUnchanged",
                ),
            )
            if "notificationLevel" in payload:
                payload["level"] = payload.pop("notificationLevel")
            if not payload.get("notifyOn"):
                payload["notifyOn"] = []
            if notify_on is not None:
                payload["notifyOn"] = notify_on
            if publisher_config is not None:
                payload["publisherConfig"] = publisher_config
            if filter_expression is not None:
                payload["filterExpression"] = filter_expression
            if schedule_cron is not None:
                payload["scheduleCron"] = schedule_cron
            if schedule_skip_unchanged is not None:
                payload["scheduleSkipUnchanged"] = schedule_skip_unchanged

            if name is not None:
                payload["name"] = name
            if notification_level is not None:
                payload["level"] = notification_level
            if enabled is not None:
                payload["enabled"] = enabled

            data = await client.post("/notification/rule", data=payload)
            return {"rule": data, "message": "Rule updated successfully"}
        except DependencyTrackError as e:
            return {"error": str(e), "details": e.details}

    @mcp.tool(
        description="Delete a notification rule",
        tags=[Scopes.WRITE_NOTIFICATION_RULES],
    )
    async def delete_notification_rule(
        uuid: Annotated[str, Field(description="Rule UUID")],
    ) -> dict:
        """
        Delete a notification rule.
        """
        try:
            client = get_client()
            await client.delete("/notification/rule", data={"uuid": uuid})
            return {"message": f"Rule {uuid} deleted successfully"}
        except DependencyTrackError as e:
            return {"error": str(e), "details": e.details}

    @mcp.tool(
        description="Add a project to a notification rule",
        tags=[Scopes.WRITE_NOTIFICATION_RULES],
    )
    async def add_project_to_notification_rule(
        rule_uuid: Annotated[str, Field(description="Rule UUID")],
        project_uuid: Annotated[str, Field(description="Project UUID")],
    ) -> dict:
        """
        Add a project to a notification rule.

        The rule will only trigger for events related to this project.
        """
        try:
            client = get_client()
            await client.post(f"/notification/rule/{rule_uuid}/project/{project_uuid}")
            return {"message": "Project added to rule successfully"}
        except DependencyTrackError as e:
            return {"error": str(e), "details": e.details}

    @mcp.tool(
        description="Remove a project from a notification rule",
        tags=[Scopes.WRITE_NOTIFICATION_RULES],
    )
    async def remove_project_from_notification_rule(
        rule_uuid: Annotated[str, Field(description="Rule UUID")],
        project_uuid: Annotated[str, Field(description="Project UUID")],
    ) -> dict:
        """
        Remove a project from a notification rule.
        """
        try:
            client = get_client()
            await client.delete(f"/notification/rule/{rule_uuid}/project/{project_uuid}")
            return {"message": "Project removed from rule successfully"}
        except DependencyTrackError as e:
            return {"error": str(e), "details": e.details}

    @mcp.tool(
        description="Add a team to a notification rule",
        tags=[Scopes.WRITE_NOTIFICATION_RULES],
    )
    async def add_team_to_notification_rule(
        rule_uuid: Annotated[str, Field(description="Rule UUID")],
        team_uuid: Annotated[str, Field(description="Team UUID")],
    ) -> dict:
        """
        Add a team to a notification rule.

        Members of the team will receive notifications.
        """
        try:
            client = get_client()
            await client.post(f"/notification/rule/{rule_uuid}/team/{team_uuid}")
            return {"message": "Team added to rule successfully"}
        except DependencyTrackError as e:
            return {"error": str(e), "details": e.details}

    @mcp.tool(
        description="Remove a team from a notification rule",
        tags=[Scopes.WRITE_NOTIFICATION_RULES],
    )
    async def remove_team_from_notification_rule(
        rule_uuid: Annotated[str, Field(description="Rule UUID")],
        team_uuid: Annotated[str, Field(description="Team UUID")],
    ) -> dict:
        """
        Remove a team from a notification rule.
        """
        try:
            client = get_client()
            await client.delete(f"/notification/rule/{rule_uuid}/team/{team_uuid}")
            return {"message": "Team removed from rule successfully"}
        except DependencyTrackError as e:
            return {"error": str(e), "details": e.details}
