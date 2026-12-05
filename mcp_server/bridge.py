from __future__ import annotations

from typing import Any

from agents import principal_from_token
from config import ADMIN_DEMO_TOKEN, MCP_AGENT_ID, MCP_DEMO_TOKEN
from runtime import get_runtime


def configured_principal():
    # The MCP process identity comes from local server configuration, never tool arguments.
    principal = principal_from_token(MCP_DEMO_TOKEN, ADMIN_DEMO_TOKEN)
    if principal is None or (principal.agent_id and principal.agent_id != MCP_AGENT_ID):
        raise PermissionError("MCP demo identity configuration is invalid")
    return principal


def handle_mcp_call(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Use the same broker as REST; the MCP SDK has already validated the named fields."""
    _, _, _, broker = get_runtime()
    principal = configured_principal()
    return broker.execute(
        {
            "tool_name": tool_name,
            "arguments": arguments,
            "purpose": "MCP agent tool request",
            "provenance": {"source": "user_prompt", "content": ""},
        },
        principal,
    )
