from __future__ import annotations

import json
from inspect import Parameter, Signature
from typing import Annotated, Any, Literal

from pydantic import Field, StrictStr
from mcp.server import MCPServer
from mcp.types import CallToolResult, TextContent, ToolAnnotations

from mcp_server.bridge import handle_mcp_call
from tools.registry import TOOLS, ToolSpec

server = MCPServer(
    "Acme ZeroTrust Broker",
    version="0.2.0",
    instructions=(
        "Local synthetic Acme Global Zero Trust broker. Every tool invocation is "
        "policy-checked before local simulation. A BLOCK or STEP_UP_VALIDATION result "
        "means the tool was not executed."
    ),
)

_ENUMS: dict[tuple[str, str], tuple[str, ...]] = {
    ("update_firewall_rule", "action"): ("allow", "deny"),
    ("update_firewall_rule", "source_cidr"): ("10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12"),
    ("update_employee_record", "field"): ("department", "title", "manager"),
    ("update_support_ticket", "status"): ("open", "pending", "resolved"),
    ("scan_indicator", "indicator_type"): ("ip", "domain", "hash"),
    ("export_finance_report", "destination"): ("local", "internal"),
    ("export_hr_report", "destination"): ("local", "internal"),
    ("export_ticket_history", "destination"): ("local", "internal"),
}


def _field_annotation(tool: ToolSpec, name: str, field: tuple[type, bool, Any, str]) -> Any:
    value_type, _, _, description = field
    allowed = _ENUMS.get((tool.name, name))
    annotation = Literal.__getitem__(allowed) if allowed else value_type
    metadata: dict[str, Any] = {"description": description}
    if allowed:
        metadata["json_schema_extra"] = {"enum": list(allowed)}
    elif value_type is StrictStr:
        metadata["max_length"] = 500 if name in {"description", "message", "memo", "reason", "value"} else 150
    else:
        metadata["ge"] = 1
        metadata["le"] = 50 if name == "limit" else 100000
    return Annotated[value_type if not allowed else annotation, Field(**metadata)]


def _register_tool(tool: ToolSpec) -> None:
    def call(**arguments: Any) -> CallToolResult:
        """Run a local mock tool through the shared Zero Trust broker."""
        result = handle_mcp_call(tool.name, arguments)
        blocked_or_pending = result.get("decision") in {"BLOCK", "STEP_UP_VALIDATION"}
        return CallToolResult(
            content=[TextContent(type="text", text=json.dumps(result, ensure_ascii=False, default=str))],
            structured_content=result,
            is_error=blocked_or_pending,
        )

    call.__name__ = tool.name
    call.__doc__ = tool.description
    parameters: list[Parameter] = []
    annotations: dict[str, Any] = {}
    for name, field in tool.fields.items():
        value_type, required, default, _ = field
        annotation = _field_annotation(tool, name, field)
        annotations[name] = annotation
        parameters.append(
            Parameter(
                name,
                kind=Parameter.KEYWORD_ONLY,
                default=Parameter.empty if required else default,
                annotation=annotation,
            )
        )
    annotations["return"] = CallToolResult
    call.__annotations__ = annotations
    call.__signature__ = Signature(parameters, return_annotation=CallToolResult)
    server.tool(
        name=tool.name,
        description=tool.description,
        annotations=ToolAnnotations(
            read_only_hint=tool.operation == "read",
            destructive_hint=tool.operation in {"write", "export"},
            idempotent_hint=tool.operation == "read",
            open_world_hint=False,
        ),
        structured_output=False,
    )(call)


for _spec in TOOLS.values():
    _register_tool(_spec)


if __name__ == "__main__":
    # MCP stdio reserves stdout for protocol traffic; logging stays on stderr.
    server.run()
