from __future__ import annotations

from enum import Enum
from typing import Any
from pydantic import BaseModel, ConfigDict, Field, field_validator


class Classification(str, Enum):
    PUBLIC = "Public"
    INTERNAL = "Internal"
    CONFIDENTIAL = "Confidential"
    RESTRICTED = "Restricted"


class Decision(str, Enum):
    ALLOW = "ALLOW"
    ALLOW_WITH_MONITORING = "ALLOW_WITH_MONITORING"
    STEP_UP_VALIDATION = "STEP_UP_VALIDATION"
    BLOCK = "BLOCK"


class ProvenanceSource(str, Enum):
    USER_PROMPT = "user_prompt"
    AGENT_INSTRUCTION = "agent_instruction"
    RETRIEVED_DOCUMENT = "retrieved_document"
    TICKET = "ticket"
    TOOL_OUTPUT = "tool_output"


class Provenance(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: ProvenanceSource = ProvenanceSource.USER_PROMPT
    content: str = Field(default="", max_length=4000)
    source_id: str | None = Field(default=None, max_length=100)


class ToolRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tool_name: str = Field(min_length=1, max_length=80, pattern=r"^[a-z][a-z0-9_]{1,79}$")
    arguments: dict[str, Any] = Field(default_factory=dict)
    purpose: str = Field(default="Routine Acme Global workflow", min_length=3, max_length=500)
    resource_classification: Classification | None = None
    provenance: Provenance = Field(default_factory=Provenance)
    correlation_id: str | None = Field(default=None, max_length=100)

    @field_validator("arguments")
    @classmethod
    def bound_arguments(cls, value: dict[str, Any]) -> dict[str, Any]:
        import json
        try:
            encoded = json.dumps(value, ensure_ascii=False, allow_nan=False)
        except (TypeError, ValueError):
            raise ValueError("arguments must be JSON-safe")
        if len(encoded.encode("utf-8")) > 50000:
            raise ValueError("arguments exceed the 50 KB hard limit")
        return value


class ResolveApprovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    approved: bool
    note: str = Field(default="", max_length=300)


class PolicyReloadRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    policy: dict[str, Any]


class APIError(BaseModel):
    error: str
    message: str
    correlation_id: str | None = None
