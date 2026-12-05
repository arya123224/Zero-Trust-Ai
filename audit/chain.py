from __future__ import annotations
import sqlite3
from typing import Any
from database import Database
from models import Classification


class AuditTrail:
    """Sanitized append-only, canonical SHA-256 hash-chain facade over SQLite storage."""
    def __init__(self, database: Database):
        self.database = database

    def append(self, *, timestamp: str, event_type: str, actor: str, tool_name: str | None,
               action: str | None, resource_classification: Classification | None,
               decision: str | None, reason_codes: list[str], policy_version: str,
               correlation_id: str, input_digest: str,
               connection: sqlite3.Connection | None = None) -> dict[str, Any]:
        return self.database.append_event({
            "timestamp": timestamp, "event_type": event_type, "actor": actor,
            "tool_name": tool_name, "action": action,
            "resource_classification": resource_classification.value if resource_classification else None,
            "decision": decision, "reason_codes": reason_codes, "policy_version": policy_version,
            "correlation_id": correlation_id, "input_digest": input_digest,
        }, connection=connection)

    def verify(self) -> dict[str, Any]:
        return self.database.verify_audit()

    def list(self, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        return self.database.list_audit(limit, offset)
