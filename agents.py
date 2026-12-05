from __future__ import annotations
from dataclasses import dataclass
from hashlib import sha256
from typing import Final


@dataclass(frozen=True)
class Agent:
    agent_id: str
    display_name: str
    role: str
    clearance: str
    tools: tuple[str, ...]


AGENTS: Final[dict[str, Agent]] = {
    "finance-agent": Agent("finance-agent", "Acme Finance Agent", "Finance", "Confidential", (
        "get_invoice", "search_transactions", "prepare_payment", "export_finance_report", "get_vendor_profile")),
    "hr-agent": Agent("hr-agent", "Acme HR Agent", "HR", "Confidential", (
        "search_employee_directory", "get_payroll_summary", "update_employee_record", "create_leave_request", "export_hr_report")),
    "cloudops-agent": Agent("cloudops-agent", "Acme Cloud Ops Agent", "CloudOps", "Restricted", (
        "list_cloud_instances", "get_instance_details", "restart_instance", "update_firewall_rule", "rotate_service_key")),
    "security-agent": Agent("security-agent", "Acme Security Agent", "Security", "Restricted", (
        "search_security_alerts", "isolate_endpoint", "query_security_audit", "scan_indicator", "disable_identity")),
    "support-agent": Agent("support-agent", "Acme Support Agent", "Support", "Internal", (
        "lookup_support_ticket", "create_support_ticket", "update_support_ticket", "send_customer_message", "search_knowledge_base", "export_ticket_history")),
}

# Deliberately insecure demo tokens: prototype-only local identity, not production authentication.
DEMO_TOKENS: Final[dict[str, str]] = {
    "demo-finance-token": "finance-agent",
    "demo-hr-token": "hr-agent",
    "demo-cloudops-token": "cloudops-agent",
    "demo-security-token": "security-agent",
    "demo-support-token": "support-agent",
}

@dataclass(frozen=True)
class Principal:
    identity_id: str
    role: str
    agent_id: str | None
    is_admin: bool = False


def principal_from_token(token: str | None, admin_token: str) -> Principal | None:
    if not token:
        return None
    # Compare hashed token values to avoid ordinary string comparison timing differences.
    candidate = sha256(token.encode()).digest()
    admin_match = sha256(admin_token.encode()).digest()
    import hmac
    if hmac.compare_digest(candidate, admin_match):
        return Principal("demo-admin", "Security", None, True)
    for demo_token, agent_id in DEMO_TOKENS.items():
        if hmac.compare_digest(candidate, sha256(demo_token.encode()).digest()):
            agent = AGENTS[agent_id]
            return Principal(agent_id, agent.role, agent_id, False)
    return None


def public_agents() -> list[dict]:
    return [{"agent_id": a.agent_id, "display_name": a.display_name, "role": a.role,
             "clearance": a.clearance, "tools": list(a.tools)} for a in AGENTS.values()]
