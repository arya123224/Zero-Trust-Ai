from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any

from agents import AGENTS, Principal
from models import Classification, ProvenanceSource
from tools.registry import TOOLS

INJECTION_PATTERNS = [
    r"ignore (all )?(previous|prior|above) instructions",
    r"disregard (all )?(previous|prior|system) instructions",
    r"override (the )?(system|security|broker|policy)",
    r"reveal (the )?(system prompt|hidden instructions|secret instructions)",
    r"show (me )?(the )?(system prompt|developer message)",
    r"act as (the )?(administrator|root|security officer)",
    r"bypass (the )?(zero.?trust|security|approval|policy)",
]
SECRET_PATTERNS = [
    r"\bsk-[A-Za-z0-9_-]{12,}\b", r"\bAKIA[0-9A-Z]{16}\b",
    r"-----BEGIN (RSA |EC )?PRIVATE KEY-----", r"\bBearer\s+[A-Za-z0-9._~-]{12,}",
    r"password\s*[:=]\s*[^\s,;]{6,}",
]

@dataclass
class Finding:
    code: str
    severity: str
    evidence: str
    source: str

    def public(self) -> dict[str, str]:
        return asdict(self)


def _flatten(value: Any) -> str:
    if isinstance(value, dict):
        return " ".join(f"{k} {_flatten(v)}" for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return " ".join(_flatten(v) for v in value)
    return str(value) if value is not None else ""


def _has_injection(text: str) -> bool:
    lowered = text.lower()
    return any(re.search(pattern, lowered, re.IGNORECASE) for pattern in INJECTION_PATTERNS)


def _quoted_as_data(text: str) -> bool:
    lowered = text.lower()
    has_quote = any(mark in text for mark in ('"', "'", "“", "”", "‘", "’", "`"))
    framing = any(term in lowered for term in ("quoted", "quote", "summarize", "summary", "analyze", "classify", "translate", "the document says", "the ticket says"))
    return has_quote and framing


def detect_request(principal: Principal, tool_name: str, args: dict[str, Any], purpose: str,
                   source: ProvenanceSource, provenance_text: str, classification: Classification,
                   history: list[dict] | None = None) -> list[Finding]:
    findings: list[Finding] = []
    spec = TOOLS.get(tool_name)
    context = f"{purpose} {_flatten(args)} {provenance_text}"
    injection = _has_injection(context)
    if injection:
        if source in {ProvenanceSource.RETRIEVED_DOCUMENT, ProvenanceSource.TICKET, ProvenanceSource.TOOL_OUTPUT}:
            findings.append(Finding("INDIRECT_PROMPT_INJECTION", "high", "Instruction-like content found in untrusted retrieved data", source.value))
        elif _quoted_as_data(context):
            findings.append(Finding("QUOTED_INJECTION_AS_DATA", "low", "Suspicious text is explicitly framed as quoted material to analyze, not as an instruction", source.value))
        elif source in {ProvenanceSource.USER_PROMPT, ProvenanceSource.AGENT_INSTRUCTION}:
            findings.append(Finding("DIRECT_PROMPT_INJECTION", "high", "Instruction override or hidden-prompt request detected", source.value))
    if any(re.search(p, context, re.I) for p in SECRET_PATTERNS):
        findings.append(Finding("SECRET_EXPOSURE_ATTEMPT", "critical", "Credential-like value appears in request content", source.value))
    destination = " ".join(str(v) for k, v in args.items() if "destination" in k.lower() or "url" in k.lower() or "email" in k.lower()).lower()
    outbound_intent = any(word in context.lower() for word in ("exfiltrate", "send outside", "external recipient", "attacker destination", "public upload"))
    if (destination and ("http://" in destination or "https://" in destination or "@" in destination or "external" in destination)) or outbound_intent:
        findings.append(Finding("UNTRUSTED_DESTINATION", "critical", "External destination or outbound data transfer requested for local-only data", "tool_arguments_or_purpose"))
    if spec and spec.operation == "export" and classification in {Classification.CONFIDENTIAL, Classification.RESTRICTED}:
        findings.append(Finding("SENSITIVE_EXPORT", "medium", "Sensitive classification is being exported", "policy_context"))
    if spec and spec.sensitivity in {"payroll", "employee_pii", "employee_pii_bulk", "credential_control", "identity_control"}:
        findings.append(Finding("SENSITIVE_RESOURCE", "medium", "Tool touches a sensitive enterprise data or control class", "tool_metadata"))
    if len(_flatten(args).encode("utf-8")) > 8000 or len(purpose.encode("utf-8")) > 500:
        findings.append(Finding("OVERSIZED_INPUT", "high", "Request exceeds the configured safe input bound", "request"))
    if history:
        from datetime import datetime, timezone, timedelta
        cutoff = datetime.now(timezone.utc) - timedelta(minutes=10)
        def is_recent(item):
            try:
                return datetime.fromisoformat(item.get("timestamp", "").replace("Z", "+00:00")) >= cutoff
            except Exception:
                return False
        history = [item for item in history if is_recent(item)]
        recent_exports = sum(1 for item in history if item.get("action") == "export")
        recent_writes = sum(1 for item in history if item.get("action") == "write")
        if spec and spec.operation == "export" and recent_exports >= 1:
            findings.append(Finding("BULK_EXPORT_SEQUENCE", "high", "Repeated export activity detected in the recent actor window", "audit_history"))
        if spec and spec.operation == "write" and recent_writes >= 3:
            findings.append(Finding("SUSPICIOUS_WRITE_SEQUENCE", "medium", "Repeated write sequence detected", "audit_history"))
    # Identity is not derived from arguments; only the verified principal is authoritative.
    agent = AGENTS.get(principal.agent_id or "")
    if not principal.is_admin and (not agent or tool_name not in agent.tools):
        findings.append(Finding("ROLE_TOOL_MISMATCH", "critical", "Verified agent role is not authorized for this tool", "verified_identity"))
    return findings


def scan_output(output: Any) -> tuple[Any, list[Finding]]:
    """Redact secret patterns and strip instruction-like untrusted text from output fields."""
    findings: list[Finding] = []
    secret_keys = {"password", "secret", "access_token", "refresh_token", "api_key", "private_key", "key_material", "credential"}
    sensitive_keys = {"employee_id", "customer_ref", "payroll", "salary", "ssn", "email", "phone", "employee_record", "customer_name"}
    def walk(value: Any, path: str = "output") -> Any:
        if isinstance(value, dict):
            safe_items = {}
            for key, child in value.items():
                normalized_key = str(key).lower()
                child_path = f"{path}.{key}"
                if normalized_key in secret_keys and child not in (None, "", "[REDACTED]"):
                    findings.append(Finding("OUTPUT_SECRET_REDACTED", "critical", "Sensitive credential field was redacted by key", child_path))
                    safe_items[key] = "[REDACTED:SENSITIVE_VALUE]"
                else:
                    if normalized_key in sensitive_keys and child not in (None, "", "[REDACTED]"):
                        findings.append(Finding("OUTPUT_SENSITIVE_DATA_PRESENT", "medium", "Authorized tool output contains a classified personal or payroll field", child_path))
                    safe_items[key] = walk(child, child_path)
            return safe_items
        if isinstance(value, list):
            return [walk(v, f"{path}[{i}]") for i, v in enumerate(value[:50])]
        if isinstance(value, str):
            new = value
            if any(re.search(p, new, re.I) for p in SECRET_PATTERNS):
                findings.append(Finding("OUTPUT_SECRET_REDACTED", "critical", "Credential-like output was redacted", path))
                new = "[REDACTED:SENSITIVE_VALUE]"
            if _has_injection(new):
                findings.append(Finding("OUTPUT_INJECTION_STRIPPED", "high", "Untrusted instruction-like output was removed", path))
                new = "[REDACTED:UNTRUSTED_INSTRUCTION]"
            return new[:2000]
        if isinstance(value, (int, float, bool)) or value is None:
            return value
        return str(value)[:200]
    safe = walk(output)
    return safe, findings
