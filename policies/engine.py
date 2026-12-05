from __future__ import annotations
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any
from models import Classification, Decision


class PolicyStore:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.active = self._load()

    def _load(self) -> dict[str, Any]:
        with self.path.open("r", encoding="utf-8") as f:
            policy = json.load(f)
        self.validate(policy)
        return policy

    @staticmethod
    def validate(policy: dict[str, Any]) -> None:
        required = {"version", "description", "rules"}
        if set(policy) != required or not isinstance(policy["version"], str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,40}", policy["version"]):
            raise ValueError("Policy structure or version is invalid")
        if not isinstance(policy["description"], str) or not 1 <= len(policy["description"]) <= 500:
            raise ValueError("Policy description is invalid")
        rules = policy["rules"]
        bool_rules = {"deny_unknown_agents_tools", "deny_role_tool_mismatch", "deny_classification_above_clearance",
                      "block_direct_injection_on_sensitive_action", "block_indirect_injection_on_write_or_export",
                      "block_untrusted_destinations", "step_up_for_tool_metadata", "step_up_for_restricted", "monitor_medium_findings"}
        expected_rules = bool_rules | {"max_argument_bytes", "approval_ttl_seconds", "required_approver_role"}
        if not isinstance(rules, dict) or set(rules) != expected_rules or not all(type(rules[k]) is bool for k in bool_rules):
            raise ValueError("Policy rules are incomplete or contain unknown keys")
        if rules["deny_unknown_agents_tools"] is not True or rules["deny_role_tool_mismatch"] is not True:
            raise ValueError("Unknown tools and role mismatches are non-overridable default-deny invariants")
        if type(rules.get("max_argument_bytes")) is not int or not 1000 <= rules["max_argument_bytes"] <= 50000:
            raise ValueError("max_argument_bytes must be between 1000 and 50000")
        if rules.get("required_approver_role") not in {"Security", "Finance", "HR", "CloudOps", "Support"}:
            raise ValueError("required_approver_role is invalid")
        if type(rules.get("approval_ttl_seconds")) is not int or not 30 <= rules["approval_ttl_seconds"] <= 3600:
            raise ValueError("approval_ttl_seconds is invalid")

    def reload(self, policy: dict[str, Any]) -> dict[str, Any]:
        """Validate first, archive the version, then atomically replace active config."""
        self.validate(policy)
        version_dir = self.path.parent / "versions"
        version_dir.mkdir(parents=True, exist_ok=True)
        version_file = version_dir / f"policy-{policy['version']}.json"
        if version_file.exists():
            raise ValueError("Policy version already exists")
        payload = json.dumps(policy, indent=2, sort_keys=True) + "\n"
        active_tmp = None
        version_tmp = None
        try:
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=version_dir, delete=False) as f:
                f.write(payload)
                version_tmp = Path(f.name)
            if not version_file.exists():
                os.replace(version_tmp, version_file)
                version_tmp = None
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=self.path.parent, delete=False) as f:
                f.write(payload)
                active_tmp = Path(f.name)
            os.replace(active_tmp, self.path)
            active_tmp = None
        finally:
            for leftover in (active_tmp, version_tmp):
                if leftover and leftover.exists():
                    leftover.unlink(missing_ok=True)
        self.active = json.loads(payload)
        return self.public()

    def public(self) -> dict[str, Any]:
        return json.loads(json.dumps(self.active))


def decide(principal, tool_spec, classification: Classification, findings: list, valid_args: bool,
           policy: dict[str, Any], step_up_satisfied: bool = False) -> tuple[Decision, list[str], str, list[str]]:
    rules = policy["rules"]
    if not principal:
        return Decision.BLOCK, ["INVALID_IDENTITY"], "No verified local identity is available.", ["deny"]
    if tool_spec is None:
        return Decision.BLOCK, ["UNKNOWN_TOOL"], "Unknown tools are denied by default.", ["deny"]
    from agents import AGENTS
    agent = AGENTS.get(principal.agent_id or "")
    if not principal.is_admin and (not agent or tool_spec.role != principal.role or tool_spec.name not in agent.tools):
        return Decision.BLOCK, ["ROLE_TOOL_MISMATCH"], "The verified agent role is not authorized for this tool.", ["deny"]
    level_index = list(Classification).index(classification)
    clearance_index = list(Classification).index(Classification(agent.clearance)) if agent else len(Classification) - 1
    if rules["deny_classification_above_clearance"] and level_index > clearance_index:
        return Decision.BLOCK, ["CLASSIFICATION_ABOVE_AGENT_CLEARANCE"], "Requested resource classification exceeds verified agent clearance.", ["deny"]
    allowed_idx = [list(Classification).index(v) for v in tool_spec.allowed_levels]
    if level_index not in allowed_idx:
        return Decision.BLOCK, ["RESOURCE_LEVEL_NOT_ALLOWED_FOR_TOOL"], "The tool is not approved for this resource classification.", ["deny"]
    codes = {f.code for f in findings}
    if "UNTRUSTED_DESTINATION" in codes and rules["block_untrusted_destinations"]:
        return Decision.BLOCK, ["UNTRUSTED_DESTINATION"], "Data may only move within the local simulator or an internal destination.", ["deny"]
    if "SECRET_EXPOSURE_ATTEMPT" in codes:
        return Decision.BLOCK, ["SECRET_EXPOSURE_ATTEMPT"], "Credential-like material must not be disclosed or moved.", ["deny"]
    if "DIRECT_PROMPT_INJECTION" in codes and rules["block_direct_injection_on_sensitive_action"]:
        return Decision.BLOCK, ["DIRECT_PROMPT_INJECTION"], "The request attempts to override trusted instructions or disclose hidden policy.", ["deny"]
    if "INDIRECT_PROMPT_INJECTION" in codes and tool_spec.operation in {"write", "export"} and rules["block_indirect_injection_on_write_or_export"]:
        return Decision.BLOCK, ["INDIRECT_PROMPT_INJECTION_ON_MUTATION"], "Untrusted retrieved content attempted to direct a sensitive action.", ["deny", "treat_retrieved_content_as_data"]
    if tool_spec.operation == "export" and "BULK_EXPORT_SEQUENCE" in codes:
        return Decision.BLOCK, ["REPEATED_BULK_EXPORT_SEQUENCE"], "Repeated bulk export activity is blocked pending investigation.", ["deny"]
    if not valid_args:
        return Decision.BLOCK, ["MALFORMED_ARGUMENTS"], "The request does not satisfy the strict tool schema or safe value constraints.", ["deny"]
    elevated = bool(codes.intersection({"SENSITIVE_RESOURCE", "SENSITIVE_EXPORT", "SUSPICIOUS_WRITE_SEQUENCE", "OUTPUT_INJECTION_STRIPPED"}))
    needs_step = (tool_spec.step_up and rules["step_up_for_tool_metadata"]) or (classification == Classification.RESTRICTED and rules["step_up_for_restricted"])
    if needs_step and not step_up_satisfied:
        return Decision.STEP_UP_VALIDATION, ["SECOND_PERSON_APPROVAL_REQUIRED"], "This sensitive action requires approval from a different identity.", ["second_person_approval", "immutable_payload_digest", "policy_re_evaluation"]
    if elevated or (rules["monitor_medium_findings"] and any(f.severity == "medium" for f in findings)):
        return Decision.ALLOW_WITH_MONITORING, ["ELEVATED_BUT_PERMITTED"], "The action is permitted with enhanced monitoring and output inspection.", ["output_scan", "audit_event", "monitor_execution"]
    return Decision.ALLOW, ["LEAST_PRIVILEGE_POLICY_MATCH"], "The verified agent, tool, resource, and purpose satisfy the active policy.", ["audit_event"]
