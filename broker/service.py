from __future__ import annotations

import hashlib
import json
import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from agents import AGENTS, Principal
from audit.chain import AuditTrail
from config import APPROVAL_TTL_SECONDS
from database import Database, utcnow
from detectors.engine import detect_request, scan_output
from models import Classification, Decision, ProvenanceSource, ToolRequest
from policies.engine import PolicyStore, decide
from tools.registry import TOOLS, ToolRegistry

logger = logging.getLogger("zerotrust.broker")


def canonical_digest(value: Any) -> str:
    serialized = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _utc_dt(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


class Broker:
    def __init__(self, database: Database, policies: PolicyStore, registry: ToolRegistry):
        self.db = database
        self.audit = AuditTrail(database)
        self.policies = policies
        self.registry = registry

    def _history(self, actor: str) -> list[dict]:
        recent = self.db.list_audit(limit=60)
        return [e for e in recent if e["actor"] == actor and e["action"] in {"write", "export"}][:20]

    def _normalize(self, request: ToolRequest | dict) -> dict:
        raw = request.model_dump(mode="json") if isinstance(request, ToolRequest) else dict(request)
        raw.setdefault("arguments", {})
        raw.setdefault("purpose", "Routine Acme Global workflow")
        raw.setdefault("provenance", {"source": "user_prompt", "content": ""})
        raw.setdefault("correlation_id", None)
        if raw.get("correlation_id") is None:
            raw["correlation_id"] = str(uuid.uuid4())
        return raw

    def _classification(self, tool_name: str, requested: str | None) -> Classification:
        spec = TOOLS.get(tool_name)
        if not spec:
            return Classification.RESTRICTED
        baseline = list(Classification).index(spec.classification)
        if requested:
            try:
                requested_class = Classification(requested)
                baseline = max(baseline, list(Classification).index(requested_class))
            except ValueError:
                return Classification.RESTRICTED
        return list(Classification)[baseline]

    def _evaluate(self, request: ToolRequest | dict, principal: Principal,
                  step_up_satisfied: bool = False, audit_event_type: str = "EVALUATION") -> dict:
        raw = self._normalize(request)
        tool_name = raw.get("tool_name", "unknown")
        spec = TOOLS.get(tool_name)
        classification = self._classification(tool_name, raw.get("resource_classification"))
        policy = self.policies.public()
        valid_args = True
        normalized_args: dict[str, Any] = raw.get("arguments", {}) if isinstance(raw.get("arguments", {}), dict) else {}
        validation_error = None
        requested_classification = raw.get("resource_classification")
        if requested_classification is not None and requested_classification not in {c.value for c in Classification}:
            valid_args = False
            validation_error = "Resource classification is invalid"
        try:
            args_bytes = len(json.dumps(normalized_args, ensure_ascii=False, allow_nan=False).encode("utf-8"))
        except (TypeError, ValueError):
            args_bytes = 10**9
        if not isinstance(raw.get("arguments", {}), dict) or args_bytes > int(policy["rules"]["max_argument_bytes"]):
            valid_args = False
            validation_error = "Arguments are malformed or exceed the active policy size limit"
        elif len(str(raw.get("purpose", "")).encode("utf-8")) > 500 or len(str((raw.get("provenance") or {}).get("content", "")).encode("utf-8")) > 4000:
            valid_args = False
            validation_error = "Purpose or provenance content exceeds the configured safe bound"
        elif spec:
            try:
                normalized_args = self.registry.validate(tool_name, normalized_args)
            except Exception:
                valid_args = False
                validation_error = "Arguments do not match the strict tool schema or safe value constraints"
        else:
            valid_args = False
            validation_error = "Unknown tool"
        provenance = raw.get("provenance") or {}
        if not isinstance(provenance, dict):
            provenance = {}
            valid_args = False
            validation_error = "Provenance structure is invalid"
        try:
            source = ProvenanceSource(provenance.get("source", "user_prompt"))
        except ValueError:
            source = ProvenanceSource.USER_PROMPT
            valid_args = False
            validation_error = "Invalid provenance source"
        text = str(provenance.get("content", ""))[:4000]
        findings = detect_request(principal, tool_name, normalized_args, str(raw.get("purpose", "")),
                                  source, text, classification, self._history(principal.identity_id))
        if validation_error:
            from detectors.engine import Finding
            findings.append(Finding("MALFORMED_ARGUMENTS", "high", validation_error, "request_validation"))
        decision, reasons, explanation, controls = decide(principal, spec, classification, findings,
                                                          valid_args, policy, step_up_satisfied)
        # Avoid exposing raw values, provenance content, or argument payloads in the decision object.
        decision_id = str(uuid.uuid4())
        result = {
            "decision_id": decision_id,
            "decision": decision.value,
            "tool_name": tool_name,
            "actor": principal.identity_id,
            "resource_classification": classification.value,
            "reason_codes": reasons,
            "explanation": explanation,
            "policy_version": policy["version"],
            "detector_findings": [f.public() for f in findings],
            "required_controls": controls,
            "correlation_id": raw["correlation_id"],
            "validation_error": validation_error,
            "executed": False,
        }
        try:
            request_digest = canonical_digest(raw)
            self.db.save_decision(decision_id, principal.identity_id, raw, result)
            audit_reasons = reasons + ["DETECTOR:" + f.code for f in findings]
            self._audit(audit_event_type, principal.identity_id, spec, classification, decision.value,
                        audit_reasons, policy["version"], raw["correlation_id"], request_digest)
        except Exception:
            logger.exception("broker_evaluation_persistence_failed", extra={"actor": principal.identity_id, "tool": tool_name})
            result.update({"decision": Decision.BLOCK.value, "reason_codes": ["POLICY_OR_AUDIT_FAILURE"],
                           "explanation": "The broker could not safely persist its decision; default deny applied.",
                           "required_controls": ["deny"], "executed": False})
        logger.info("broker_decision", extra={"actor": principal.identity_id, "tool": tool_name,
                    "decision": result["decision"], "policy_version": policy["version"]})
        return result

    def evaluate(self, request: ToolRequest | dict, principal: Principal) -> dict:
        return self._evaluate(request, principal, False, "EVALUATION")

    def execute(self, request: ToolRequest | dict, principal: Principal, idempotency_key: str | None = None) -> dict:
        raw = self._normalize(request)
        idem_request = {k: v for k, v in raw.items() if k != "correlation_id"}
        key_digest = canonical_digest({"request": idem_request, "actor": principal.identity_id})
        if idempotency_key:
            if not 8 <= len(idempotency_key) <= 100:
                return {"decision": Decision.BLOCK.value, "reason_codes": ["INVALID_IDEMPOTENCY_KEY"],
                        "explanation": "Idempotency-Key must be 8 to 100 characters.", "executed": False}
            state, cached = self.db.reserve_idempotency(idempotency_key, key_digest)
            if state == "conflict":
                return {"decision": Decision.BLOCK.value, "reason_codes": ["IDEMPOTENCY_CONFLICT"],
                        "explanation": "The idempotency key was already used with a different request.", "executed": False}
            if state == "cached":
                return cached or {"decision": Decision.BLOCK.value, "reason_codes": ["IDEMPOTENCY_CACHE_INVALID"], "executed": False}
            if state == "processing":
                return {"decision": Decision.BLOCK.value, "reason_codes": ["IDEMPOTENCY_IN_PROGRESS"],
                        "explanation": "An identical request is already being processed; this duplicate was not dispatched.", "executed": False}

        decision = self._evaluate(raw, principal, False, "EXECUTION_EVALUATED")
        outcome = decision["decision"]
        dispatched = False
        idempotency_committed = False
        if outcome == Decision.BLOCK.value:
            response = {**decision, "executed": False, "result": None}
        elif outcome == Decision.STEP_UP_VALIDATION.value:
            approval_id = str(uuid.uuid4())
            ttl = int(self.policies.active["rules"].get("approval_ttl_seconds", APPROVAL_TTL_SECONDS))
            now = datetime.now(timezone.utc)
            expires = (now + timedelta(seconds=ttl)).isoformat(timespec="seconds").replace("+00:00", "Z")
            payload_digest = canonical_digest(raw)
            approval = {"approval_id": approval_id, "created_at": now.isoformat(timespec="seconds").replace("+00:00", "Z"),
                        "expires_at": expires, "initiator": principal.identity_id,
                        "required_approver_role": self.policies.active["rules"]["required_approver_role"],
                        "request": raw, "payload_digest": payload_digest, "decision_id": decision["decision_id"]}
            response = {**decision, "approval_id": approval_id, "approval_expires_at": expires,
                        "executed": False, "result": None}
            try:
                with self.db.transaction() as connection:
                    self.db.create_approval(approval, connection)
                    self._audit("APPROVAL_CREATED", principal.identity_id, TOOLS.get(raw["tool_name"]),
                                Classification(decision["resource_classification"]), outcome,
                                ["PENDING_SECOND_PERSON_APPROVAL"], decision["policy_version"], raw["correlation_id"], payload_digest,
                                connection=connection)
                    if idempotency_key and not self.db.complete_idempotency(
                            idempotency_key, key_digest, response, connection):
                        raise RuntimeError("Approval and idempotency result could not be committed together")
                idempotency_committed = bool(idempotency_key)
            except Exception:
                logger.exception("approval_creation_failed")
                response = {**decision, "decision": Decision.BLOCK.value, "reason_codes": ["APPROVAL_PERSISTENCE_FAILURE"],
                            "explanation": "Approval could not be safely persisted; action was not executed.", "executed": False, "result": None}
        else:
            response = self._dispatch(raw, principal, decision,
                                      idempotency=(idempotency_key, key_digest) if idempotency_key else None)
            dispatched = bool(response.get("executed"))
        if idempotency_key and not dispatched and not idempotency_committed:
            try:
                completed = self.db.complete_idempotency(idempotency_key, key_digest, response)
                if not completed:
                    return {"decision": Decision.BLOCK.value, "reason_codes": ["IDEMPOTENCY_PERSISTENCE_FAILURE"],
                            "explanation": "The broker could not safely store the idempotency result.", "executed": False}
            except Exception:
                return {"decision": Decision.BLOCK.value, "reason_codes": ["IDEMPOTENCY_PERSISTENCE_FAILURE"],
                        "explanation": "The broker could not safely store the idempotency result.", "executed": False}
        return response

    def _dispatch(self, raw: dict, principal: Principal, decision: dict, approved_by: str | None = None,
                  idempotency: tuple[str, str] | None = None) -> dict:
        tool_name = raw["tool_name"]
        try:
            args = self.registry.validate(tool_name, raw.get("arguments", {}))
            with self.db.transaction() as connection:
                output = self.registry.execute(tool_name, args, principal, connection=connection)
                safe_output, output_findings = scan_output(output)
                response = {**decision, "executed": True, "result": safe_output,
                            "output_findings": [f.public() for f in output_findings]}
                if output_findings:
                    redacted = any(f.code in {"OUTPUT_SECRET_REDACTED", "OUTPUT_INJECTION_STRIPPED"} for f in output_findings)
                    control = "output_redaction_applied" if redacted else "sensitive_output_inspected"
                    response["required_controls"] = list(set(response.get("required_controls", []) + [control]))
                    self._audit("OUTPUT_REDACTED" if redacted else "OUTPUT_SENSITIVE_DATA_INSPECTED",
                                principal.identity_id, TOOLS[tool_name],
                                Classification(decision["resource_classification"]), decision["decision"],
                                [f.code for f in output_findings], decision["policy_version"], raw["correlation_id"], canonical_digest(safe_output),
                                connection=connection)
                self._audit("TOOL_EXECUTED", principal.identity_id, TOOLS[tool_name],
                            Classification(decision["resource_classification"]), decision["decision"],
                            decision["reason_codes"] + (["APPROVED_BY:" + approved_by] if approved_by else []),
                            decision["policy_version"], raw["correlation_id"], canonical_digest(raw), connection=connection)
                if idempotency and not self.db.complete_idempotency(idempotency[0], idempotency[1], response, connection):
                    raise RuntimeError("Idempotency result could not be committed with the simulated action")
            return response
        except Exception:
            logger.exception("tool_execution_failed", extra={"tool": tool_name, "actor": principal.identity_id})
            try:
                self._audit("TOOL_EXECUTION_FAILED", principal.identity_id, TOOLS.get(tool_name),
                            Classification(decision["resource_classification"]), Decision.BLOCK.value,
                            ["LOCAL_HANDLER_FAILURE"], decision["policy_version"], raw["correlation_id"], canonical_digest(raw))
            except Exception:
                logger.exception("tool_execution_failure_audit_failed", extra={"tool": tool_name, "actor": principal.identity_id})
            return {**decision, "decision": Decision.BLOCK.value, "reason_codes": ["LOCAL_HANDLER_FAILURE"],
                    "explanation": "The local simulator handler failed; no successful result is returned.",
                    "executed": False, "result": None}

    def resolve_approval(self, approval_id: str, approved: bool, principal: Principal, note: str = "") -> dict:
        approval = self.db.get_approval(approval_id)
        if not approval:
            return {"status": "NOT_FOUND", "executed": False, "reason": "Approval request was not found."}
        now = datetime.now(timezone.utc)
        expires = _utc_dt(approval["expires_at"])
        if approval["status"] != "PENDING":
            self._audit("APPROVAL_REPLAY_BLOCKED", principal.identity_id, None, None, Decision.BLOCK.value,
                        ["APPROVAL_NOT_PENDING"], self.policies.active["version"], approval_id, approval["payload_digest"])
            return {"status": approval["status"], "executed": False, "reason": "Approval is already resolved or expired."}
        if now >= expires:
            try:
                with self.db.transaction() as connection:
                    changed = self.db.transition_approval(approval_id, "PENDING", "EXPIRED", principal.identity_id, connection)
                    if changed:
                        self._audit("APPROVAL_EXPIRED", principal.identity_id, None, None, Decision.BLOCK.value,
                                    ["APPROVAL_EXPIRED"], self.policies.active["version"], approval_id,
                                    approval["payload_digest"], connection=connection)
            except Exception:
                logger.exception("approval_expiry_persistence_failed", extra={"approval_id": approval_id})
                return {"status": "PERSISTENCE_FAILURE", "executed": False, "reason": "Approval expiry could not be safely recorded."}
            if not changed:
                return {"status": "REPLAY_BLOCKED", "executed": False, "reason": "Approval was concurrently resolved."}
            return {"status": "EXPIRED", "executed": False, "reason": "Approval expired; the tool was not run."}
        if principal.identity_id == approval["initiator"]:
            self._audit("APPROVAL_SELF_APPROVAL_BLOCKED", principal.identity_id, None, None, Decision.BLOCK.value,
                        ["APPROVER_MUST_DIFFER_FROM_INITIATOR"], self.policies.active["version"], approval_id, approval["payload_digest"])
            return {"status": "UNAUTHORIZED", "executed": False, "reason": "A different identity must approve this request."}
        if principal.role != approval["required_approver_role"]:
            self._audit("APPROVAL_ROLE_BLOCKED", principal.identity_id, None, None, Decision.BLOCK.value,
                        ["APPROVER_ROLE_MISMATCH"], self.policies.active["version"], approval_id, approval["payload_digest"])
            return {"status": "UNAUTHORIZED", "executed": False, "reason": "Approver role is not authorized."}
        if canonical_digest(approval["request"]) != approval["payload_digest"]:
            self._audit("APPROVAL_DIGEST_MISMATCH", principal.identity_id, None, None, Decision.BLOCK.value,
                        ["IMMUTABLE_REQUEST_DIGEST_MISMATCH"], self.policies.active["version"], approval_id, approval["payload_digest"])
            return {"status": "INVALID", "executed": False, "reason": "Original request integrity check failed."}
        target_status = "APPROVED" if approved else "DENIED"
        try:
            with self.db.transaction() as connection:
                changed = self.db.transition_approval(approval_id, "PENDING", target_status, principal.identity_id, connection)
                if changed:
                    self._audit("APPROVAL_" + target_status, principal.identity_id, None, None,
                                Decision.ALLOW.value if approved else Decision.BLOCK.value,
                                ["SECOND_PERSON_APPROVAL" if approved else "APPROVER_DENIED", "NOTE_PRESENT" if note else "NO_NOTE"],
                                self.policies.active["version"], approval_id, approval["payload_digest"], connection=connection)
        except Exception:
            logger.exception("approval_resolution_persistence_failed", extra={"approval_id": approval_id})
            return {"status": "PERSISTENCE_FAILURE", "executed": False, "reason": "Approval resolution could not be safely recorded."}
        if not changed:
            return {"status": "REPLAY_BLOCKED", "executed": False, "reason": "Approval was concurrently resolved."}
        if not approved:
            return {"status": "DENIED", "executed": False, "reason": "Approver denied the request."}
        raw = approval["request"]
        initiating_principal = self._principal_for_actor(approval["initiator"])
        # Re-run all current policy and detector checks on the exact original payload.
        reevaluated = self._evaluate(raw, initiating_principal, True, "APPROVAL_REEVALUATION")
        if reevaluated["decision"] not in {Decision.ALLOW.value, Decision.ALLOW_WITH_MONITORING.value}:
            return {"status": "APPROVED_BUT_REEVALUATION_BLOCKED", "executed": False,
                    "decision": reevaluated, "reason": "Current policy did not permit execution after approval."}
        result = self._dispatch(raw, initiating_principal, reevaluated, principal.identity_id)
        return {"status": "APPROVED", "executed": result.get("executed", False), "decision": result}

    @staticmethod
    def _principal_for_actor(actor: str) -> Principal:
        if actor == "demo-admin":
            return Principal("demo-admin", "Security", None, True)
        agent = AGENTS.get(actor)
        if not agent:
            raise ValueError("Unknown initiating actor")
        return Principal(agent.agent_id, agent.role, agent.agent_id, False)

    def _audit(self, event_type: str, actor: str, spec, classification: Classification | None,
               decision: str | None, reason_codes: list[str], policy_version: str,
               correlation_id: str, input_digest: str, connection=None) -> None:
        self.audit.append(timestamp=utcnow(), event_type=event_type, actor=actor,
            tool_name=spec.name if spec else None, action=spec.operation if spec else None,
            resource_classification=classification, decision=decision, reason_codes=reason_codes,
            policy_version=policy_version, correlation_id=correlation_id, input_digest=input_digest,
            connection=connection)

    def metrics(self) -> dict[str, Any]:
        events = self.db.list_audit(limit=1000)
        counts: dict[str, int] = {}
        for event in events:
            if event["event_type"] in {"EXECUTION_EVALUATED", "EVALUATION"}:
                decision = event["decision"] or "UNKNOWN"
                counts[decision] = counts.get(decision, 0) + 1
        return {"decision_counts": counts, "audit_events": len(events),
                "mock_handler_call_counts": dict(self.registry.calls), "audit_integrity": self.audit.verify()}

    def reload_policy(self, policy: dict[str, Any], principal: Principal) -> dict:
        if not principal.is_admin:
            raise PermissionError("Administrator demo identity required")
        old_version = self.policies.active["version"]
        public = self.policies.reload(policy)
        self._audit("POLICY_RELOADED", principal.identity_id, None, None, Decision.ALLOW.value,
                    ["AUTHORIZED_POLICY_RELOAD", "FROM:" + old_version], public["version"],
                    str(uuid.uuid4()), canonical_digest(public))
        return public
