# Threat Model — Acme Global ZeroTrust AI Broker

## Scope and security objective

Protect a local simulator from untrusted agent requests, malicious retrieved text, unauthorized tool use, privilege escalation, and sensitive-data exfiltration. The security objective is to make every tool invocation pass through one deterministic broker that evaluates actor, tool, argument schema, resource classification, purpose, provenance, recent activity, policy version, and output before returning a result.

## Assets

- Synthetic invoices, transactions, vendor profiles, employee directory and payroll summaries.
- Synthetic support tickets and customer message records.
- Synthetic cloud infrastructure and service-key operations.
- Synthetic security alerts, audit records, endpoint isolation and identity changes.
- Active policy version, pending approvals, decision records, and the audit hash chain.

No real customer or enterprise assets are in scope.

## Trust boundaries

1. **REST/MCP caller → identity boundary:** REST derives identity from a bearer token. MCP derives identity from process configuration. Request arguments never establish identity, role, clearance, or approval.
2. **Untrusted text → broker policy boundary:** User prompt, agent instruction, ticket, retrieved document, and tool result have explicit provenance. Retrieved content is data, never broker policy.
3. **Broker → tool handler boundary:** Only `ALLOW` and `ALLOW_WITH_MONITORING` can reach the registry dispatcher. `evaluate` is dry run. `STEP_UP_VALIDATION` and `BLOCK` never dispatch.
4. **Tool output → caller boundary:** Output is size-bounded and scanned for credential-like values and instruction-like content; matched values are redacted.
5. **Application → SQLite boundary:** Decisions, approvals, synthetic effects, and append-only audit events are persisted locally. Audit rows are protected from ordinary update/delete statements by SQLite triggers.

## Threats and controls

| Threat | Main controls | Residual risk |
|---|---|---|
| Direct prompt injection | Pattern families, provenance, sensitive-action context, block reason codes | Novel paraphrases may evade offline detectors |
| Indirect injection in tickets/documents | Source-aware detector; write/export block; output text stripping | More complex encoded or multimodal payloads are out of scope |
| Unauthorized tool use | Verified role, explicit allowlists, owner-role check, default deny | Demo token theft permits impersonation inside the prototype |
| Privilege escalation | Agent clearance, tool resource-level bounds, immutable principal | Resource labels are demo metadata, not enterprise classification integrations |
| External data exfiltration | Only local/internal destinations; URL/email rejection; export step-up and history detection | Covert channels in free text are not exhaustively modeled |
| Secret exposure | Credential pattern detector and output scanner/redaction | Not a general-purpose DLP engine |
| Forged identity claims | Identity is out-of-band; strict argument schema rejects extra keys | A compromised process environment can alter MCP identity |
| Bulk or replayed writes | Recent audit history, idempotency key digest, one-time approvals | Local rate and history state is not distributed |
| Malformed/oversized input | Pydantic strict schemas, bounds, request size cap, default deny | Reverse proxy limits would also be needed in production |
| Audit manipulation | Canonical SHA-256 hash chain, sequence verification, append-only SQL triggers | An attacker able to replace DB and verification state can rebuild the chain |
| Malicious tool output | Output scan/redaction before returning content | Scanner is heuristic and may miss novel encodings |

## Decision semantics

- `ALLOW`: least-privilege policy match and low elevation.
- `ALLOW_WITH_MONITORING`: permitted but elevated bounded risk; output scan and audit required.
- `STEP_UP_VALIDATION`: second-person approval required; no handler execution until approval and full policy re-evaluation.
- `BLOCK`: invalid, unauthorized, exfiltrative, policy-bypassing, or otherwise prohibited request.

The policy does not interpret a numeric score as a calibrated probability.

## Approval security

A pending approval stores an expiry, initiating identity, required approver role, original request payload, request digest, and single-use state. Approver must have the configured role and a different identity. Approval is a one-way state transition. The original digest is checked, and current policy/detectors run again before dispatch. Denial, expiry, replay, role mismatch, self-approval, payload mismatch, or failed re-evaluation prevents execution.

## Audit integrity limits

Events contain sanitized metadata and a digest rather than raw prompt content or bearer tokens. The chain verifies canonical event serialization and previous-hash linkage. SQLite triggers stop ordinary row edits, but SQLite is not an external trust anchor. A privileged attacker who can replace the database and all local verification state can forge a new chain. A production system should anchor signed checkpoints outside the host or use an independently managed append-only service.

## Non-goals

Production SSO, device identity, cryptographic approval factors, hosted threat intelligence, LLM-based semantic detection, real data connectors, cloud/IAM integration, actual network egress, and high-availability distributed storage are intentionally excluded.
