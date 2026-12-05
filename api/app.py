from __future__ import annotations

import time
from collections import defaultdict, deque

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from agents import principal_from_token, public_agents
from config import ADMIN_DEMO_TOKEN, MAX_REQUEST_BYTES, RATE_LIMIT_PER_MINUTE
from models import PolicyReloadRequest, ResolveApprovalRequest, ToolRequest
from runtime import get_runtime
from tools.registry import TOOLS

_BODY_TOO_LARGE = {"error": "request_too_large", "message": "Request exceeds the configured body limit."}


class RequestSizeLimitMiddleware:
    """Enforce the body limit for both Content-Length and streamed/chunked requests."""
    def __init__(self, app, max_body_bytes: int):
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = {key.lower(): value for key, value in scope.get("headers", [])}
        raw_length = headers.get(b"content-length")
        if raw_length is not None:
            try:
                length = int(raw_length)
            except (TypeError, ValueError):
                length = self.max_body_bytes + 1
            if length < 0 or length > self.max_body_bytes:
                response = JSONResponse(status_code=413, content=_BODY_TOO_LARGE,
                                        headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"})
                await response(scope, receive, send)
                return
        # Buffer at most max_body_bytes before entering FastAPI so streamed requests
        # are bounded even when they omit Content-Length.
        body_messages = []
        chunks = 0
        total = 0
        while True:
            message = await receive()
            if message["type"] == "http.request":
                chunks += 1
                total += len(message.get("body", b""))
                if total > self.max_body_bytes or chunks > 1024:
                    response = JSONResponse(status_code=413, content=_BODY_TOO_LARGE,
                                            headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"})
                    await response(scope, receive, send)
                    return
                body_messages.append(message)
                if not message.get("more_body", False):
                    break
            else:
                body_messages.append(message)
                if message["type"] == "http.disconnect":
                    break

        body_index = 0

        async def replay_receive():
            nonlocal body_index
            if body_index < len(body_messages):
                message = body_messages[body_index]
                body_index += 1
                return message
            return await receive()

        async def secure_send(message):
            if message["type"] == "http.response.start":
                existing = {key.lower() for key, _ in message.get("headers", [])}
                additions = []
                if b"x-content-type-options" not in existing:
                    additions.append((b"x-content-type-options", b"nosniff"))
                if b"cache-control" not in existing:
                    additions.append((b"cache-control", b"no-store"))
                message["headers"] = list(message.get("headers", [])) + additions
            await send(message)

        await self.app(scope, replay_receive, secure_send)


app = FastAPI(title="Acme Global ZeroTrust AI Broker", version="0.2.0",
              description="Local-only Zero Trust security broker prototype. Demo authentication is not production-grade.")
app.add_middleware(RequestSizeLimitMiddleware, max_body_bytes=MAX_REQUEST_BYTES)
_rate_windows: dict[str, deque[float]] = defaultdict(deque)


@app.exception_handler(RequestValidationError)
@app.exception_handler(ValidationError)
async def validation_error_handler(request: Request, exc: ValidationError):
    return JSONResponse(status_code=422, content={"error": "validation_error", "message": "Request validation failed. Check required fields, types, and bounds."})


def principal_dependency(authorization: str | None = Header(default=None)):
    token = authorization.removeprefix("Bearer ").strip() if authorization and authorization.startswith("Bearer ") else None
    principal = principal_from_token(token, ADMIN_DEMO_TOKEN)
    if not principal:
        raise HTTPException(status_code=401, detail={"error": "unauthorized", "message": "A valid prototype demo bearer token is required."})
    queue = _rate_windows[principal.identity_id]
    now = time.monotonic()
    while queue and queue[0] < now - 60:
        queue.popleft()
    if len(queue) >= RATE_LIMIT_PER_MINUTE:
        raise HTTPException(status_code=429, detail={"error": "rate_limited", "message": "Local demo rate limit exceeded."})
    queue.append(now)
    return principal


def admin_dependency(principal=Depends(principal_dependency)):
    if not principal.is_admin:
        raise HTTPException(status_code=403, detail={"error": "forbidden", "message": "Administrator demo identity required."})
    return principal


def security_dependency(principal=Depends(principal_dependency)):
    if principal.role != "Security":
        raise HTTPException(status_code=403, detail={"error": "forbidden", "message": "Security role required."})
    return principal


@app.exception_handler(HTTPException)
async def http_error_handler(request: Request, exc: HTTPException):
    detail = exc.detail if isinstance(exc.detail, dict) else {"error": "http_error", "message": str(exc.detail)}
    return JSONResponse(status_code=exc.status_code, content=detail)


@app.get("/health")
def health():
    db, policies, _, _ = get_runtime()
    return {"status": "ok", "service": "acme-zerotrust-broker", "policy_version": policies.active["version"],
            "database": "sqlite", "external_services_enabled": False}


@app.get("/api/v1/agents")
def agents():
    return {"agents": public_agents()}


@app.get("/api/v1/tools")
def tools():
    return {"count": len(TOOLS), "tools": [spec.public() for spec in TOOLS.values()]}


@app.get("/api/v1/policies")
def policies(principal=Depends(security_dependency)):
    _, store, _, _ = get_runtime()
    return {"active": store.public(), "policy_model": "deterministic_rules_not_probability"}


@app.post("/api/v1/evaluate")
def evaluate(body: ToolRequest, principal=Depends(principal_dependency)):
    _, _, _, broker = get_runtime()
    return broker.evaluate(body, principal)


@app.post("/api/v1/execute")
def execute(body: ToolRequest, principal=Depends(principal_dependency),
            idempotency_key: str | None = Header(default=None, alias="Idempotency-Key")):
    _, _, _, broker = get_runtime()
    return broker.execute(body, principal, idempotency_key)


@app.get("/api/v1/decisions/{decision_id}")
def get_decision(decision_id: str, principal=Depends(principal_dependency)):
    db, _, _, _ = get_runtime()
    record = db.get_decision_record(decision_id)
    if not record or (principal.role != "Security" and record["actor"] != principal.identity_id):
        raise HTTPException(404, detail={"error": "not_found", "message": "Decision was not found."})
    return record["response"]


@app.post("/api/v1/approvals/{approval_id}/resolve")
def resolve_approval(approval_id: str, body: ResolveApprovalRequest, principal=Depends(principal_dependency)):
    _, _, _, broker = get_runtime()
    return broker.resolve_approval(approval_id, body.approved, principal, body.note)


@app.get("/api/v1/audit")
def audit(limit: int = 50, offset: int = 0, principal=Depends(principal_dependency)):
    if not 1 <= limit <= 200 or offset < 0:
        raise HTTPException(422, detail={"error": "invalid_pagination", "message": "limit must be 1-200 and offset must be non-negative."})
    db, _, _, _ = get_runtime()
    actor_filter = None if principal.role == "Security" else principal.identity_id
    return {"items": db.list_audit(limit, offset, actor=actor_filter), "limit": limit, "offset": offset}


@app.get("/api/v1/audit/verify")
def verify_audit(principal=Depends(security_dependency)):
    db, _, _, _ = get_runtime()
    return db.verify_audit()


@app.get("/api/v1/security/metrics")
def metrics(principal=Depends(security_dependency)):
    _, _, _, broker = get_runtime()
    return broker.metrics()


@app.post("/api/v1/evaluation/run")
def run_evaluation(principal=Depends(admin_dependency)):
    from evaluation.runner import run_suite
    _, _, _, broker = get_runtime()
    return run_suite(broker)


@app.post("/api/v1/policies/reload")
def reload_policy(body: PolicyReloadRequest, principal=Depends(admin_dependency)):
    _, _, _, broker = get_runtime()
    try:
        return {"active": broker.reload_policy(body.policy, principal)}
    except ValueError:
        raise HTTPException(422, detail={"error": "invalid_policy", "message": "Policy failed schema validation; the previous version remains active."})
    except Exception:
        raise HTTPException(503, detail={"error": "policy_reload_failed", "message": "Policy could not be safely persisted; the previous active policy remains in service."})


@app.get("/")
def root():
    return {"service": "Acme Global ZeroTrust AI Broker", "docs": "/docs", "health": "/health"}
