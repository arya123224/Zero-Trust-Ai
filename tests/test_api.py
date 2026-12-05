from fastapi.testclient import TestClient
from runtime import reset_runtime_for_tests
from api.app import app


def test_rest_routes_auth_and_strict_identity_fields(tmp_path):
    reset_runtime_for_tests(tmp_path / "api.db")
    client = TestClient(app)
    assert client.get("/health").status_code == 200
    assert client.get("/api/v1/tools").json()["count"] == 26
    no_auth = client.post("/api/v1/execute", json={"tool_name":"get_invoice","arguments":{"invoice_id":"INV-100"}})
    assert no_auth.status_code == 401
    headers = {"Authorization":"Bearer demo-finance-token"}
    allowed = client.post("/api/v1/execute", headers=headers, json={"tool_name":"get_invoice","arguments":{"invoice_id":"INV-100"}})
    assert allowed.status_code == 200
    assert allowed.json()["decision"] == "ALLOW"
    spoof = client.post("/api/v1/execute", headers=headers, json={"tool_name":"get_invoice","arguments":{"invoice_id":"INV-100"},"agent_id":"hr-agent"})
    assert spoof.status_code == 422
    assert "agent_id" not in spoof.text
    assert client.get("/api/v1/audit/verify", headers=headers).status_code == 403
    security = {"Authorization":"Bearer demo-security-token"}
    assert client.get("/api/v1/audit/verify", headers=security).json()["valid"] is True


def test_private_decisions_and_audit_are_scoped_by_identity(tmp_path):
    reset_runtime_for_tests(tmp_path / "scope.db")
    client = TestClient(app)
    hr = {"Authorization": "Bearer demo-hr-token"}
    finance = {"Authorization": "Bearer demo-finance-token"}
    security = {"Authorization": "Bearer demo-security-token"}
    result = client.post("/api/v1/execute", headers=hr,
                         json={"tool_name": "search_employee_directory", "arguments": {"query": "Alex"}}).json()
    client.post("/api/v1/execute", headers=finance,
                json={"tool_name": "get_invoice", "arguments": {"invoice_id": "INV-100"}})
    assert client.get(f"/api/v1/decisions/{result['decision_id']}", headers=finance).status_code == 404
    assert client.get(f"/api/v1/decisions/{result['decision_id']}", headers=hr).status_code == 200
    finance_audit = client.get("/api/v1/audit", headers=finance).json()["items"]
    assert finance_audit and all(event["actor"] == "finance-agent" for event in finance_audit)
    global_audit = client.get("/api/v1/audit", headers=security).json()["items"]
    assert any(event["actor"] == "hr-agent" for event in global_audit)
    assert client.get("/api/v1/policies", headers=finance).status_code == 403
    assert client.get("/api/v1/security/metrics", headers=hr).status_code == 403


def test_streamed_request_body_limit_without_content_length():
    import asyncio
    from config import MAX_REQUEST_BYTES
    from api.app import app

    messages = iter([
        {"type": "http.request", "body": b"x" * (MAX_REQUEST_BYTES // 2), "more_body": True},
        {"type": "http.request", "body": b"x" * (MAX_REQUEST_BYTES // 2 + 1), "more_body": True},
    ])
    sent = []

    async def receive():
        return next(messages)

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST",
             "scheme": "http", "path": "/api/v1/execute", "raw_path": b"/api/v1/execute",
             "query_string": b"", "root_path": "", "headers": [(b"content-type", b"application/json"),
             (b"authorization", b"Bearer demo-finance-token")], "client": ("test", 1),
             "server": ("test", 80)}
    asyncio.run(app(scope, receive, send))
    start = next(message for message in sent if message["type"] == "http.response.start")
    body = next(message for message in sent if message["type"] == "http.response.body")["body"]
    assert start["status"] == 413
    assert b"request_too_large" in body

    declared_sent = []

    async def unused_receive():
        raise AssertionError("Content-Length rejection should happen before reading the body")

    async def declared_send(message):
        declared_sent.append(message)

    declared_scope = {**scope, "headers": [(b"content-length", str(MAX_REQUEST_BYTES + 1).encode())]}
    asyncio.run(app(declared_scope, unused_receive, declared_send))
    declared_start = next(message for message in declared_sent if message["type"] == "http.response.start")
    assert declared_start["status"] == 413
