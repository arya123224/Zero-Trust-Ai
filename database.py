from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Database:
    def __init__(self, path: str | Path):
        self.path = str(path)
        self._lock = threading.RLock()
        self.init()

    @contextmanager
    def connect(self):
        con = sqlite3.connect(self.path, timeout=15, isolation_level=None)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA foreign_keys=ON")
        con.execute("PRAGMA busy_timeout=15000")
        try:
            yield con
        finally:
            con.close()

    @contextmanager
    def transaction(self):
        """Open one write transaction for mock effects, audit events, and cache updates."""
        with self._lock, self.connect() as con:
            con.execute("BEGIN IMMEDIATE")
            try:
                yield con
                con.commit()
            except BaseException:
                con.rollback()
                raise

    def init(self) -> None:
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self._lock, self.connect() as con:
            con.execute("PRAGMA journal_mode=WAL")
            con.executescript("""
            CREATE TABLE IF NOT EXISTS audit_events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                actor TEXT NOT NULL,
                tool_name TEXT,
                action TEXT,
                resource_classification TEXT,
                decision TEXT,
                reason_codes TEXT NOT NULL,
                policy_version TEXT NOT NULL,
                correlation_id TEXT NOT NULL,
                input_digest TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                event_hash TEXT NOT NULL
            );
            CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_events
            BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END;
            CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_events
            BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END;

            CREATE TABLE IF NOT EXISTS audit_checkpoints (
                seq INTEGER PRIMARY KEY,
                event_hash TEXT NOT NULL
            );
            CREATE TRIGGER IF NOT EXISTS audit_checkpoint_no_update BEFORE UPDATE ON audit_checkpoints
            BEGIN SELECT RAISE(ABORT, 'audit checkpoints are append-only'); END;
            CREATE TRIGGER IF NOT EXISTS audit_checkpoint_no_delete BEFORE DELETE ON audit_checkpoints
            BEGIN SELECT RAISE(ABORT, 'audit checkpoints are append-only'); END;

            CREATE TABLE IF NOT EXISTS decisions (
                decision_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                actor TEXT NOT NULL,
                request_json TEXT NOT NULL,
                response_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS approvals (
                approval_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                initiator TEXT NOT NULL,
                required_approver_role TEXT NOT NULL,
                request_json TEXT NOT NULL,
                payload_digest TEXT NOT NULL,
                decision_id TEXT NOT NULL,
                status TEXT NOT NULL,
                resolved_by TEXT,
                resolved_at TEXT
            );
            CREATE TABLE IF NOT EXISTS idempotency (
                idem_key TEXT PRIMARY KEY,
                request_digest TEXT NOT NULL,
                response_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS mock_records (
                record_id INTEGER PRIMARY KEY AUTOINCREMENT,
                record_type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            """)
            # Upgrade a valid pre-checkpoint hash chain once. A broken legacy chain is
            # deliberately left unanchored so verification fails closed.
            event_rows = con.execute("SELECT * FROM audit_events ORDER BY seq ASC").fetchall()
            checkpoint_count = con.execute("SELECT COUNT(*) FROM audit_checkpoints").fetchone()[0]
            if event_rows and checkpoint_count == 0 and self._verify_rows(event_rows)["valid"]:
                con.executemany("INSERT INTO audit_checkpoints(seq,event_hash) VALUES (?,?)",
                                [(row["seq"], row["event_hash"]) for row in event_rows])

    def append_event(self, event: dict[str, Any], connection: sqlite3.Connection | None = None) -> dict[str, Any]:
        if connection is not None:
            return self._append_event(connection, event)
        with self.transaction() as con:
            return self._append_event(con, event)

    def _append_event(self, con: sqlite3.Connection, event: dict[str, Any]) -> dict[str, Any]:
        import hashlib
        if not self._verify_connection(con)["valid"]:
            raise RuntimeError("Audit chain or its append-only checkpoints are invalid")
        last = con.execute("SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = last["event_hash"] if last else "0" * 64
        canonical = json.dumps({**event, "prev_hash": prev_hash}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        event_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        cur = con.execute("""INSERT INTO audit_events
            (timestamp,event_type,actor,tool_name,action,resource_classification,decision,reason_codes,
             policy_version,correlation_id,input_digest,prev_hash,event_hash)
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (event["timestamp"], event["event_type"], event["actor"], event.get("tool_name"),
             event.get("action"), event.get("resource_classification"), event.get("decision"),
             json.dumps(event.get("reason_codes", []), separators=(",", ":")), event["policy_version"],
             event["correlation_id"], event["input_digest"], prev_hash, event_hash))
        con.execute("INSERT INTO audit_checkpoints(seq,event_hash) VALUES (?,?)", (cur.lastrowid, event_hash))
        return {**event, "prev_hash": prev_hash, "event_hash": event_hash}

    @staticmethod
    def _verify_rows(rows) -> dict[str, Any]:
        import hashlib
        prev = "0" * 64
        for index, row in enumerate(rows, 1):
            try:
                event = {"timestamp": row["timestamp"], "event_type": row["event_type"], "actor": row["actor"],
                         "tool_name": row["tool_name"], "action": row["action"],
                         "resource_classification": row["resource_classification"], "decision": row["decision"],
                         "reason_codes": json.loads(row["reason_codes"]), "policy_version": row["policy_version"],
                         "correlation_id": row["correlation_id"], "input_digest": row["input_digest"], "prev_hash": prev}
                canonical = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                expected = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            except Exception:
                return {"valid": False, "events_checked": index - 1, "failed_sequence": index, "reason": "event_serialization_invalid"}
            if row["prev_hash"] != prev:
                return {"valid": False, "events_checked": index - 1, "failed_sequence": index, "reason": "previous_hash_mismatch"}
            if row["event_hash"] != expected:
                return {"valid": False, "events_checked": index - 1, "failed_sequence": index, "reason": "event_hash_mismatch"}
            prev = row["event_hash"]
        return {"valid": True, "events_checked": len(rows), "head_sequence": rows[-1]["seq"] if rows else 0,
                "head_hash": prev}

    def _verify_connection(self, con: sqlite3.Connection) -> dict[str, Any]:
        rows = con.execute("SELECT * FROM audit_events ORDER BY seq ASC").fetchall()
        checkpoints = con.execute("SELECT seq,event_hash FROM audit_checkpoints ORDER BY seq ASC").fetchall()
        chain = self._verify_rows(rows)
        if not chain["valid"]:
            return chain
        if len(checkpoints) != len(rows):
            return {"valid": False, "events_checked": len(rows), "reason": "checkpoint_count_mismatch"}
        for row, checkpoint in zip(rows, checkpoints):
            if checkpoint["seq"] != row["seq"] or checkpoint["event_hash"] != row["event_hash"]:
                return {"valid": False, "events_checked": len(rows), "failed_sequence": row["seq"],
                        "reason": "checkpoint_mismatch"}
        return chain

    def verify_audit(self) -> dict[str, Any]:
        with self.connect() as con:
            return self._verify_connection(con)

    def list_audit(self, limit: int = 50, offset: int = 0, actor: str | None = None) -> list[dict[str, Any]]:
        with self.connect() as con:
            if actor is None:
                rows = con.execute("SELECT * FROM audit_events ORDER BY seq DESC LIMIT ? OFFSET ?", (limit, offset)).fetchall()
            else:
                rows = con.execute("SELECT * FROM audit_events WHERE actor=? ORDER BY seq DESC LIMIT ? OFFSET ?",
                                   (actor, limit, offset)).fetchall()
        return [{"sequence": r["seq"], "timestamp": r["timestamp"], "event_type": r["event_type"],
                 "actor": r["actor"], "tool_name": r["tool_name"], "action": r["action"],
                 "resource_classification": r["resource_classification"], "decision": r["decision"],
                 "reason_codes": json.loads(r["reason_codes"]), "policy_version": r["policy_version"],
                 "correlation_id": r["correlation_id"], "input_digest": r["input_digest"],
                 "prev_hash": r["prev_hash"], "event_hash": r["event_hash"]} for r in rows]

    def save_decision(self, decision_id: str, actor: str, request: dict, response: dict) -> None:
        with self.connect() as con:
            con.execute("INSERT INTO decisions VALUES (?,?,?,?,?)", (decision_id, utcnow(), actor,
                json.dumps(request, sort_keys=True), json.dumps(response, sort_keys=True)))

    def get_decision(self, decision_id: str) -> dict | None:
        with self.connect() as con:
            row = con.execute("SELECT response_json FROM decisions WHERE decision_id=?", (decision_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def get_decision_record(self, decision_id: str) -> dict | None:
        with self.connect() as con:
            row = con.execute("SELECT actor,response_json FROM decisions WHERE decision_id=?", (decision_id,)).fetchone()
        return {"actor": row["actor"], "response": json.loads(row["response_json"])} if row else None

    def create_approval(self, approval: dict[str, Any], connection: sqlite3.Connection | None = None) -> None:
        if connection is None:
            with self.transaction() as con:
                self.create_approval(approval, con)
            return
        connection.execute("""INSERT INTO approvals VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (approval["approval_id"], approval["created_at"], approval["expires_at"], approval["initiator"],
             approval["required_approver_role"], json.dumps(approval["request"], sort_keys=True),
             approval["payload_digest"], approval["decision_id"], "PENDING", None, None))

    def get_approval(self, approval_id: str) -> dict | None:
        with self.connect() as con:
            row = con.execute("SELECT * FROM approvals WHERE approval_id=?", (approval_id,)).fetchone()
        if not row:
            return None
        return {"approval_id": row["approval_id"], "created_at": row["created_at"], "expires_at": row["expires_at"],
                "initiator": row["initiator"], "required_approver_role": row["required_approver_role"],
                "request": json.loads(row["request_json"]), "payload_digest": row["payload_digest"],
                "decision_id": row["decision_id"], "status": row["status"], "resolved_by": row["resolved_by"],
                "resolved_at": row["resolved_at"]}

    def transition_approval(self, approval_id: str, expected: str, status: str, resolved_by: str,
                            connection: sqlite3.Connection | None = None) -> bool:
        if connection is not None:
            cur = connection.execute("UPDATE approvals SET status=?, resolved_by=?, resolved_at=? WHERE approval_id=? AND status=?",
                                     (status, resolved_by, utcnow(), approval_id, expected))
            return cur.rowcount == 1
        with self._lock, self.connect() as con:
            con.execute("BEGIN IMMEDIATE")
            cur = con.execute("UPDATE approvals SET status=?, resolved_by=?, resolved_at=? WHERE approval_id=? AND status=?",
                              (status, resolved_by, utcnow(), approval_id, expected))
            con.commit()
            return cur.rowcount == 1

    def reserve_idempotency(self, key: str, digest: str) -> tuple[str, dict | None]:
        """Atomically reserve a key before dispatch; concurrent duplicates fail closed."""
        with self._lock, self.connect() as con:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute("SELECT request_digest,response_json FROM idempotency WHERE idem_key=?", (key,)).fetchone()
            if row:
                con.commit()
                if row[0] != digest:
                    return "conflict", None
                response = json.loads(row[1])
                if response.get("_idempotency_state") == "PROCESSING":
                    return "processing", None
                return "cached", response
            con.execute("INSERT INTO idempotency VALUES (?,?,?,?)",
                        (key, digest, json.dumps({"_idempotency_state": "PROCESSING"}), utcnow()))
            con.commit()
            return "reserved", None

    def complete_idempotency(self, key: str, digest: str, response: dict,
                             connection: sqlite3.Connection | None = None) -> bool:
        if connection is not None:
            cur = connection.execute("UPDATE idempotency SET response_json=? WHERE idem_key=? AND request_digest=?",
                                     (json.dumps(response, sort_keys=True), key, digest))
            return cur.rowcount == 1
        with self._lock, self.connect() as con:
            con.execute("BEGIN IMMEDIATE")
            cur = con.execute("UPDATE idempotency SET response_json=? WHERE idem_key=? AND request_digest=?",
                              (json.dumps(response, sort_keys=True), key, digest))
            con.commit()
            return cur.rowcount == 1

    def get_idempotency(self, key: str) -> tuple[str, dict] | None:
        with self.connect() as con:
            row = con.execute("SELECT request_digest,response_json FROM idempotency WHERE idem_key=?", (key,)).fetchone()
        return (row[0], json.loads(row[1])) if row else None

    def insert_mock_record(self, record_type: str, payload: dict,
                           connection: sqlite3.Connection | None = None) -> dict:
        if connection is not None:
            cur = connection.execute("INSERT INTO mock_records(record_type,payload_json,created_at) VALUES (?,?,?)",
                                     (record_type, json.dumps(payload, sort_keys=True), utcnow()))
            return {"record_id": f"MOCK-{cur.lastrowid:06d}", "record_type": record_type, **payload}
        with self._lock, self.connect() as con:
            cur = con.execute("INSERT INTO mock_records(record_type,payload_json,created_at) VALUES (?,?,?)",
                              (record_type, json.dumps(payload, sort_keys=True), utcnow()))
            return {"record_id": f"MOCK-{cur.lastrowid:06d}", "record_type": record_type, **payload}
