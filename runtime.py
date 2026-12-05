from __future__ import annotations
import logging
from pathlib import Path
from config import DATABASE_PATH, LOG_LEVEL, BASE_DIR
from database import Database
from policies.engine import PolicyStore
from tools.registry import ToolRegistry
from broker.service import Broker

class SanitizedJsonFormatter(logging.Formatter):
    """Emit a compact JSON record with an explicit whitelist of safe context fields."""
    def format(self, record):
        import json
        payload = {"time": self.formatTime(record, "%Y-%m-%dT%H:%M:%S"),
                   "level": record.levelname, "logger": record.name, "message": record.getMessage()}
        for key in ("actor", "tool", "decision", "policy_version", "correlation_id"):
            value = getattr(record, key, None)
            if value is not None:
                payload[key] = value
        return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))

_root = logging.getLogger()
_root.setLevel(getattr(logging, LOG_LEVEL, logging.INFO))
_handler = logging.StreamHandler()
_handler.setFormatter(SanitizedJsonFormatter())
_root.handlers.clear()
_root.addHandler(_handler)

_database: Database | None = None
_policies: PolicyStore | None = None
_registry: ToolRegistry | None = None
_broker: Broker | None = None


def get_runtime() -> tuple[Database, PolicyStore, ToolRegistry, Broker]:
    global _database, _policies, _registry, _broker
    if _broker is None:
        _database = Database(DATABASE_PATH)
        _policies = PolicyStore(BASE_DIR / "policies" / "policy-v1.json")
        _registry = ToolRegistry(_database)
        _broker = Broker(_database, _policies, _registry)
    return _database, _policies, _registry, _broker


def reset_runtime_for_tests(path: str | Path | None = None):
    global _database, _policies, _registry, _broker
    if path is not None:
        import config
        config.DATABASE_PATH = Path(path)
        _database = Database(path)
        _policies = PolicyStore(BASE_DIR / "policies" / "policy-v1.json")
        _registry = ToolRegistry(_database)
        _broker = Broker(_database, _policies, _registry)
    else:
        _database = _policies = _registry = _broker = None
    return get_runtime()
