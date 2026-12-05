from pathlib import Path
import pytest
from database import Database
from policies.engine import PolicyStore
from tools.registry import ToolRegistry
from broker.service import Broker

ROOT = Path(__file__).resolve().parents[1]

@pytest.fixture
def broker(tmp_path):
    db = Database(tmp_path / "test.db")
    policy_copy = tmp_path / "policy.json"
    policy_copy.write_text((ROOT / "policies" / "policy-v1.json").read_text(encoding="utf-8"), encoding="utf-8")
    policies = PolicyStore(policy_copy)
    registry = ToolRegistry(db)
    return Broker(db, policies, registry)
