"""Initialize the local SQLite schema and verify the empty audit chain."""
from runtime import get_runtime

if __name__ == "__main__":
    db, policy, registry, broker = get_runtime()
    print(f"Initialized {db.path}")
    print(f"Policy version: {policy.active['version']}")
    print(f"Registered local tools: {len(registry.calls)}")
    print(f"Audit chain: {db.verify_audit()}")
