from __future__ import annotations

import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

_raw_database = Path(os.getenv("DATABASE_PATH", str(BASE_DIR / "data" / "zerotrust.db")))
DATABASE_PATH = _raw_database if _raw_database.is_absolute() else (BASE_DIR / _raw_database).resolve()
DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
ADMIN_DEMO_TOKEN = os.getenv("ADMIN_DEMO_TOKEN", "demo-admin-token-change-me")
MCP_AGENT_ID = os.getenv("MCP_AGENT_ID", "finance-agent")
MCP_DEMO_TOKEN = os.getenv("MCP_DEMO_TOKEN", "demo-finance-token")
APPROVAL_TTL_SECONDS = max(30, int(os.getenv("APPROVAL_TTL_SECONDS", "300")))
MAX_REQUEST_BYTES = max(8192, int(os.getenv("MAX_REQUEST_BYTES", "65536")))
RATE_LIMIT_PER_MINUTE = max(10, int(os.getenv("RATE_LIMIT_PER_MINUTE", "120")))
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
