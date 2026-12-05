"""Stable script entry point for MCP hosts that launch Python files directly."""
from mcp_server.server import server


if __name__ == "__main__":
    server.run()
